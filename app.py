import os
import re
import json
import time
import signal
import hashlib
import secrets
import sqlite3
import threading
import subprocess

from pathlib import Path
from datetime import timedelta
from collections import deque

from flask import (
    Flask,
    request,
    jsonify,
    session,
    send_from_directory
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
ACCOUNT_DIR = DATA / "accounts"
DATABASE = DATA / "users.db"
SECRET_FILE = DATA / ".secret"
DASHBOARD = BASE / "dashboard.html"
CRAFTLAND_SCRIPT = BASE / "craftland_bulk.py"

DATA.mkdir(parents=True, exist_ok=True)
ACCOUNT_DIR.mkdir(parents=True, exist_ok=True)


def RishuxSecret():
    if SECRET_FILE.exists():
        return SECRET_FILE.read_text().strip()

    RishuKey = secrets.token_hex(48)
    SECRET_FILE.write_text(RishuKey)

    try:
        os.chmod(SECRET_FILE, 0o600)
    except OSError:
        pass

    return RishuKey


app = Flask(__name__)

app.secret_key = (
    os.environ.get("CRAFT_WEB_SECRET")
    or RishuxSecret()
)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)

RishuxLock = threading.RLock()
RishuxRunners = {}


def RishuxDB():
    conn = sqlite3.connect(
        DATABASE,
        timeout=30
    )
    conn.row_factory = sqlite3.Row
    return conn


def RishuxDBExec(sql, params=()):
    conn = RishuxDB()
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur
    finally:
        conn.close()


def RishuxDBOne(sql, params=()):
    conn = RishuxDB()
    try:
        return conn.execute(sql, params).fetchone()
    finally:
        conn.close()


def RishuxInitDB():
    conn = RishuxDB()
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                created_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS runner_data (
                username TEXT PRIMARY KEY,
                accounts_json TEXT NOT NULL DEFAULT '[]',
                map_code TEXT NOT NULL DEFAULT '',
                counters_json TEXT NOT NULL DEFAULT '{}',
                updated_at REAL NOT NULL
            )
        """)
        conn.commit()
    finally:
        conn.close()


RishuxInitDB()


def RishuxUsername():
    return session.get("username")


def RishuxAuth():
    if not RishuxUsername():
        return jsonify({
            "success": False,
            "error": "Authentication required"
        }), 401
    return None


def RishuxAccountPath(username):
    RishuHash = hashlib.sha256(username.encode()).hexdigest()
    return ACCOUNT_DIR / f"{RishuHash}.json"


def RishuxDefaultCounters():
    return {
        "attempts": 0,
        "joined": 0,
        "playing": 0,
        "finished": 0,
        "per_account": {}
    }


def RishuxGetData(username):
    row = RishuxDBOne(
        "SELECT * FROM runner_data WHERE username = ?",
        (username,)
    )

    if not row:
        return {
            "accounts": [],
            "map_code": "",
            "counters": RishuxDefaultCounters()
        }

    try:
        accounts = json.loads(row["accounts_json"])
    except Exception:
        accounts = []

    try:
        counters = json.loads(row["counters_json"])
    except Exception:
        counters = RishuxDefaultCounters()

    if not isinstance(counters, dict):
        counters = RishuxDefaultCounters()

    defaults = RishuxDefaultCounters()
    for key, value in defaults.items():
        counters.setdefault(key, value)

    return {
        "accounts": accounts if isinstance(accounts, list) else [],
        "map_code": row["map_code"] or "",
        "counters": counters
    }


def RishuxSaveData(username, accounts=None, map_code=None, counters=None):
    current = RishuxGetData(username)

    if accounts is None:
        accounts = current["accounts"]
    if map_code is None:
        map_code = current["map_code"]
    if counters is None:
        counters = current["counters"]

    if not isinstance(accounts, list):
        raise ValueError("Accounts must be a JSON array.")

    if not isinstance(counters, dict):
        counters = RishuxDefaultCounters()

    RishuJSON = json.dumps(accounts, ensure_ascii=False, indent=2)
    RishuPath = RishuxAccountPath(username)
    RishuTemp = RishuPath.with_suffix(".tmp")

    RishuTemp.write_text(RishuJSON, encoding="utf-8")
    os.replace(RishuTemp, RishuPath)

    try:
        os.chmod(RishuPath, 0o600)
    except OSError:
        pass

    RishuxDBExec("""
        INSERT INTO runner_data (username, accounts_json, map_code, counters_json, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET
            accounts_json = excluded.accounts_json,
            map_code = excluded.map_code,
            counters_json = excluded.counters_json,
            updated_at = excluded.updated_at
    """, (
        username,
        RishuJSON,
        map_code or "",
        json.dumps(counters),
        time.time()
    ))


def RishuxValidateAccounts(accounts):
    if not isinstance(accounts, list):
        raise ValueError("Accounts JSON must be a list.")
    if not accounts:
        raise ValueError("No accounts were provided.")

    RishuValid = []
    for account in accounts:
        if not isinstance(account, dict):
            continue

        uid = account.get("uid") or account.get("user") or account.get("id")
        password = account.get("password") or account.get("pass") or account.get("pw")

        if uid is None or password is None:
            continue

        RishuValid.append(account)

    if not RishuValid:
        raise ValueError("No valid accounts. Each account needs UID and password.")

    return RishuValid


class BulkRunner:
    def __init__(self, username):
        self.username = username
        self.lock = threading.RLock()
        self.process = None
        self.reader = None
        self.state = "idle"
        self.started_at = None
        self.finished_at = None
        self.last_error = None
        self.lines = deque(maxlen=1000)
        self.total_lines = 0

        self.data = RishuxGetData(username)
        self.accounts = self.data["accounts"]
        self.map_code = self.data["map_code"]
        self.counters = self.data["counters"]

    def add_log(self, message):
        message = str(message).rstrip()
        if not message:
            return
        with self.lock:
            self.lines.append(message)
            self.total_lines += 1

    def save(self):
        with self.lock:
            RishuxSaveData(
                self.username,
                accounts=self.accounts,
                map_code=self.map_code,
                counters=self.counters
            )

    def update_counter(self, event):
        if not isinstance(event, dict):
            return

        event_type = str(event.get("event") or event.get("type") or event.get("status") or "").lower()
        uid = str(event.get("uid") or event.get("username") or event.get("account") or event.get("name") or "Unknown")

        effects = {
            "attempt":   (("attempts",), ()),
            "attempts":  (("attempts",), ()),
            "trying":    (("attempts",), ()),
            "joined":    (("joined", "playing"), ()),
            "join":      (("joined", "playing"), ()),
            "success":   (("joined", "playing"), ()),
            "playing":   (("playing",), ()),
            "in_game":   (("playing",), ()),
            "finished":  (("finished",), ("playing",)),
            "finish":    (("finished",), ("playing",)),
            "completed": (("finished",), ("playing",)),
            "left":      ((), ("playing",)),
            "ended":     ((), ("playing",)),
        }

        effect = effects.get(event_type)
        if not effect:
            return

        plus, minus = effect

        with self.lock:
            per_account = self.counters.setdefault("per_account", {})
            stats = per_account.setdefault(uid, {"attempts": 0, "joined": 0, "playing": 0, "finished": 0})

            for name in plus:
                self.counters[name] = int(self.counters.get(name, 0)) + 1
                stats[name] = int(stats.get(name, 0)) + 1

            for name in minus:
                self.counters[name] = max(0, int(self.counters.get(name, 0)) - 1)
                stats[name] = max(0, int(stats.get(name, 0)) - 1)

            self.save()

    def reset_playing(self):
        with self.lock:
            self.counters["playing"] = 0
            for stats in self.counters.get("per_account", {}).values():
                if isinstance(stats, dict):
                    stats["playing"] = 0

    def parse_output(self, line):
        prefix = "<<<STATUS>>>"
        if prefix in line:
            try:
                raw = line.split(prefix, 1)[1].strip()
                event = json.loads(raw)
                if isinstance(event, dict):
                    self.update_counter(event)
            except Exception:
                pass
        self.add_log(line)

    def read_output(self):
        if not self.process:
            return
        try:
            for line in iter(self.process.stdout.readline, ""):
                if not line:
                    break
                self.parse_output(line)

            self.process.wait()

            with self.lock:
                if self.state != "stopped":
                    self.state = "finished" if self.process.returncode == 0 else "error"

                self.finished_at = time.time()
                self.reset_playing()

                if self.process.returncode not in (0, None):
                    self.last_error = f"Runner exited with code {self.process.returncode}"
                    self.add_log(self.last_error)

                self.save()

        except Exception as e:
            with self.lock:
                self.state = "error"
                self.last_error = str(e)
                self.add_log("Runner error: " + str(e))
                self.save()

    def start(self, map_code=None):
        with self.lock:
            if self.process and self.process.poll() is None:
                raise RuntimeError("Runner is already running.")

            if map_code is not None:
                self.map_code = str(map_code).strip()

            if not self.map_code:
                raise ValueError("Map code is required.")

            self.data = RishuxGetData(self.username)
            if not self.accounts:
                self.accounts = self.data["accounts"]

            self.accounts = RishuxValidateAccounts(self.accounts)

            if not CRAFTLAND_SCRIPT.exists():
                raise FileNotFoundError(f"Missing file: {CRAFTLAND_SCRIPT.name}")

            account_path = RishuxAccountPath(self.username)
            self.save()

            command = [
                os.environ.get("PYTHON", "python3"),
                str(CRAFTLAND_SCRIPT),
                "--accounts",
                str(account_path),
                "--map",
                self.map_code,
                "--yes",
                "--no-traffic",
                "--no-traffic-print"
            ]

            self.reset_playing()
            self.last_error = None
            self.started_at = time.time()
            self.finished_at = None
            self.state = "starting"

            self.add_log("Starting Craftland runner...")
            self.add_log(f"Accounts loaded: {len(self.accounts)}")
            self.add_log(f"Map code: {self.map_code}")

            try:
                self.process = subprocess.Popen(
                    command,
                    cwd=str(BASE),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    bufsize=1,
                    encoding="utf-8",
                    errors="replace",
                    start_new_session=True
                )
            except Exception as e:
                self.state = "error"
                self.last_error = str(e)
                self.save()
                raise

            self.state = "running"
            self.reader = threading.Thread(target=self.read_output, daemon=True)
            self.reader.start()

            return {"success": True, "count": len(self.accounts), "state": self.state}

    def stop(self):
        with self.lock:
            if not self.process:
                return {"success": True, "state": self.state}

            if self.process.poll() is not None:
                self.state = "finished"
                return {"success": True, "state": self.state}

            self.state = "stopping"
            self.add_log("Stop requested.")

            try:
                os.killpg(self.process.pid, signal.SIGTERM)
            except Exception:
                self.process.terminate()

        return {"success": True, "state": "stopping"}

    def status(self, since=0):
        with self.lock:
            running = bool(self.process and self.process.poll() is None)
            if not running and self.state == "running":
                self.state = "finished"

            uptime = 0
            if self.started_at:
                end_time = time.time() if running else self.finished_at or time.time()
                uptime = end_time - self.started_at

            lines = list(self.lines)
            since = max(0, int(since))
            offset = max(0, self.total_lines - len(lines))
            start_index = max(0, since - offset)
            new_lines = lines[start_index:]

            return {
                "success": True,
                "running": running,
                "state": self.state,
                "uptime": int(uptime),
                "counters": self.counters,
                "lines": new_lines,
                "total_lines": self.total_lines,
                "last_error": self.last_error
            }


def RishuxRunner(username):
    with RishuxLock:
        if username not in RishuxRunners:
            RishuxRunners[username] = BulkRunner(username)
        return RishuxRunners[username]


@app.route("/")
def RishuxHome():
    if DASHBOARD.exists():
        return send_from_directory(BASE, DASHBOARD.name)
    return "<h2>RISHU Craftland Backend</h2><p>Place dashboard.html beside app.py.</p>"


# ═══════════════════════════════════════════════════════════════
#  AUTH  (case-insensitive username, proper connection close)
# ═══════════════════════════════════════════════════════════════

@app.route("/register", methods=["POST"])
def RishuxRegister():
    data = request.get_json(silent=True) or request.form or {}

    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        return jsonify({"success": False, "error": "Username must be 3-32 characters (letters, digits, _.-)."}), 400

    if len(password) < 6:
        return jsonify({"success": False, "error": "Password must be at least 6 characters."}), 400

    existing = RishuxDBOne(
        "SELECT username FROM users WHERE username = ? COLLATE NOCASE",
        (username,)
    )
    if existing:
        return jsonify({
            "success": False,
            "error": f"Username '{existing['username']}' already exists. Try logging in."
        }), 409

    try:
        RishuxDBExec(
            "INSERT INTO users (username, password, created_at) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), time.time())
        )
    except sqlite3.IntegrityError:
        return jsonify({"success": False, "error": "Username already exists."}), 409
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

    try:
        RishuxSaveData(username)
    except Exception:
        pass

    session.clear()
    session.permanent = True
    session["username"] = username

    return jsonify({"success": True, "username": username})


@app.route("/login", methods=["POST"])
def RishuxLogin():
    data = request.get_json(silent=True) or request.form or {}

    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    if not username or not password:
        return jsonify({
            "success": False,
            "error": "Username and password are required."
        }), 400

    user = RishuxDBOne(
        "SELECT * FROM users WHERE username = ? COLLATE NOCASE",
        (username,)
    )

    if not user:
        return jsonify({
            "success": False,
            "error": f"No account found for '{username}'. Register first."
        }), 401

    if not check_password_hash(user["password"], password):
        return jsonify({
            "success": False,
            "error": "Incorrect password for this username."
        }), 401

    actual = user["username"]

    session.clear()
    session.permanent = True
    session["username"] = actual

    RishuxRunner(actual)

    return jsonify({"success": True, "username": actual})


@app.route("/logout", methods=["POST"])
def RishuxLogout():
    session.clear()
    return jsonify({"success": True, "message": "Logged out."})


@app.route("/api/me")
def RishuxMe():
    error = RishuxAuth()
    if error:
        return error
    return jsonify({"success": True, "username": RishuxUsername()})


@app.route("/api/accounts", methods=["GET", "POST"])
def RishuxAccounts():
    error = RishuxAuth()
    if error:
        return error
    username = RishuxUsername()

    if request.method == "GET":
        data = RishuxGetData(username)
        return jsonify({
            "success": True,
            "accounts": data["accounts"],
            "count": len(data["accounts"]),
            "uploaded": bool(data["accounts"]),
            "map_code": data["map_code"]
        })

    payload = request.get_json(silent=True) or {}
    try:
        accounts = RishuxValidateAccounts(payload.get("accounts"))
        runner = RishuxRunner(username)
        runner.accounts = accounts

        if "map_code" in payload:
            runner.map_code = str(payload.get("map_code") or "").strip()

        runner.save()
        return jsonify({"success": True, "count": len(accounts)})

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400


@app.route("/api/config", methods=["POST"])
def RishuxConfig():
    error = RishuxAuth()
    if error:
        return error
    username = RishuxUsername()
    payload = request.get_json(silent=True) or {}
    runner = RishuxRunner(username)

    try:
        accounts = None
        if "accounts" in payload:
            accounts = RishuxValidateAccounts(payload["accounts"])

        map_code = None
        if "map_code" in payload:
            map_code = str(payload.get("map_code") or "").strip()

        if accounts is not None:
            runner.accounts = accounts
        if map_code is not None:
            runner.map_code = map_code

        runner.save()
        return jsonify({
            "success": True,
            "count": len(runner.accounts),
            "map_code": runner.map_code
        })

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400


@app.route("/api/start", methods=["POST"])
def RishuxStart():
    error = RishuxAuth()
    if error:
        return error
    username = RishuxUsername()
    payload = request.get_json(silent=True) or {}
    runner = RishuxRunner(username)

    try:
        if "accounts" in payload:
            runner.accounts = RishuxValidateAccounts(payload["accounts"])
        result = runner.start(map_code=payload.get("map_code"))
        return jsonify(result)
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400


@app.route("/api/stop", methods=["POST"])
def RishuxStop():
    error = RishuxAuth()
    if error:
        return error
    runner = RishuxRunner(RishuxUsername())
    try:
        return jsonify(runner.stop())
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/status", methods=["GET"])
def RishuxStatus():
    error = RishuxAuth()
    if error:
        return error
    username = RishuxUsername()
    try:
        since = int(request.args.get("since", 0))
    except ValueError:
        since = 0
    runner = RishuxRunner(username)
    return jsonify(runner.status(since))


@app.route("/api/counters", methods=["GET"])
def RishuxCounters():
    error = RishuxAuth()
    if error:
        return error
    data = RishuxGetData(RishuxUsername())
    return jsonify({"success": True, "counters": data["counters"]})


@app.route("/api/logs", methods=["GET"])
def RishuxLogs():
    error = RishuxAuth()
    if error:
        return error
    runner = RishuxRunner(RishuxUsername())
    result = runner.status(request.args.get("since", 0))
    return jsonify({
        "success": True,
        "lines": result["lines"],
        "total_lines": result["total_lines"]
    })


@app.route("/health")
def RishuxHealth():
    return jsonify({
        "success": True,
        "service": "RISHU CRAFTLAND",
        "status": "online"
    })


if __name__ == "__main__":
    PORT = int(os.environ.get("PORT", 5002))
    app.run(host="0.0.0.0", port=PORT, threaded=True, debug=False)