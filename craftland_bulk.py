import argparse
import asyncio
import contextvars
import json
import re
import sys
import time
import hashlib

import main as M
import RishuXMaJor as R
from RishuXMaJor import (
    oauth, major_login, get_login_data, tcp_open_and_auth,
    tcp_heartbeat_loop, parse_proto, first, to_str, to_int,
    ok, info, warn, err,
)
from RishuxImp import TCP_HEARTBEAT_INTERVAL

from craftland import (
    match_start_plain,
    find_udp_info,
    big_ints,
    room_match_id,
    DEFAULT_MAP,
)

# ── CMD codes ─────────────────────────────────────────────
CMD_JOINED     = 99
CMD_SPAWN      = 176
CMD_FINISHED   = 103

DISCONNECT_OPS = {"0b00", "0c00", "1e00"}

JOIN_TIMEOUT   = 60.0
INTER_JOIN_GAP = 4.0
UDP_PROBE      = 3.0
CMD_WINDOW     = 3.0

# ── BATCHING CONFIG  (← NEW) ─────────────────────────────
# ── BATCHING CONFIG ──────────────────────────────────────
BATCH_SIZE                 = 200
TARGET_MATCHES_PER_ACCOUNT = 20
MAX_CONSECUTIVE_FAILURES   = 10

STATUS_PREFIX = "<<<STATUS>>>"


# ============================================================
# MACHINE-READABLE COUNTER EVENTS
# ============================================================
def _status_emit(event, account, attempt=0, extra=None):
    payload = {"event": event, "account": account, "attempt": attempt}
    if extra:
        payload.update(extra)
    try:
        print(STATUS_PREFIX + json.dumps(payload, separators=(",", ":")),
              flush=True)
    except Exception:
        pass


def _make_session_cb(name, iteration, on_finished=None):        # ← NEW arg
    st = {"joined": False, "finished": False}

    def on_event(ev):
        if ev == "joined" and not st["joined"]:
            st["joined"] = True
            _status_emit("joined", name, iteration)
        elif ev == "finished" and st["joined"] and not st["finished"]:
            st["finished"] = True
            _status_emit("finished", name, iteration, {"reason": "match_finished"})
            if on_finished:                                      # ← NEW
                try:
                    on_finished()
                except Exception:
                    pass

    def done_cb(t):
        if not st["joined"] or st["finished"]:
            return
        st["finished"] = True
        try:
            r = t.result()
            extra = {"reason": "ended", "result": str(r) if r is not None else None}
        except asyncio.CancelledError:
            extra = {"reason": "cancelled"}
        except Exception as e:
            extra = {"reason": "error", "error": repr(e)}
        _status_emit("left", name, iteration, extra)

    return on_event, done_cb


# ============================================================
# FULL TRAFFIC LOGGER (DISABLED BY DEFAULT)
# ============================================================
_account_var   = contextvars.ContextVar("acct", default="init")
_traffic_files = {}
_traffic_print = False
_traffic_on    = False


def _tlog(acct, direction, proto, data, extra=""):
    if not _traffic_on:
        return
    try:
        if isinstance(data, str):
            try:
                data = bytes.fromhex(data)
            except ValueError:
                data = data.encode("latin-1", errors="replace")
        elif isinstance(data, memoryview):
            data = bytes(data)
        elif isinstance(data, (bytes, bytearray)):
            data = bytes(data)
        else:
            try:
                data = bytes(data)
            except Exception:
                data = repr(data).encode("latin-1", errors="replace")

        if not data:
            return

        now = time.time()
        ts = time.strftime("%H:%M:%S", time.localtime(now)) + \
             f".{int(now * 1000) % 1000:03d}"
        line = f"[{ts}] [{acct}] {direction} {proto} {len(data)}B {data.hex()}{extra}"

        if _traffic_print:
            print(line, flush=True)

        f = _traffic_files.get(acct)
        if f:
            try:
                f.write(line + "\n")
                f.flush()
            except Exception:
                pass
    except Exception:
        pass


def _install_traffic_patches():
    if not _traffic_on:
        return

    orig_cde = asyncio.BaseEventLoop.create_datagram_endpoint

    async def _patched_cde(self, factory, *a, **kw):
        acct = _account_var.get()
        transport, protocol = await orig_cde(self, factory, *a, **kw)

        if _traffic_on:
            if hasattr(protocol, "datagram_received"):
                orig_dr = protocol.datagram_received

                def _dr(data, addr):
                    _tlog(acct, "←", "UDP", data)
                    return orig_dr(data, addr)

                protocol.datagram_received = _dr

            orig_st = transport.sendto

            def _st(data, addr=None):
                _tlog(acct, "→", "UDP", data)
                return orig_st(data, addr)

            transport.sendto = _st

        return transport, protocol

    asyncio.BaseEventLoop.create_datagram_endpoint = _patched_cde


def _open_traffic_log(acct):
    if acct in _traffic_files or not _traffic_on:
        return
    safe_hash = hashlib.md5(acct.encode('utf-8')).hexdigest()[:10]
    fn = f"traffic_{safe_hash}.log"
    try:
        _traffic_files[acct] = open(fn, "w", encoding="utf-8", buffering=1)
        info(f"[{acct}] traffic log → {fn}")
    except Exception as e:
        warn(f"[{acct}] cannot open {fn}: {e}")


def _close_one_traffic_log(acct):                               # ← NEW
    f = _traffic_files.pop(acct, None)
    if f:
        try:
            f.close()
        except Exception:
            pass


def _close_traffic_logs():
    for acct in list(_traffic_files.keys()):
        _close_one_traffic_log(acct)


# ============================================================
# ACCOUNT LOADER
# ============================================================
def load_accounts(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, list):
        raw = data
    elif isinstance(data, dict):
        raw = data.get("accounts") or data.get("users") or []
    else:
        raise SystemExit("accounts.json must be an array or {accounts: [...]}")

    out = []
    for i, a in enumerate(raw):
        if not isinstance(a, dict):
            warn(f"entry {i}: not an object — skipping")
            continue
        uid = a.get("uid") or a.get("user") or a.get("id")
        pw  = a.get("password") or a.get("pass") or a.get("pw")
        if not uid or not pw:
            warn(f"entry {i}: missing uid/password — skipping")
            continue
        out.append({
            "uid":      str(uid),
            "password": str(pw),
            "name":     a.get("name") or str(uid),
        })
    return out


# ============================================================
# TCP FRAME / WRITER LOGGERS
# ============================================================
def _install_tcp_frame_logger(fr, acct):
    if not _traffic_on:
        return
    orig_next = fr.next_frame

    async def _logged_next(timeout=None):
        try:
            if timeout is not None:
                fm = await orig_next(timeout=timeout)
            else:
                fm = await orig_next()
        except TypeError:
            fm = await orig_next()
        if fm:
            op, payload = fm
            _tlog(acct, "←", "TCP", payload, extra=f" op={op.hex()}")
        return fm

    fr.next_frame = _logged_next


def _install_tcp_writer_logger(writer, acct):
    if not _traffic_on:
        return
    orig_write = writer.write

    def _logged_write(data):
        _tlog(acct, "→", "TCP", data)
        return orig_write(data)

    writer.write = _logged_write


# ============================================================
# JOIN SIGNAL WAITER
# ============================================================
def _cmd_byte(op):
    return op[0] if op else None


async def _wait_join_signals(fr, map_code, timeout):
    found_udp = None
    udp_seen  = None
    room_mid  = 0
    cands     = []
    saw_99    = False
    saw_176   = False

    deadline = time.time() + timeout

    while time.time() < deadline:
        fm = await fr.next_frame(timeout=2)
        if not fm:
            if udp_seen and time.time() - udp_seen > CMD_WINDOW:
                break
            continue

        op, payload = fm
        op_hex = op.hex()

        if op_hex in DISCONNECT_OPS:
            raise RuntimeError(f"server disconnected ({op_hex})")

        cmd = _cmd_byte(op)
        if cmd == CMD_FINISHED:
            raise RuntimeError("CMD 103 before join — match already over")
        if cmd == CMD_JOINED:
            saw_99 = True
            info(f"    ✔ CMD 99  ({op_hex}) — bot joined")
        if cmd == CMD_SPAWN:
            saw_176 = True
            info(f"    ✔ CMD 176 ({op_hex}) — bot spawned")

        if not found_udp:
            rm = room_match_id(payload)
            if rm:
                room_mid = rm
            for path, v in big_ints(payload):
                if v not in [c[1] for c in cands]:
                    cands.append((f"{op_hex}:{path}", v))
            found_udp = find_udp_info(payload, map_code)
            if found_udp:
                udp_seen = time.time()
                info(f"    ✔ UDP info captured ({op_hex})")

        if saw_99 and saw_176:
            break
        if udp_seen and time.time() - udp_seen > CMD_WINDOW:
            break

    return found_udp, room_mid, cands, saw_99, saw_176


# ============================================================
# UDP SPAWNER
# ============================================================
async def _spawn_udp(order, found_udp, acc_id, map_code, nickname, acct_name, on_event=None):
    host, port = M.parse_addr(found_udp["server"])
    port = port or 10018

    for label, mid in order:
        info(f"  [{acct_name}] UDP try  {label}={mid}")
        task = asyncio.create_task(M.udp_session(
            host=host, port=port,
            key_hex=found_udp["udp_key"], token="",
            player_id=int(acc_id), match_id=int(mid),
            mask=found_udp["mask"],
            variant53=True,
            on_event=on_event,
            extra448={
                "device_fingerprint": map_code,
                **({"player_name": nickname} if nickname else {}),
            },
        ))

        await asyncio.sleep(UDP_PROBE)

        if not task.done():
            info(f"  [{acct_name}] UDP running  ({label}={mid})")
            return task

        try:
            r = task.result()
        except Exception as e:
            info(f"  [{acct_name}] candidate {label}={mid} raised {e!r}")
            continue

        if r == "retry":
            info(f"  [{acct_name}] candidate {label}={mid} retried")
            continue
        info(f"  [{acct_name}] candidate {label}={mid} returned {r!r}")
        return task

    return None


# ============================================================
# PER-ACCOUNT WORKER  (stops at TARGET_MATCHES_PER_ACCOUNT)   ← REWRITTEN
# ============================================================
async def account_worker(acc, map_code):
    uid  = acc["uid"]
    pw   = acc["password"]
    name = acc["name"]

    _account_var.set(name)
    _open_traffic_log(name)

    oauth_cache = {}
    udp_tasks   = []
    iteration   = 0
    failures    = 0
    progress    = {"done": 0}

    def _on_finished():
        progress["done"] += 1
        info(f"[{name}] ✓ match complete "
             f"({progress['done']}/{TARGET_MATCHES_PER_ACCOUNT})")

    try:
        while progress["done"] < TARGET_MATCHES_PER_ACCOUNT:
            iteration += 1
            info(f"[{name}] ═══ join attempt #{iteration} "
                 f"({progress['done']}/{TARGET_MATCHES_PER_ACCOUNT}) ═══")
            _status_emit("attempt", name, iteration)

            try:
                if "oid" not in oauth_cache:
                    oid, at = await asyncio.to_thread(oauth, uid, pw)
                    oauth_cache["oid"], oauth_cache["at"] = oid, at
                oid = oauth_cache["oid"]
                at  = oauth_cache["at"]

                try:
                    jwt, sk, siv, acc_id, kts = await asyncio.to_thread(
                        major_login, oid, at, "4"
                    )
                except Exception:
                    warn(f"[{name}] MajorLogin failed — refreshing OAuth")
                    oauth_cache.clear()
                    oid, at = await asyncio.to_thread(oauth, uid, pw)
                    oauth_cache["oid"], oauth_cache["at"] = oid, at
                    jwt, sk, siv, acc_id, kts = await asyncio.to_thread(
                        major_login, oid, at, "4"
                    )

                gld = await asyncio.to_thread(get_login_data, jwt, oid, "4")

                ms = match_start_plain(acc_id, map_code)
                info(f"[{name}] match-start packet: "
                     f"type={type(ms).__name__} "
                     f"len={len(ms) if hasattr(ms, '__len__') else '?'}")

                _tlog(name, "→", "TCP", ms, extra=" op=0e14 (match-start)")

                writer, fr = await tcp_open_and_auth(
                    gld["online"], sk, siv, jwt, acc_id, kts, gld["region"], ms,
                    start_opcode="0e14",
                )
                if not writer:
                    raise RuntimeError("TCP auth failed")

                _install_tcp_frame_logger(fr, name)
                _install_tcp_writer_logger(writer, name)

                stop = asyncio.Event()
                hb = asyncio.create_task(
                    tcp_heartbeat_loop(writer, sk, siv, stop, TCP_HEARTBEAT_INTERVAL)
                )

                try:
                    found_udp, room_mid, cands, saw_99, saw_176 = \
                        await _wait_join_signals(fr, map_code, JOIN_TIMEOUT)

                    if not found_udp:
                        raise RuntimeError("no UDP info frame received")

                    order = []
                    if found_udp["match_id"]:
                        order.append(("key",  found_udp["match_id"]))
                    if room_mid:
                        order.append(("room", room_mid))
                    order.extend(cands)
                    if not order:
                        raise RuntimeError("no match_id candidates")

                    on_event, done_cb = _make_session_cb(
                        name, iteration, on_finished=_on_finished
                    )
                    udp_task = await _spawn_udp(
                        order, found_udp, acc_id, map_code,
                        gld.get("nickname"), name, on_event=on_event,
                    )
                    if udp_task is None:
                        raise RuntimeError("all UDP candidates failed")

                    if not saw_99:
                        warn(f"[{name}] CMD 99 missing — proceeding anyway")
                    if not saw_176:
                        warn(f"[{name}] CMD 176 missing — proceeding anyway")

                    udp_tasks.append(udp_task)
                    udp_task.add_done_callback(done_cb)

                    ok(f"[{name}] UDP session started (attempt #{iteration}) — "
                       f"{progress['done']}/{TARGET_MATCHES_PER_ACCOUNT} done")

                finally:
                    stop.set()
                    try:
                        await asyncio.wait_for(hb, timeout=2)
                    except Exception:
                        hb.cancel()
                    try:
                        writer.close()
                    except Exception:
                        pass

                udp_tasks = [t for t in udp_tasks if not t.done()]
                failures = 0

            except asyncio.CancelledError:
                raise
            except Exception as e:
                failures += 1
                err(f"[{name}] attempt #{iteration} failed "
                    f"({failures}/{MAX_CONSECUTIVE_FAILURES}): {e}")
                if failures >= MAX_CONSECUTIVE_FAILURES:
                    warn(f"[{name}] giving up after {failures} consecutive failures")
                    break

            info(f"[{name}] sleeping {INTER_JOIN_GAP:.0f}s before next join")
            await asyncio.sleep(INTER_JOIN_GAP)

        info(f"[{name}] ✓ target reached — "
             f"{progress['done']} matches completed")

    finally:
        for t in udp_tasks:
            if not t.done():
                t.cancel()
        if udp_tasks:
            await asyncio.gather(*udp_tasks, return_exceptions=True)
        _close_one_traffic_log(name)


# ============================================================
# PROMPTS
# ============================================================
def _prompt_accounts(default="accounts.json"):
    print()
    print("=" * 64)
    print(f"  CRAFTLAND BULK   ·   batch={BATCH_SIZE}   "
          f"target={TARGET_MATCHES_PER_ACCOUNT} matches/account")
    print("=" * 64)
    print()

    while True:
        path = input(f"[+] Accounts JSON path [{default}] : ").strip() or default
        try:
            accounts = load_accounts(path)
        except FileNotFoundError:
            err(f"file not found: {path}")
            continue
        except json.JSONDecodeError as e:
            err(f"invalid JSON in {path}: {e}")
            continue
        except SystemExit as e:
            err(str(e))
            continue

        if not accounts:
            err(f"no valid uid/password entries in {path}")
            continue
        return accounts


def _prompt_map(default=DEFAULT_MAP):
    while True:
        raw = input(f"[+] Map Code [{default}] : ").strip() or default
        code = re.sub(r"(?i)^#?FREEFIRE", "", raw).split("/")[0].strip()
        if re.fullmatch(r"[0-9A-Za-z]{36}", code):
            return code
        err(f"map code must be 36 letters/digits after #FREEFIRE "
            f"(got {len(code)})")


# ============================================================
# MAIN  — sequential batches of BATCH_SIZE  (← REWRITTEN)
# ============================================================
async def amain(accounts, map_code):
    total   = len(accounts)
    n_batch = (total + BATCH_SIZE - 1) // BATCH_SIZE

    info(f"Total accounts      : {total}")
    info(f"Batch size          : {BATCH_SIZE}")
    info(f"Target per account  : {TARGET_MATCHES_PER_ACCOUNT} matches")
    info(f"Total batches       : {n_batch}")

    for bi in range(n_batch):
        start = bi * BATCH_SIZE
        end   = min(start + BATCH_SIZE, total)
        batch = accounts[start:end]

        info("")
        info("═" * 60)
        info(f" BATCH {bi+1}/{n_batch}  ·  accounts {start}..{end-1}  "
             f"·  size={len(batch)}")
        info("═" * 60)

        tasks = [asyncio.create_task(account_worker(a, map_code)) for a in batch]
        try:
            await asyncio.gather(*tasks, return_exceptions=True)
        except asyncio.CancelledError:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise

        info(f" BATCH {bi+1}/{n_batch} complete — moving to next batch")

    info("")
    info("All batches complete.")


def cli():
    global _traffic_print, _traffic_on

    ap = argparse.ArgumentParser(
        description="Batched parallel Craftland mode-53 joiner")
    ap.add_argument("--accounts", default=None)
    ap.add_argument("--map", default=None)
    ap.add_argument("--traffic", action="store_true")
    ap.add_argument("--no-traffic", action="store_true",
                    help="disable traffic logging (default; explicit no-op)")
    ap.add_argument("--no-traffic-print", action="store_true")
    ap.add_argument("--yes", action="store_true")
    a = ap.parse_args()

    if a.traffic and not a.no_traffic:
        _traffic_on = True
    if a.no_traffic_print:
        _traffic_print = False

    if a.accounts:
        try:
            accounts = load_accounts(a.accounts)
        except Exception as e:
            raise SystemExit(f"failed to load {a.accounts}: {e}")
        if not accounts:
            raise SystemExit(f"no valid accounts in {a.accounts}")
    else:
        accounts = _prompt_accounts()

    if a.map:
        code = re.sub(r"(?i)^#?FREEFIRE", "", a.map).split("/")[0].strip()
        if len(code) != 36:
            raise SystemExit(f"--map must be 36 chars after #FREEFIRE (got {len(code)})")
        map_code = code
    else:
        map_code = _prompt_map()

    n_batch = (len(accounts) + BATCH_SIZE - 1) // BATCH_SIZE

    print()
    print("-" * 64)
    print(f"  Accounts           : {len(accounts)} loaded")
    for acc in accounts[:5]:
        print(f"    • {acc['name']}")
    if len(accounts) > 5:
        print(f"    … {len(accounts) - 5} more")
    print(f"  Map Code           : #FREEFIRE{map_code}")
    print(f"  Batch size         : {BATCH_SIZE}")
    print(f"  Matches per account: {TARGET_MATCHES_PER_ACCOUNT}")
    print(f"  Total batches      : {n_batch}")
    print(f"  Traffic            : {'ON' if _traffic_on else 'off'}"
          f"  ({'console + files' if _traffic_print else 'files only'})")
    print("-" * 64)

    if not a.yes:
        confirm = input("\n[?] Start? [Y/n] : ").strip().lower()
        if confirm and confirm not in ("y", "yes"):
            print("cancelled.")
            return

    print()
    _install_traffic_patches()
    try:
        asyncio.run(amain(accounts, map_code))
    except KeyboardInterrupt:
        print("\nstopped (Ctrl-C)")
    finally:
        _close_traffic_logs()


if __name__ == "__main__":
    cli()