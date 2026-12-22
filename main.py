import asyncio, sys, argparse, socket, secrets, time, math, struct

from RishuxImp import (
    MATCH_START_DECRYPTED_HEX, HANDSHAKE_STEP_DELAY, CLIENT_VERSION,
    TCP_HEARTBEAT_INTERVAL, PING_ENABLED, PING_INTERVAL, PING_TICK_BASE,
    UDP_CLIENT_VERSION, MATCH_IDLE_TIMEOUT,
)
from RishuXMaJor import (
    hdr, ok, info, warn, err, read_varint,
    decode_header, cmd_name,
    pkt_hello, pkt_ack, pkt_auth447, pkt_auth448, pkt_ping, pkt_3043,
    udp_decrypt_body, _udp_unpad, resolve_host_cloudflare,
    tcp_open_and_auth, tcp_heartbeat_loop, tcp_wait_for_0300,
    oauth, major_login, get_login_data, patch_account_id,
    run_join_flow,
)
from RishuXMaJor import build_pkt, varint


# ── MOVEMENT constants ──
MOVE_HZ = 10.0
MOVE_SPEED = 1000
_IDLE_STICK_A, _IDLE_STICK_B = 123, 156
_IDLE_FACE_X, _IDLE_FACE_Z = -0.6223, 0.7829


def _zz_decode(v): return (v >> 1) ^ -(v & 1)
def _zz_encode(n):
    n = int(n)
    return varint(((n << 1) ^ (n >> 63)) & ((1 << 64) - 1))

def _f32_bits(v): return struct.unpack('<I', struct.pack('<f', float(v)))[0]


def parse_server_pos(h, pkt, key):
    if h["cmd"] != 2001: return None
    off  = h["header_len"] + h.get("extra", 0)
    body = pkt[off:off + h["length"]]
    if h["flags"] & 1:
        if key is None: return None
        body = _udp_unpad(udp_decrypt_body(body, key)) or b""
    if len(body) < 9 or body[0] != 0 or not 1 <= body[1] <= 8 or not 1 <= body[2] <= 32:
        return None
    try:
        x, i = read_varint(body, 3)
        y, i = read_varint(body, i)
        z, i = read_varint(body, i)
    except IndexError:
        return None
    return {"x": _zz_decode(x), "y": _zz_decode(y),
            "z": _zz_decode(z), "slot": body[2], "team": body[1]}


# ══════════════════════════════════════════════════════════════
#  MOVEMENT — spawn-facing forward run
# ══════════════════════════════════════════════════════════════
def build_move_body(x, y, z, dx, dz, net_tick=0, first_packet=False):
    mag = (dx * dx + dz * dz) ** 0.5
    ux, uz = (1.0, 0.0) if mag < 1e-6 else (dx / mag, dz / mag)
    step = MOVE_SPEED / MOVE_HZ
    vel_x = int(round(dx * step))
    vel_z = int(round(dz * step))
    vel_y = 0
    stick_a = int(abs(ux) * 200)
    stick_b = int(abs(uz) * 200)
    state, pose = 0, 2
    face_x, face_z = ux, uz
    if first_packet:
        vel_y = 711; state = 1; pose = 0
    fmag = (face_x * face_x + face_z * face_z) ** 0.5
    if fmag < 1e-6: face_x, face_z = _IDLE_FACE_X, _IDLE_FACE_Z
    else: face_x /= fmag; face_z /= fmag
    return b"".join((
        _zz_encode(x), _zz_encode(y), _zz_encode(z),
        varint(stick_a), varint(0), varint(stick_b),
        varint(stick_a), varint(stick_b),
        _zz_encode(vel_x), _zz_encode(vel_y), _zz_encode(vel_z),
        varint(state), varint(pose),
        varint(_f32_bits(face_x)), varint(_f32_bits(0.0)), varint(_f32_bits(face_z)),
        varint(0), varint(0), varint(net_tick & 0x7F),
        varint(0), varint(0), varint(0),
    ))


def build_move_packet(x, y, z, dx, dz, entity_id, counter_ms, key, mask,
                      net_tick=0, first_packet=False):
    msg_key = 100 + secrets.randbelow(10)
    body = build_move_body(x, y, z, dx, dz, net_tick=net_tick,
                           first_packet=first_packet)
    content = varint(entity_id) + body + varint(int(counter_ms) & 0xFFFFFFFF)
    return build_pkt(2001, content, key, mask, reliable=False, order_id=0,
                     send_option=0, flags=0, msg_key=msg_key, extra=b"")


async def udp_session(host, port, key_hex, token, player_id, match_id, mask, *,
                      extra448=None, mode_override=None, variant53=False, on_event=None):
    """on_event(name) is called with 'joined' (first cmd 99/176/849 = join confirmed) and 'finished' (cmd 103).
    Returns 'finished' after cmd 103, 'nojoin' if the join was never confirmed (no ping is ever sent then),
    'idle' if the server went silent, 'retry' if the join flow failed."""
    hdr("STEP 5 · UDP socket + handshake")
    try: key = bytes.fromhex(key_hex)
    except Exception: err("bad udp key"); return
    if len(key) != 16: err("udp key must be 16 B"); return
    if not variant53 and token.count(".") != 2: err("bad JWT"); return

    resolved = await resolve_host_cloudflare(host)
    ok(f"target={host}:{port}  mask={mask}")

    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try: sock.bind(("0.0.0.0", 0))
    except OSError as e: warn(f"bind: {e}")
    try: sock.connect((resolved, port))
    except OSError as e: err(f"connect: {e}"); return

    st = {
        "recv": 0, "spawn": {}, "entity": None,
        "spawn_known": asyncio.Event(), "t_448": 0.0,
        "recv_q": asyncio.Queue(maxsize=4000),
        "stop_recv": asyncio.Event(), "stop_bg": asyncio.Event(),
        "ack_next": 0, "ack_sent": 0, "recv_orders": set(),
        "t0": time.time(), "joined": asyncio.Event(), "n100": 0, "last_ack_t": 0.0,
        "finished": False, "last_rx": time.time(),
    }

    def emit(ev):
        if on_event:
            try: on_event(ev)
            except Exception as e: warn(f"on_event({ev}): {e}")

    suffix = str(10000 + secrets.randbelow(90000))
    hello = pkt_hello(str(player_id), suffix, key, mask)
    a447  = pkt_auth447(token, key, mask, order_id=0) if not variant53 else None
    from RishuxImp import PRESET_73, PRESET_53
    kw = dict(PRESET_53 if variant53 else PRESET_73)
    kw.update({k: v for k, v in (extra448 or {}).items()
               if k != 'hot_update_url' or variant53 and False})
    if mode_override is not None: kw["mode_id"] = mode_override
    info(f"cmd 448 fields from 0300: {kw}")
    if not extra448:
        warn("0300 gave no 448 fields -> using the capture preset "
             "(PRESET_53 for --udp-only, else PRESET_73; both in RishuxImp.py)")
    a448 = pkt_auth448(token, key, mask, player_id, match_id,
                       UDP_CLIENT_VERSION, order_id=(2 if variant53 else 1), **kw)

    async def send(pkt, label):
        try: await loop.sock_sendall(sock, pkt)
        except OSError as e: warn(f"send: {e}"); return False
        if label: print(f"  -> {label:<40} ({len(pkt):>4} B)")
        return True

    def note_order(h):
        oid = h.get("orderId")
        if oid is None or h["cmd"] == 2: return
        st["recv_orders"].add(oid)
        while st["ack_next"] in st["recv_orders"]: st["ack_next"] += 1

    # ── MOVEMENT task: runs forward in spawn-facing direction ──
    move_task_holder = [None]

    async def movement_task(spawn, ent_id):
        info(f"[MOVEMENT] starting — spawn=({spawn['x']},{spawn['z']}) entity={ent_id}")
        n = math.hypot(_IDLE_FACE_X, _IDLE_FACE_Z) or 1.0
        dx = _IDLE_FACE_X / n
        dz = _IDLE_FACE_Z / n
        px = float(spawn["x"]); py = float(spawn["y"]); pz = float(spawn["z"])
        step = MOVE_SPEED / MOVE_HZ
        interval = 1.0 / MOVE_HZ
        net_tick = 0
        first = True
        sent = 0
        next_t = time.time()
        while not st["stop_bg"].is_set():
            px += dx * step
            pz += dz * step
            counter = int((time.time() - st["t0"]) * 1000)
            net_tick = (net_tick + 1) & 0x7F
            pkt = build_move_packet(px, py, pz, dx, dz, ent_id, counter,
                                    key, mask, net_tick=net_tick,
                                    first_packet=first)
            first = False
            try:
                await loop.sock_sendall(sock, pkt)
                sent += 1
                if sent <= 3 or sent % 15 == 0:
                    info(f"  MOVE #{sent} pos=({int(px)},{int(pz)}) "
                         f"dir=({dx:+.2f},{dz:+.2f})")
            except OSError as e:
                warn(f"move: {e}"); break
            next_t += interval
            wait = next_t - time.time()
            if wait > 0: await asyncio.sleep(wait)
        info("[MOVEMENT] stopped")

    def note_server_pos(h, pkt):
        sp = parse_server_pos(h, pkt, key)
        if not sp: return
        if not st["spawn_known"].is_set():
            st["spawn"] = dict(sp)
            st["entity"] = (sp["team"] << 24) | sp["slot"]
            st["spawn_known"].set()
            info(f"[CMD 2001] team={sp['team']} slot={sp['slot']} "
                 f"x={sp['x']} y={sp['y']} z={sp['z']}")
            # ── start movement on spawn ──
            if move_task_holder[0] is None:
                move_task_holder[0] = asyncio.create_task(
                    movement_task(dict(st["spawn"]), st["entity"]))

    async def handle(pkt, label=""):
        h = decode_header(pkt, key, mask)
        if not h: return None
        cmd = h["cmd"]; oid = h.get("orderId")
        el = time.time() - st["t0"]
        print(f"  < [{el:6.2f}s] cmd={cmd:<5}({cmd_name(cmd):<12}) "
              f"flags={h['flags']} order={oid} len={h['length']:>4} {label}")
        dup = oid is not None and cmd != 2 and oid in st["recv_orders"]
        note_order(h)
        if oid is not None and cmd != 2 and (h.get("sendOption") == 2 or (h["flags"] & 1)):
            if st["ack_next"] > st["ack_sent"] or dup:
                st["ack_sent"] = st["ack_next"]
                await send(pkt_ack(st["ack_next"], key, mask, "regular"), None)
        if cmd in (3044, 3045):
            try:
                off_ = h["header_len"] + h.get("extra", 0)
                dec_ = _udp_unpad(udp_decrypt_body(pkt[off_:off_ + h["length"]], key)) or b""
                print(f"      cmd{cmd} body: {dec_.hex()}")
            except Exception: pass
        if cmd == 100:
            try:
                off_ = h["header_len"] + h.get("extra", 0)
                dec_ = _udp_unpad(udp_decrypt_body(pkt[off_:off_ + h["length"]], key)) or b""
                if st["n100"] < 2: print(f"      cmd100 body ({len(dec_)} B): {dec_.hex()}")
            except Exception: pass
            st["n100"] += 1
            if st["n100"] == 3:
                warn("server keeps repeating cmd 100 -> it is not accepting cmd 448 "
                     "(check mode/slot/url from 0300, device id/hash, version)")
        elif cmd in (99, 176, 849) and not st["joined"].is_set():
            st["joined"].set()
            info(f"[JOIN] confirmed by cmd {cmd}")
            emit("joined")
        if cmd == 103 and not st["finished"]:
            st["finished"] = True
            info("[MATCH] cmd 103 = match finished -> no more pings / movement, closing the UDP session")
            emit("finished")
            st["stop_bg"].set()
        if cmd == 1:
            await send(pkt_ack(1, key, mask, "short"), "ACK HELLO")
        elif cmd == 2001:
            note_server_pos(h, pkt)
        return cmd

    async def recv_loop():
        while not st["stop_recv"].is_set():
            try:
                pkt, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 65536), timeout=0.5)
            except asyncio.TimeoutError: continue
            except OSError: break
            st["recv"] += 1
            st["last_rx"] = time.time()
            try: st["recv_q"].put_nowait(pkt)
            except asyncio.QueueFull: pass

    async def consume():
        while not st["stop_bg"].is_set():
            try:
                pkt = await asyncio.wait_for(st["recv_q"].get(), timeout=0.2)
            except asyncio.TimeoutError: continue
            try: await handle(pkt, label="(bg)")
            except Exception as e: warn(f"handle: {e}")

    recv_task = asyncio.create_task(recv_loop())
    consume_task = None
    ping_task = None

    async def handshake(pkt, label, expect, name, timeout=HANDSHAKE_STEP_DELAY):
        start = time.time()
        await send(pkt, label)
        while True:
            rem = timeout - (time.time() - start)
            if rem <= 0: break
            try: got = await asyncio.wait_for(st["recv_q"].get(), timeout=min(0.3, rem))
            except asyncio.TimeoutError: continue
            cmd = await handle(got, label=f"({name})")
            if cmd in expect:
                ok(f"  OK cmd={cmd} in {time.time()-start:.2f}s")
                return True
        warn(f"  XX {name}: no reply")
        return False

    try:
        # ===== NEW JOIN FLOW (HELLO → 3043×2 → 3044/3045) =====
        if variant53:
            if not await run_join_flow(
                hello, send, st["recv_q"], handle,
                player_id, match_id, key, mask,
                hello_timeout=3.0, join_timeout=6.0,
            ):
                warn("join flow did not complete — retrying/aborting")
                return "retry"
            await send(pkt_ping(PING_TICK_BASE & 0xFFFFFFFF, key, mask), "PING")
        else:
            if not await handshake(hello, f"HELLO suffix={suffix}",
                                   {1, 2, 11}, "HELLO"):
                return
            if not await handshake(a447, "AUTH#1", {2}, "447"):
                return

        # ============================================================
        # ===== CMD 448 + UDP PING EVERY 1 SECOND =====
        # ============================================================
        st["t_448"] = time.time()
        if not await send(a448, "AUTH#2"):
            return

        # Background coroutine: ping every 1.0s, starting IMMEDIATELY after 448
        async def ping_loop():
            info("[PING] UDP ping cmd=3 every 1.0s after cmd 448")
            ping_t0 = time.time()
            ping_n = 0
            while not st["stop_bg"].is_set():
                el_ms = int((time.time() - ping_t0) * 1000)
                tick  = (PING_TICK_BASE - 2 * el_ms) & 0xFFFFFFFF
                pkt   = pkt_ping(tick, key, mask)
                try:
                    await loop.sock_sendall(sock, pkt)
                    ping_n += 1
                    if ping_n == 1 or ping_n % 30 == 0:
                        info(f"[PING] #{ping_n} sent (tick=0x{tick:08X})")
                except OSError as e:
                    warn(f"ping: {e}"); return
                await asyncio.sleep(1.0)

        # NO ping yet: pings start only after the join is confirmed (cmd 99 / 176 / 849), see below.

        # Wait for the 448 reply inline (no re-send).
        got_448 = False
        start = time.time()
        while time.time() - start < HANDSHAKE_STEP_DELAY:
            try:
                got = await asyncio.wait_for(st["recv_q"].get(), timeout=0.3)
            except asyncio.TimeoutError:
                continue
            cmd = await handle(got, label="(448-wait)")
            if cmd in (2, 99, 100, 176, 849, 2001):
                ok(f"  OK 448 reply cmd={cmd} in {time.time()-start:.2f}s")
                got_448 = True
                break
        if not got_448:
            warn("AUTH#2 no reply — keeping session + pings alive anyway")

        consume_task = asyncio.create_task(consume())

        try:
            await asyncio.wait_for(st["joined"].wait(), timeout=15.0)
            print("\nPlayer has Joined Successfully ✅  (server is sending match data)")
        except asyncio.TimeoutError:
            warn("no join confirmation (cmd 99/176/849) within 15 s after cmd 448 - NOT sending UDP pings, closing")
            return "nojoin"
        if st["finished"]:
            return "finished"
        ping_task = asyncio.create_task(ping_loop())      # pings start only now, after the join confirmation

        if st["spawn_known"].is_set():
            spawn, ent_id = st["spawn"], st["entity"]
            print(f"\n[CMD 2001] team={spawn['team']} slot={spawn['slot']} "
                  f"x={spawn['x']} y={spawn['y']} z={spawn['z']} entity={ent_id}")

        # Session runs until the match is finished (cmd 103) or the server goes silent;
        # pings continue in ping_task, consume_task handles all incoming packets.
        while not st["stop_bg"].is_set():
            await asyncio.sleep(1.0)
            if time.time() - st["last_rx"] > MATCH_IDLE_TIMEOUT:
                warn(f"nothing received for {MATCH_IDLE_TIMEOUT:.0f}s - closing the UDP session (pings stop)")
                return "idle"
        return "finished" if st["finished"] else None

    finally:
        st["stop_bg"].set(); st["stop_recv"].set()
        for t in (recv_task, consume_task, ping_task, move_task_holder[0]):
            if t:
                try: t.cancel()
                except Exception: pass
        try: sock.close()
        except Exception: pass


def parse_addr(s):
    if not s: return None, None
    s = str(s).strip()
    if ":" in s:
        h, p = s.rsplit(":", 1)
        try: return h, int(p)
        except ValueError: return h, None
    return s, None

def is_placeholder_host(h):
    if not h or h in ("localhost", "0.0.0.0", "::1", ""): return True
    for pref in ("127.", "10.", "192.168.", "169.254."):
        if h.startswith(pref): return True
    if h.startswith("172."):
        try:
            if 16 <= int(h.split(".")[1]) <= 31: return True
        except: pass
    return False


async def run_pipeline(uid, password, *, server_override="", mode_override=None):

    oid, at = oauth(uid, password)
    ok("Authentication Success -- Access Token")

    info("Sending Major Login")
    jwt, sk, siv, acc_id, kts = major_login(oid, at, "4")

    info("Sending Get Login Data")
    gld = get_login_data(jwt, oid, "4")

    ok("Login Data Received Successfully")
    ok(f"Account ID: {acc_id}")
    ok(f"Region: {gld['region']}")

    ms_plain = patch_account_id(MATCH_START_DECRYPTED_HEX, str(acc_id))

    writer, fr = await tcp_open_and_auth(
        gld['online'], sk, siv, jwt, acc_id,
        kts, gld['region'], ms_plain
    )

    stop_tcp = asyncio.Event()
    hb_task = asyncio.create_task(
        tcp_heartbeat_loop(writer, sk, siv, stop_tcp, TCP_HEARTBEAT_INTERVAL)
    )

    try:
        info("Connecting To Match Server")
        found = await tcp_wait_for_0300(writer, fr, sk, siv)
        if not found:
            err("Match Not Found")
            return
        ok("Match Found Successfully")

        if server_override:
            found["server"] = server_override

        host, port = parse_addr(found["server"])
        if is_placeholder_host(host):
            if not server_override:
                err(f"placeholder {host!r}")
                return
            host, port = parse_addr(server_override)
        if not port:
            port = 10018

        await udp_session(
            host=host,
            port=port,
            key_hex=found["udp_key"],
            token=found["token"],
            player_id=int(acc_id),
            match_id=int(found["match_id"]),
            mask=found["mask"],
            extra448=found.get("extra448"),
            mode_override=mode_override
        )
    finally:
        stop_tcp.set()
        try:
            await asyncio.wait_for(hb_task, timeout=2.0)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            hb_task.cancel()
        try:
            writer.close()
            await writer.wait_closed()
        except:
            pass


def _clean(s): return (s or "").strip().replace("\n","").replace("\r","").replace(" ","")


def _prompt():
    uid = _clean(input("[+] UID      : "))
    if not uid:
        print("[!] UID required"); sys.exit(1)

    pw = _clean(input("[+] PASSWORD : "))
    if not pw:
        print("[!] Password required"); sys.exit(1)

    return uid, pw


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="")
    ap.add_argument("--udp-only", action="store_true",
                    help="skip login/TCP: join UDP directly "
                         "(needs --key --mask --server --player --match)")
    ap.add_argument("--key"); ap.add_argument("--mask")
    ap.add_argument("--player"); ap.add_argument("--match")
    ap.add_argument("--mode", default=None,
                    help="override cmd-448 mode id (default: from 0300, e.g. 62)")
    args = ap.parse_args()

    try: mode_override = int(args.mode, 0) & 0xFF if args.mode else None
    except ValueError: mode_override = None

    if args.udp_only:
        if not (args.key and args.mask and args.server
                and args.player and args.match):
            print("--udp-only needs --key --mask --server --player --match")
            sys.exit(1)
        host, port = parse_addr(args.server)
        try:
            asyncio.run(udp_session(
                host=host, port=port or 10018,
                key_hex=args.key, token="",
                player_id=int(args.player), match_id=int(args.match),
                mask=args.mask, extra448=None,
                mode_override=mode_override, variant53=True,
            ))
        except KeyboardInterrupt:
            print("\nstopped (Ctrl-C)")
        return

    uid, pw = _prompt()
    try:
        asyncio.run(run_pipeline(uid, pw,
                                 server_override=args.server,
                                 mode_override=mode_override))
    except KeyboardInterrupt:
        print("\nstopped (Ctrl-C)")


if __name__ == "__main__":
    main()