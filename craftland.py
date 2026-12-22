#!/usr/bin/env python3
"""
craftland.py - Craftland (mode 53) full pipeline

    UID → Password → Map Code
        ↓
    OAuth → MajorLogin → GetLoginData
        ↓
    Build match-start packet (map code injected)
        ↓
    Send to online server  (opcode 0e14)
        ↓
    Wait for UDP info frame  (0300 / 0e00)
        ↓
    Start UDP task (HELLO → 3043×2 → 3044/3045 → 448 → ping@1s)
    → movement auto-starts when CMD 2001 spawn arrives

    python craftland.py
    python craftland.py --uid X --password Y --map CODE
    python craftland.py --start-opcode 0e14

Every server frame is saved to craftland_frames.txt (opcode + plain hex),
so a missing key frame can be checked afterwards.

Needs main.py, RishuXMaJor.py, RishuxImp.py in the same folder.
"""
import asyncio, argparse, getpass, re, sys, time
import RishuXMaJor as R
from RishuXMaJor import (
    oauth, major_login, get_login_data, patch_account_id, tcp_open_and_auth,
    tcp_heartbeat_loop, parse_proto, first, to_str, to_int,
    hdr, ok, info, warn, err,
)
from RishuxImp import TCP_HEARTBEAT_INTERVAL
import main as M

# ── movement lives inside M.udp_session() (main.py) ──
if not (hasattr(M, 'build_move_packet') and hasattr(M, 'build_move_body')):
    print("[!] main.py does not contain movement support.")
    print("    Update main.py with the movement-patched version, then rerun.")
    print("    (movement runs inside M.udp_session → this file already calls it)\n")

OLD_MAP = b"DBBC9C2B20468C21FA6EDBD7E4C29EFE1052"
DEFAULT_MAP = "70DD57F2984302D9B51FB60660C6EF96Q476"

MATCH_START_53_HEX = (
    "083312f40a080112244442424339433242323034363843323146413645444244374534433239454645313035322a0901"
    "090a12192022272930064202656e70017af0090a19494e4449415f4e4f54494e49543f31393134373139303335321082"
    "011ab9037f585e501001094d5607035c07040c52065803050d055f01545006065c04540255000406055056581206054d"
    "7c5c42414a18091d061d1208034e05557e7b02586c40637e78674a467b67597d750f770a607802707c0a1700457b5f67"
    "52765a7c4d7b657e7654547776405a79555e5b5b535460470412515b5f4d1e617d1e7749410648666b66420540445c4b"
    "5b4166124b7a4d4409607e7f5f446b1e440d0e1308024b5e704d6067455773435d6d515d097a664118066c7a436e4377"
    "766b081008454500641e5262601a69097d426d5e4252437b5e4a1b771a584c42780c11074f747853735e49415379591c"
    "094b7060077c4e404a7259575e0662790c1a084e0259654c57444d657b42787354680f404678626f437f6d7f5173640a"
    "1700014d7a4f797a4a660751090159007d49567f5c43606860425464615c090c14074d711a035160630875411f035f05"
    "5a6306514c1a58077612771962030d1a054b52487e50457f6a7108606e01436868740060445a1e444e067e7477081002"
    "094d46730712505b477d5775435c61654b43470404487702425d7e4e700f16064c5647445d795f5f597441524c5c1c60"
    "765141517f62471608636e46042204795b5f5c300c3a1a1305424a42000601030815137d5f5d58536a7f595b725f5152"
    "524208312e3133342e3231480350015ae10503626253513634614174746e53417456324b796f566c5538307555493047"
    "45586b56484865494c6e674a354f324f48436549776472635a5a4c6d662f4c4f74546339487966536954386c52625279"
    "48795938526e6d634b714c4e52324f2b4d4d7965555a305a616730686443576447496f32563236367774775152705569"
    "5744354b327a6933466649566e73515a552f7a4a4d65624267506a7a4a6f717162664369425358674732774e507a7663"
    "733264486b65383869702f424f73544f62354f4e31394e5867314d412f336e584d47434f64724a4b482b4332512f3178"
    "485336447771486a535941437a556448655a7565345577347366684a5955667952354a73445167326344734f2b344e38"
    "522b306c77396f456a6e536439506a436758314a4c564f51647537376a51444574354973694738666e59632b43715355"
    "38454167356549687a6a59466b6b2b6e627a7970664745455a6c4b57586650745653427932484a475a3061627852435a"
    "792b48486578466d726b48796c4f4f456a304a58336e522b7650597961627a572f49374733672b523853663237506d38"
    "7348336f656e4e66374c6f69706a454868525955337166506562695956446d7a756a766a37773953486a6b30375a724a"
    "6c4c6137726f6e48315650623042684d554754796b732f6c6d304e6964437a4b6953306465616f772b4f2b4e37423131"
    "31577175376778742b6848544a39352b6b4237376e737657445051746d73716a6c545653495a364932394d79434c7837"
    "6c4d33736251484c7a5552596e72614b454352676474396f5946766e493247727837456f63706670427a433261636761"
    "52545a57786a69365441464674487368596b5569666f3931666e505933535875317a72374b4454686c68543675547645"
    "415261785430384576574266356d4d6c465a2f3934345176475362474144616e3538367758534e726b49616f4952446f"
    "5158466a32346c4d5475704d4c3555394d30762f4a3241396b622f534f7a4e38673d3d8a01430a1043726166746c616e"
    "645f536561726368122f2346524545464952454442424339433242323034363843323146413645444244374534433239"
    "454645313035322f31"
)

SERVER_RE = re.compile(rb"((?:\d{1,3}\.){3}\d{1,3}):(\d{2,5})")
HEX32_RE  = re.compile(rb"(?<![0-9A-Za-z])([0-9A-Fa-f]{32})(?![0-9A-Za-z])")
MASK_RE   = re.compile(rb"(?<!\d)([0-4]{5})(?!\d)")


# ============================================================
# MATCH-START PACKET BUILDER
# ============================================================
def match_start_plain(my_uid, map_code):
    """Build the 0e14 plaintext for Craftland.
    The map code appears twice inside the template:
      • field 2   (36 raw chars)  → room's map asset id
      • field 17  ("#FREEFIRE<code>/1") → matchmaker search query
    Both are replaced at once (same length → protobuf lengths stay valid)."""
    if len(map_code) != 36:
        raise SystemExit("map code must be 36 characters (without #FREEFIRE)")
    raw = bytes.fromhex("".join(MATCH_START_53_HEX))
    assert raw.count(OLD_MAP) == 2, "template changed"
    raw = raw.replace(OLD_MAP, map_code.encode())
    return patch_account_id(raw.hex(), str(my_uid))


def _dicts(o):
    if isinstance(o, dict):
        yield o
        for v in o.values():
            for it in (v if isinstance(v, list) else [v]):
                yield from _dicts(it)


def find_udp_info(payload, map_code):
    """UDP key / mask / server inside a server frame (0300 or 0e00).
    The map code is 32 hex chars, so it's excluded from key candidates."""
    ip = SERVER_RE.search(payload)
    mask = next((m.group(1).decode() for m in MASK_RE.finditer(payload)
                 if set(m.group(1)) == set(b"01234")), None)
    keys = [k.group(1).decode() for k in HEX32_RE.finditer(payload)
            if k.group(1).decode().upper() not in map_code.upper()]
    if not (ip and mask and keys):
        return None
    out = {"server": "%s:%s" % (ip.group(1).decode(), ip.group(2).decode()),
           "udp_key": keys[0], "mask": mask, "match_id": 0}
    for off in range(0, 12):
        try: top = parse_proto(payload[off:])
        except Exception: continue
        for d in _dicts(top):
            if to_str(first(d, 3)).upper() == out["udp_key"].upper():
                mid = to_int(first(d, 1), 0)
                if mid > 10 ** 15: out["match_id"] = mid
        if out["match_id"]: break
    return out


def big_ints(payload):
    """Every protobuf varint > 1e15 in a frame, as (path, value) — match-id candidates."""
    out = []
    def walk(d, path):
        for k, v in d.items():
            for it in (v if isinstance(v, list) else [v]):
                if isinstance(it, dict): walk(it, path + f"f{k}.")
                elif isinstance(it, int) and it > 10 ** 15:
                    out.append((path + f"f{k}", it))
    for off in range(0, 12):
        try: top = parse_proto(payload[off:])
        except Exception: continue
        if top:
            walk(top, ""); break
    return out


def room_match_id(payload):
    """Craftland room frame (0e00): match id candidate = f5.f31"""
    for off in range(0, 12):
        try: top = parse_proto(payload[off:])
        except Exception: continue
        sub = first(top, 5)
        if isinstance(sub, dict):
            v = to_int(first(sub, 31), 0)
            if v > 10 ** 15: return v
    return 0


# ============================================================
# PIPELINE
# ============================================================
async def run(uid, pw, map_code, start_opcode, server_override, match_override, wait):

    # ── STEP 1: OAuth ──────────────────────────────────────────
    hdr("STEP 1 · OAuth")
    oid, at = oauth(uid, pw)
    ok("Authentication Success — Access Token received")

    # ── STEP 2: MajorLogin ────────────────────────────────────
    hdr("STEP 2 · MajorLogin")
    jwt, sk, siv, acc_id, kts = major_login(oid, at, "4")
    ok(f"Session keys loaded  account_id={acc_id}")

    # ── STEP 3: GetLoginData ──────────────────────────────────
    hdr("STEP 3 · GetLoginData")
    gld = get_login_data(jwt, oid, "4")
    ok(f"Online server : {gld['online']}")
    ok(f"Nickname      : {gld.get('nickname') or '-'}")
    ok(f"Region        : {gld['region']}")

    # ── STEP 4: BUILD MATCH-START PACKET ──────────────────────
    hdr("STEP 4 · Build match-start packet (map code injected)")
    info(f"Map code      : #FREEFIRE{map_code}")
    ms = match_start_plain(acc_id, map_code)
    ok(f"Match-start plaintext built ({len(ms)} B)")

    # ── STEP 5: SEND MATCH-START TO ONLINE SERVER ────────────
    hdr(f"STEP 5 · Connect online + send match-start (opcode {start_opcode})")
    writer, fr = await tcp_open_and_auth(
        gld["online"], sk, siv, jwt, acc_id, kts, gld["region"], ms,
        start_opcode=start_opcode,
    )
    if not writer:
        err("Online TCP auth failed"); return
    ok(f"Match-start sent → waiting for server reply")

    stop = asyncio.Event()
    hb   = asyncio.create_task(
        tcp_heartbeat_loop(writer, sk, siv, stop, TCP_HEARTBEAT_INTERVAL)
    )

    found    = None
    room_mid = 0
    cands    = []
    try:
        # ── STEP 6: WAIT FOR UDP INFO FRAME ──────────────────
        hdr(f"STEP 6 · Wait for UDP server info (timeout {wait:.0f}s)")
        t0  = time.time()
        log = open("craftland_frames.txt", "w")
        while time.time() - t0 < wait and not found:
            fm = await fr.next_frame(timeout=2)
            if not fm: continue
            op, payload = fm
            log.write(f"{op.hex()} {len(payload)} {payload.hex()}\n"); log.flush()
            print(f"  < tcp {op.hex()}  {len(payload)} B")
            if op.hex() in ("0b00", "0c00", "1e00"):
                warn("server disconnected — wrong map code / room closed / region lock")
                break
            room_mid = room_mid or room_match_id(payload)
            for path, v in big_ints(payload):
                if v not in [c[1] for c in cands]:
                    cands.append((f"{op.hex()}:{path}", v))
            found = find_udp_info(payload, map_code)

        if not found:
            err(f"No UDP info within {wait:.0f}s — see craftland_frames.txt")
            return

        ok(f"UDP server    : {found['server']}")
        ok(f"UDP key       : {found['udp_key']}")
        ok(f"Mask          : {found['mask']}")

        # ── STEP 7: START UDP TASK ───────────────────────────
        hdr("STEP 7 · Start UDP task")
        order = ([("--match", match_override)] if match_override else []) + \
                ([("key frame f1", found["match_id"])] if found["match_id"] else []) + \
                ([("room f31", room_mid)] if room_mid else []) + cands
        seen = []
        order = [c for c in order if c[1] and not (c[1] in seen or seen.append(c[1]))]
        if not order:
            err("Match ID not found — pass --match"); return
        info("Match-id candidates: " + ", ".join(f"{n}={v}" for n, v in order))

        host, port = M.parse_addr(server_override or found["server"])
        info(f"UDP target    : {host}:{port or 10018}")
        for n, mid in order:
            info(f"Trying match_id {mid}  ({n})")
            r = await M.udp_session(
                host=host, port=port or 10018,
                key_hex=found["udp_key"], token="",
                player_id=int(acc_id), match_id=int(mid), mask=found["mask"],
                variant53=True,
                extra448={
                    "device_fingerprint": map_code,
                    **({"player_name": gld["nickname"]} if gld.get("nickname") else {}),
                },
            )
            if r != "retry":
                ok("UDP session ended cleanly")
                break

    finally:
        stop.set()
        try: await asyncio.wait_for(hb, timeout=2)
        except Exception: hb.cancel()
        try: writer.close()
        except Exception: pass


# ============================================================
# PROMPTS  (UID → Password → Map Code)
# ============================================================
def _prompt_credentials(args):
    print()
    print("=" * 60)
    print("  CRAFTLAND  ·  mode 53  ·  UDP join")
    print("=" * 60)
    print()

    uid = args.uid or input("[+] UID        : ").strip()
    if not uid:
        print("[!] UID required"); sys.exit(1)

    pw = args.password or getpass.getpass("[+] Password   : ").strip()
    if not pw:
        print("[!] Password required"); sys.exit(1)

    code = args.map or input("[+] Map Code   : ").strip()
    code = re.sub(r"(?i)^#?FREEFIRE", "", code).split("/")[0].strip()
    if not re.fullmatch(r"[0-9A-Za-z]{36}", code):
        print(f"[!] Map code must be 36 letters/digits after #FREEFIRE "
              f"(got {len(code)})")
        sys.exit(1)

    print()
    print("-" * 60)
    print(f"  UID       : {uid}")
    print(f"  Password  : {'*' * len(pw)}")
    print(f"  Map Code  : #FREEFIRE{code}")
    print("-" * 60)
    return uid, pw, code


def selftest():
    p = match_start_plain(19147190352, DEFAULT_MAP)
    assert len(p) == 1401 and (b"#FREEFIRE" + DEFAULT_MAP.encode()) in p \
        and b"INDIA_NOTINIT?19147190352" in p
    p2 = match_start_plain(16102409445, DEFAULT_MAP)
    assert len(p2) == 1401 and b"INDIA_NOTINIT?16102409445" in p2


def main():
    ap = argparse.ArgumentParser(description="Craftland mode-53 UDP join")
    ap.add_argument("--uid")
    ap.add_argument("--password")
    ap.add_argument("--map", default="", help="map code, with or without #FREEFIRE")
    ap.add_argument("--start-opcode", default="0e14")
    ap.add_argument("--server", default="")
    ap.add_argument("--match", type=int, default=0)
    ap.add_argument("--wait", type=float, default=90.0)
    a = ap.parse_args()

    selftest()
    uid, pw, code = _prompt_credentials(a)

    try:
        asyncio.run(run(uid, pw, code, a.start_opcode, a.server, a.match, a.wait))
    except KeyboardInterrupt:
        print("\nstopped (Ctrl-C)")


if __name__ == "__main__":
    main()