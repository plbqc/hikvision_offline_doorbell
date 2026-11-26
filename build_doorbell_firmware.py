#!/usr/bin/env python3
"""
build_doorbell_firmware.py
==========================
Patch a genuine Hikvision/EZVIZ doorbell firmware (.dav) so that a physical
button press emits a single local UDP packet to a destination of your choice --
fully offline, no EZVIZ cloud.

    genuine .dav  --->  [ unpack | patch seg3 | repack ]  --->  patched .dav

SUPPORTED FIRMWARE (auto-detected)
----------------------------------
    DS-HD1        DS-HD1 / HSDB2 class (Hik), build "Mar 21 2020" (seg3 0x60a000)
    DS-HD1-2021   DS-HD1 / HSDB2 class (Hik), build "Nov  1 2021" (seg3 0x609000)
    CS-DB1-2020   EZVIZ CS-DB1-A0-1B3WPFR,    build "Sep  4 2020" (seg3 0x5de000)
    CS-DB1-2021   EZVIZ CS-DB1-A0-1B3WPFR,    build "Oct 11 2021" (seg3 0x5de000)

Each profile below carries the addresses that were reverse-engineered for that
exact build. The script auto-detects which one the input .dav is (by seg3 size +
build-date marker), confirms every offset it touches, and refuses anything it
does not recognise. Use --profile to force one, --list-profiles to see them.

HOW THE PATCH WORKS (identical across all profiles)
---------------------------------------------------
The .dav is an SWKH container holding app.img + res.bin + mcu.bin + arc.bin.
app.img = bootstrap.bin + a 16-byte lzo subheader + an lzop(-9) compressed
"seg3" (the main RT-Thread application). seg3 loads linearly at `base`, so

        VA = base + file_offset_in_seg3

The doorbell button is a CALL event (not an alarm/motion event -- early builds
wrongly hooked the alarm path and never fired). On each press the firmware
builds a "call picture" JSON report in a function we call MakeJsonReportCallPicReq
(it references the keys callingId / customInfo / devSerial / timestamp / ...).
That function is entered on every press *regardless of internet connectivity*
(verified on DS-HD1 with the WAN fully blocked). Its first instruction is
`mov ip, sp`; we overwrite it with a branch to a small hand-written stub placed
in seg3's unused tail padding. The stub:

        socket(AF_INET, SOCK_DGRAM, 0)
        connect( <DEST_IP>:<DEST_PORT> )
        send( "<PAYLOAD>\n" )
        close()

then replays the overwritten `mov ip, sp` and branches back to entry+4, so the
original function runs normally (correct `lr`, no crash, no boot loop).

Entry is reached via `b` (not `bl`) so the caller's `lr` is preserved; the stub
saves/restores r0-r10,ip,lr around the beacon. The CALL function's prologue
shape (`mov ip,sp` / `push {...,ip,lr,pc}` / `sub fp,ip,#4`) is the same on all
four builds, so the one stub template works for all.

ADDING A NEW FIRMWARE
---------------------
Add a PROFILES entry with: base, seg3 length, bootstrap size, the CALL function
VA (first insn must be `mov ip,sp`), a free zero-filled hook VA, the four helper
VAs (socket/connect/send/close), and the build-date marker + offset. The RE
recipe that produced the CS-DB1 values is written up in the project README
(anchor-string xref for the CALL fn; branch-masked signature match for the
helpers; pointer-vote for the load base).

DEPENDENCIES
------------
    pip install keystone-engine capstone
    lzop            (CLI, e.g. `apt install lzop` / `brew install lzop`)
    hikfw.py        (ships next to this script)

USAGE
-----
    python3 build_doorbell_firmware.py \
        --in  CS-DB1-A0-1B3WPFR_2021_11_01.dav \
        --out cs-db1_2021_patched.dav \
        --dest-ip 10.0.1.2 --dest-port 4000 \
        --payload DOORBELL_PRESS
"""
import argparse, os, struct, subprocess, sys, tempfile, shutil, ipaddress

HERE = os.path.dirname(os.path.abspath(__file__))

SUBHDR_MAGIC = 0xa7b4c9f8
LZOP_MAGIC   = bytes([0x89, 0x4c, 0x5a, 0x4f, 0x00, 0x0d, 0x0a, 0x1a, 0x0a])
MOV_IP_SP    = bytes.fromhex('0dc0a0e1')     # `mov ip, sp` -- the overwritten entry insn
HOOK_MAXLEN  = 0xC0                            # stub+payload must fit in the hook landing area

# ---------------------------------------------------------------------------
# Per-firmware profiles. Every address was RE'd from that exact stock build.
# All offsets are asserted at patch time; a mismatch aborts before writing.
# ---------------------------------------------------------------------------
PROFILES = {
    'DS-HD1': dict(
        desc      = 'DS-HD1 / HSDB2 class (Hik), build "Mar 21 2020"',
        base      = 0xa00af000,
        seg3_len  = 0x60a000,
        bootstrap = 0xB0000,
        target_va = 0xa04b597c,        # MakeJsonReportCallPicReq (CALL path)
        hook_va   = 0xa06b7100,        # free zero-filled tail padding
        sym_socket  = 0xa0232a34,
        sym_connect = 0xa0232854,
        sym_send    = 0xa021455c,
        sym_close   = 0xa0214470,
        marker_off  = 0x3e900,
        marker      = b'Mar 21 2020',
        # chime control (RE'd): voice_play(index) drives the doorbell SPEAKER;
        # ring_1.aac is index 0x15. relay_calls = the `bl`s that pulse the wired/
        # mechanical chime relay; speaker_call = the `bl voice_play` for the ring.
        voice_play   = 0xa042a27c,
        ring_index   = 0x15,
        chime_dispatcher = 0xa0265724,   # runs on the INSTANT press path (fires the mechanical chime)
        press_handler = 0xa0265804,       # recv_bsp_cmd: instant press handler (fires regardless of chime)
        relay_calls  = [0xa02656f4, 0xa0265710],
        speaker_call = 0xa0265768,
    ),
    'DS-HD1-2021': dict(
        desc      = 'DS-HD1 / HSDB2 class (Hik), build "Nov  1 2021"',
        base      = 0xa00af000,
        seg3_len  = 0x609000,
        bootstrap = 0xB0000,
        target_va = 0xa04b4f4c,        # MakeJsonReportCallPicReq (CALL path)
        hook_va   = 0xa06b7000,        # free zero tail page (file 0x608000, 0x1000 free to end)
        sym_socket  = 0xa0231ce4,
        sym_connect = 0xa0231b04,
        sym_send    = 0xa021380c,
        sym_close   = 0xa0213720,
        marker_off  = 0x3e8a0,
        marker      = b'Nov  1 2021',
        voice_play   = 0xa042984c,
        ring_index   = 0x15,
        chime_dispatcher = 0xa02649d4,
        press_handler = 0xa0264ab4,       # recv_bsp_cmd: instant press handler
        relay_calls  = [0xa02649a4, 0xa02649c0],
        speaker_call = 0xa0264a18,
    ),
    'CS-DB1-2020': dict(
        desc      = 'EZVIZ CS-DB1-A0-1B3WPFR, build "Sep  4 2020"',
        base      = 0xa00b1000,
        seg3_len  = 0x5de000,
        bootstrap = 0xB2000,
        target_va = 0xa046e3dc,
        hook_va   = 0xa068e000,        # tail zero page (file 0x5dd000, 0x1000 free)
        sym_socket  = 0xa027c3ec,
        sym_connect = 0xa027c20c,
        sym_send    = 0xa025de60,
        sym_close   = 0xa025dd74,
        marker_off  = 0x3a900,
        marker      = b'Sep  4 2020',
        voice_play   = 0xa03e17e4,
        ring_index   = 0x15,
        chime_dispatcher = 0xa027df90,
        press_handler = 0xa027e0a0,
        relay_calls  = [0xa027df50, 0xa027df6c],
        speaker_call = 0xa027e034,
    ),
    'CS-DB1-2021': dict(
        desc      = 'EZVIZ CS-DB1-A0-1B3WPFR, build "Oct 11 2021"',
        base      = 0xa00b1000,
        seg3_len  = 0x5de000,
        bootstrap = 0xB2000,
        target_va = 0xa046ecbc,
        hook_va   = 0xa068e000,
        sym_socket  = 0xa027cac4,
        sym_connect = 0xa027c8e4,
        sym_send    = 0xa025e538,
        sym_close   = 0xa025e44c,
        marker_off  = 0x3a900,
        marker      = b'Oct 11 2021',
        voice_play   = 0xa03e20c8,
        ring_index   = 0x15,
        chime_dispatcher = 0xa027e668,
        press_handler = 0xa027e778,
        relay_calls  = [0xa027e628, 0xa027e644],
        speaker_call = 0xa027e70c,
    ),
}

NOP = bytes.fromhex('0000a0e1')      # mov r0, r0  (ARM no-op)
HOOK_SLOT = 0xC0                      # each hook stub gets its own 0xC0 slot in the padding page


def p_target_file(p):  return p['target_va'] - p['base']
def p_hook_file(p):    return p['hook_va']   - p['base']
def p_marker_stock(p): return p['marker']


def _ks():
    from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM, KS_MODE_LITTLE_ENDIAN
    return Ks(KS_ARCH_ARM, KS_MODE_ARM | KS_MODE_LITTLE_ENDIAN)


def build_beacon_stub(p, landing_va, dest_ip, dest_port, payload, beacon_target):
    """Stub that fires one UDP beacon, then returns to beacon_target+4.
    beacon_target = MakeJsonReportCallPicReq (default; ~2-3 s after press, but always
    fires offline regardless of chime settings) or press_handler/recv_bsp_cmd
    (instant, fires on the press before any chime decision)."""
    ks = _ks()
    msg = payload.encode() if isinstance(payload, str) else payload
    if not msg.endswith(b'\n'):
        msg += b'\n'
    msg += b'\x00'
    msglen = len(msg) - 1
    port_be = struct.pack('>H', dest_port)
    sa_w0 = struct.unpack('<I', bytes([0, 2]) + port_be)[0]
    sa_w1 = struct.unpack('<I', ipaddress.IPv4Address(dest_ip).packed)[0]
    tgt = beacon_target

    def assemble(msgp_va):
        asm = f"""
        mov   ip, sp
        push  {{r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, ip, lr}}
        mov   r0, #2
        mov   r1, #2
        mov   r2, #0
        bl    #{p['sym_socket']}
        cmp   r0, #0
        blt   done
        mov   r5, r0
        sub   sp, sp, #0x10
        ldr   r1, sa0
        str   r1, [sp]
        ldr   r1, sa1
        str   r1, [sp, #4]
        mov   r1, #0
        str   r1, [sp, #8]
        str   r1, [sp, #0xc]
        add   r1, sp, #0
        mov   r2, #0x10
        mov   r0, r5
        bl    #{p['sym_connect']}
        add   sp, sp, #0x10
        cmp   r0, #0
        bne   closef
        mov   r0, r5
        ldr   r1, msgp
        mov   r2, #{msglen}
        bl    #{p['sym_send']}
    closef:
        mov   r0, r5
        bl    #{p['sym_close']}
    done:
        pop   {{r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, ip, lr}}
        b     #{tgt + 4}
    sa0:  .word {sa_w0}
    sa1:  .word {sa_w1}
    msgp: .word {msgp_va}
        """
        return bytes(ks.asm(asm, landing_va)[0])

    code = assemble(landing_va)
    stub = assemble(landing_va + len(code)) + msg
    assert len(stub) <= HOOK_SLOT, f"beacon stub too big: {len(stub)} > {HOOK_SLOT}"
    return stub


def build_ring_stub(p, landing_va):
    """Stub (for the chime-dispatcher hook) that plays voice/ring_1.aac on the SPEAKER
    via voice_play(ring_index), then returns to dispatcher+4. The dispatcher is on the
    INSTANT press path (it's what fires the mechanical chime), so the ring is prompt."""
    ks = _ks()
    tgt = p['chime_dispatcher']
    asm = f"""
        mov   ip, sp
        push  {{r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, ip, lr}}
        mov   r0, #{p['ring_index']}
        bl    #{p['voice_play']}
        pop   {{r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, ip, lr}}
        b     #{tgt + 4}
    """
    stub = bytes(ks.asm(asm, landing_va)[0])
    assert len(stub) <= HOOK_SLOT, f"ring stub too big: {len(stub)} > {HOOK_SLOT}"
    return stub


def place_hook(seg3, base, target_va, landing_va, stub):
    """Overwrite target's first insn (`mov ip,sp`) with `b landing`, put the stub at
    landing. The stub replays `mov ip,sp` and returns to target+4 (lr preserved)."""
    tfile = target_va - base
    hfile = landing_va - base
    assert seg3[tfile:tfile + 4] == MOV_IP_SP, \
        f"hook target {target_va:#x} entry is not `mov ip,sp` -- wrong firmware/profile"
    assert seg3[hfile:hfile + len(stub)] == b'\x00' * len(stub), \
        f"hook landing {landing_va:#x} is not free (zeros) -- wrong firmware/profile"
    seg3[hfile:hfile + len(stub)] = stub
    br = bytes(_ks().asm(f"b #{landing_va}", target_va)[0])
    seg3[tfile:tfile + 4] = br


def detect_profile(seg3):
    """Pick the profile whose seg3 size + build-date marker match this image."""
    hits = []
    for name, p in PROFILES.items():
        if len(seg3) != p['seg3_len']:
            continue
        mo = p['marker_off']; mk = p['marker']
        if seg3[mo:mo + len(mk)] == mk:
            hits.append(name)
    if len(hits) == 1:
        return hits[0]
    if not hits:
        return None
    raise SystemExit(f"ambiguous firmware: matched {hits}; pass --profile")


def nop_call(seg3, base, va, what):
    """NOP a `bl`/`b` call site (replace with mov r0,r0). Asserts it's a branch."""
    off = va - base
    w = struct.unpack('<I', bytes(seg3[off:off + 4]))[0]
    assert ((w >> 24) & 0xf) in (0xA, 0xB), \
        f"{what} at {va:#x} is not a branch ({seg3[off:off+4].hex()}) -- wrong firmware/profile"
    seg3[off:off + 4] = NOP


def patch_seg3(p, seg3, dest_ip, dest_port, payload, set_marker, do_beacon=True,
               force_ring=False, disable_mechanical=False, disable_ring=False,
               instant_beacon=True):
    seg3 = bytearray(seg3)
    tfile, hfile = p_target_file(p), p_hook_file(p)
    assert len(seg3) == p['seg3_len'], \
        f"seg3 is {len(seg3)} bytes, expected {p['seg3_len']:#x} for {p['_name']}"

    # silence the wired/mechanical chime relay on press (NOP the relay-pulse calls)
    if disable_mechanical:
        for va in p['relay_calls']:
            nop_call(seg3, p['base'], va, "relay call")

    # silence the firmware's own speaker ring on press (NOP the voice_play call)
    if disable_ring:
        sc = p.get('speaker_call')
        if sc is None:
            raise SystemExit(f"--disable-ring not mapped for {p['_name']}")
        nop_call(seg3, p['base'], sc, "speaker-ring call")

    # optional cosmetic build-date marker (keep it date-SHAPED and same length:
    # a non-date value here bricked an early DS-HD1 build via a boot parser)
    if set_marker:
        mo, mk = p['marker_off'], p['marker']
        assert seg3[mo:mo + len(mk)] == mk, "build-date marker not where expected"
        assert len(set_marker) == len(mk), \
            f"marker must be exactly {len(mk)} chars (got {len(set_marker)})"
        seg3[mo:mo + len(mk)] = set_marker.encode()

    # Independent hooks, each in its own slot of the padding page:
    #   beacon  -> hooks MakeJsonReportCallPicReq (fires when the call report builds)
    #   force-ring -> hooks the chime dispatcher (the INSTANT press path), so the
    #                 speaker ring is prompt instead of lagging the report.
    slot = 0
    if do_beacon:
        la = p['hook_va'] + slot * HOOK_SLOT
        beacon_target = p['press_handler'] if instant_beacon else p['target_va']
        place_hook(seg3, p['base'], beacon_target, la,
                   build_beacon_stub(p, la, dest_ip, dest_port, payload, beacon_target))
        slot += 1
    if force_ring:
        la = p['hook_va'] + slot * HOOK_SLOT
        place_hook(seg3, p['base'], p['chime_dispatcher'], la, build_ring_stub(p, la))
        slot += 1

    return bytes(seg3)


def find_subheader(appimg):
    """Locate the real lzo subheader (magic, hdrlen==16, flag==1, lzop data at +16).
    Returns (bootstrap_size, lzolen). Firmware-agnostic."""
    needle = struct.pack('<I', SUBHDR_MAGIC)
    i = 0
    while True:
        j = appimg.find(needle, i)
        if j < 0:
            raise SystemExit("no lzo subheader found in app.img")
        if j + 16 <= len(appimg):
            m, hl, lzolen, flag = struct.unpack('<4I', appimg[j:j + 16])
            if hl == 16 and flag == 1 and appimg[j + 16:j + 16 + len(LZOP_MAGIC)] == LZOP_MAGIC:
                return j, lzolen
        i = j + 1


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--in', dest='infile', help='genuine .dav (DS-HD1 or CS-DB1 class)')
    ap.add_argument('--out', dest='outfile', help='patched .dav to write')
    ap.add_argument('--dest-ip', default='10.0.2.1', help='beacon destination IP')
    ap.add_argument('--dest-port', type=int, default=40000, help='beacon destination UDP port')
    ap.add_argument('--payload', default='DOORBELL_PRESS', help='beacon payload string (\\n appended)')
    ap.add_argument('--marker', default='',
                    help='build-date string to stamp (must match the profile marker length and '
                         'stay date-shaped). Default: leave the stock date untouched.')
    ap.add_argument('--profile', choices=list(PROFILES), help='force a firmware profile (default: auto-detect)')
    ap.add_argument('--force-ring', action='store_true',
                    help='play voice/ring_1.aac on the doorbell SPEAKER on every press '
                         '(press hook calls voice_play). EZVIZ ships the speaker ring OFF; this forces it.')
    ap.add_argument('--disable-mechanical', action='store_true',
                    help='silence the wired/mechanical chime relay on press (NOP the relay-pulse calls)')
    ap.add_argument('--disable-ring', action='store_true',
                    help="silence the firmware's own doorbell speaker ring on press "
                         '(NOP the voice_play call; other voice prompts keep working)')
    ap.add_argument('--report-beacon', action='store_true',
                    help='fallback: hook the beacon on the call-report function (MakeJsonReportCallPicReq) '
                         'instead of the instant press handler. Fires ~2-3 s after the press and in a burst '
                         '(needs the relay de-dupe). Default is the instant press handler (recv_bsp_cmd): '
                         'one packet, at press time, independent of chime settings.')
    ap.add_argument('--no-beacon', action='store_true',
                    help='skip the UDP press-beacon patch (e.g. a chime-only image)')
    ap.add_argument('--list-profiles', action='store_true', help='print supported firmware profiles and exit')
    ap.add_argument('--hikfw', default=os.path.join(HERE, 'hikfw.py'))
    ap.add_argument('--keep-tmp', action='store_true')
    args = ap.parse_args()

    if args.list_profiles:
        for name, p in PROFILES.items():
            print(f"{name:14} {p['desc']}")
            print(f"{'':14} base={p['base']:#x} seg3={p['seg3_len']:#x} "
                  f"call_fn={p['target_va']:#x} hook={p['hook_va']:#x}")
        return
    if not args.infile or not args.outfile:
        ap.error('--in and --out are required (unless --list-profiles)')
    if args.no_beacon and not (args.force_ring or args.disable_mechanical or args.disable_ring):
        ap.error('--no-beacon with nothing else to do; add --force-ring / --disable-mechanical / --disable-ring')

    tmp = tempfile.mkdtemp(prefix='dbfw_')
    try:
        up = os.path.join(tmp, 'unpacked')
        run(['python3', args.hikfw, 'unpack', args.infile, '-o', up])
        appimg = open(os.path.join(up, 'app.img'), 'rb').read()

        boot_off, lzolen = find_subheader(appimg)
        boot = appimg[:boot_off]
        lzo  = appimg[boot_off + 16:boot_off + 16 + lzolen]

        lzo_path = os.path.join(tmp, 'seg3.lzo'); open(lzo_path, 'wb').write(lzo)
        seg3_path = os.path.join(tmp, 'seg3.bin')
        run(['lzop', '-d', '-f', '-o', seg3_path, lzo_path])
        seg3 = open(seg3_path, 'rb').read()

        name = args.profile or detect_profile(seg3)
        if name is None:
            raise SystemExit(
                f"unrecognised firmware (seg3={len(seg3):#x}, no known build-date marker). "
                f"Supported: {', '.join(PROFILES)}. Add a profile or pass --profile.")
        p = dict(PROFILES[name]); p['_name'] = name
        if p['bootstrap'] != boot_off:
            print(f"note: bootstrap at {boot_off:#x} (profile expected {p['bootstrap']:#x})", file=sys.stderr)
        print(f"firmware profile: {name}  ({p['desc']})")

        seg3p = patch_seg3(p, seg3, args.dest_ip, args.dest_port, args.payload, args.marker,
                           do_beacon=not args.no_beacon, force_ring=args.force_ring,
                           disable_mechanical=args.disable_mechanical, disable_ring=args.disable_ring,
                           instant_beacon=not args.report_beacon)
        seg3p_path = os.path.join(tmp, 'seg3_patched.bin'); open(seg3p_path, 'wb').write(seg3p)

        run(['lzop', '-9', '-f', '-o', seg3p_path + '.lzo', seg3p_path])
        lzo2 = open(seg3p_path + '.lzo', 'rb').read()
        appimg2 = boot + struct.pack('<4I', SUBHDR_MAGIC, 16, len(lzo2), 1) + lzo2
        open(os.path.join(up, 'app.img'), 'wb').write(appimg2)

        run(['python3', args.hikfw, 'repack', up, '-o', args.outfile])
        print(f"wrote {args.outfile} ({os.path.getsize(args.outfile)} bytes)")
        if not args.no_beacon:
            instant = not args.report_beacon
            bt = p['target_va'] if args.report_beacon else p['press_handler']
            print(f"beacon: {args.payload}\\n -> {args.dest_ip}:{args.dest_port}  "
                  f"(hooks {'recv_bsp_cmd (instant, one packet)' if instant else 'call-report (delayed, burst)'} {bt:#x})")
        if args.force_ring:
            print(f"force-ring: chime dispatcher {p['chime_dispatcher']:#x} hooked -> "
                  f"voice_play({p['ring_index']:#x}) plays ring_1.aac on the speaker at press time")
        if args.disable_mechanical:
            print(f"disable-mechanical: relay chime calls NOP'd "
                  f"({', '.join(hex(v) for v in p['relay_calls'])})")
        if args.disable_ring:
            print(f"disable-ring: speaker-ring call NOP'd ({p['speaker_call']:#x})")
        v = run(['python3', args.hikfw, 'verify', args.outfile]).stdout
        print(v.strip().splitlines()[0] if v.strip() else 'verified')
    finally:
        if args.keep_tmp:
            print('tmp kept at', tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
