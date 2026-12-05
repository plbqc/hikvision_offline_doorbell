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
import argparse, os, struct, subprocess, sys, tempfile, shutil, ipaddress, urllib.parse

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
        sym_fcntl   = 0xa0232c58,    # --beacon-http (unflashed); F_GETFL=3/F_SETFL=4, O_NONBLOCK=1
        sym_select  = 0xa0232238,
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
        sym_fcntl   = 0xa0231f08,    # --beacon-http (unflashed); F_GETFL=3/F_SETFL=4, O_NONBLOCK=1
        sym_select  = 0xa02314e8,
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
        sym_fcntl   = 0xa027c610,    # --beacon-http (unflashed); F_GETFL=3/F_SETFL=4, O_NONBLOCK=1
        sym_select  = 0xa027bbf8,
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
        sym_fcntl   = 0xa027cce8,    # (fd, F_GETFL=3/F_SETFL=4, arg); O_NONBLOCK=1  -- for --beacon-http
        sym_select  = 0xa027c2d0,    # (nfds, rd, wr, ex, timeout*)  -- used as a bounded sleep in the http stub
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

# EZVIZ cloud hostnames the offline device storms on (DNS + connect retries that clog the
# single-threaded lwIP stack, adding video lag). --neuter-cloud rewrites each to 127.0.0.1
# so the lookups vanish and the connect fails instantly on loopback. Same hosts across all
# builds, so this patch is firmware-agnostic (search + in-place overwrite of exact C-strings).
CLOUD_HOSTS = [b"litedev.ezvizlife.com", b"log.ezvizlife.com", b"dev.ezviz7.com",
               b"alarm.ezviz7.com", b"dev.ys7.com", b"alarm.ys7.com",
               b"devlog.ys7.com", b"time.ys7.com"]
CLOUD_REDIRECT = b"127.0.0.1"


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


HTTP_LANDING_OFF = 0x800     # http stub lives high in the hook page, clear of the 0xC0 slots


def find_post_chime_hook(seg3, base, press_handler_va, chime_dispatcher_va):
    """Locate the instruction right AFTER the `bl chime_dispatcher` inside press_handler
    (recv_bsp_cmd). Hooking there runs the beacon once the chime is already dispatched to
    the async audio task -> zero chime lag. Returns (hook_va, displaced_4_bytes).
    The displaced instruction must be position-independent (no pc-relative ldr / branch),
    because the stub replays it at a different address."""
    ph = press_handler_va - base
    # walk forward to the next function prologue to bound the search
    end = ph + 4
    while seg3[end:end + 4] != MOV_IP_SP and end < ph + 0x400:
        end += 4
    for off in range(ph, end, 4):
        w = struct.unpack('<I', bytes(seg3[off:off + 4]))[0]
        if (w >> 28) == 0xE and ((w >> 24) & 0xF) == 0xB:        # unconditional bl
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            if (base + off) + 8 + (imm << 2) == chime_dispatcher_va:
                hook_off = off + 4
                disp = bytes(seg3[hook_off:hook_off + 4])
                dw = struct.unpack('<I', disp)[0]
                # reject pc-relative ldr (bits 26-27 == 01 with Rn==pc) and any branch
                op = (dw >> 24) & 0xF
                rn = (dw >> 16) & 0xF
                is_ldr_pc = ((dw >> 26) & 0x3) == 0x1 and rn == 0xF
                if op in (0xA, 0xB) or is_ldr_pc:
                    raise SystemExit("--beacon-http: instruction after chime call is not relocatable "
                                     f"({disp.hex()}) -- HTTP beacon not supported on this build")
                return base + hook_off, disp
    raise SystemExit("--beacon-http: could not find the chime_dispatcher call in press_handler")


def build_http_beacon_stub(p, landing_va, hook_va, disp_word, dest_ip, dest_port, path, host_hdr):
    """Fire one HTTP POST to the webhook on each press, then continue the press handler.
    Non-blocking connect, then a bounded wait (select-as-sleep) to let the stack finish the
    handshake in the background, then one send and a short flush wait before close -- so a
    down HA caps the stall at ~2*sleep instead of a TCP SYN timeout, and the socket is never
    closed mid-handshake (which would RST and drop the request). Placed as a post-chime hook,
    so the chime is never delayed. Uses the firmware's own socket idiom (fcntl F_GETFL=3/
    F_SETFL=4, O_NONBLOCK=1; select 5th arg = timeout* at [sp])."""
    for s in ('sym_fcntl', 'sym_select'):
        if s not in p:
            raise SystemExit(f"--beacon-http: {p['_name']} has no {s} mapped -- use the UDP beacon on this build")
    ks = _ks()
    req = (f"POST {path} HTTP/1.0\r\nHost: {host_hdr}\r\n"
           f"Content-Length: 0\r\nConnection: close\r\n\r\n").encode()
    reqlen = len(req)
    req += b'\x00'
    port_be = struct.pack('>H', dest_port)
    sa_w0 = struct.unpack('<I', bytes([0, 2]) + port_be)[0]
    sa_w1 = struct.unpack('<I', ipaddress.IPv4Address(dest_ip).packed)[0]
    WAIT_US = 400000       # select timeout: returns instantly once the fd is ready (LAN ~1 ms);
                           # the full 400 ms only elapses if HA never answers.

    # select on fd r4 with a real fd_set (so lwIP actually waits). which='w' waits for the
    # socket to become writable (== connect complete); which='r' waits for a readable reply
    # (serves as a flush/confirm before close). 0x20 stack frame: [sp]=&tv (5th arg),
    # [sp+8..0x17]=fd_set, [sp+0x18..0x1f]=tv.
    def sel(which):
        rd = 'add   r1, sp, #8' if which == 'r' else 'mov   r1, #0'
        wr = 'add   r2, sp, #8' if which == 'w' else 'mov   r2, #0'
        return f"""
        sub   sp, sp, #0x20
        mov   r1, #0
        str   r1, [sp, #8]
        str   r1, [sp, #0xc]
        str   r1, [sp, #0x10]
        str   r1, [sp, #0x14]
        and   r2, r4, #7
        mov   r3, #1
        lsl   r3, r3, r2
        lsr   r2, r4, #3
        add   r0, sp, #8
        ldrb  r1, [r0, r2]
        orr   r1, r1, r3
        strb  r1, [r0, r2]
        mov   r1, #0
        str   r1, [sp, #0x18]
        ldr   r1, usec
        str   r1, [sp, #0x1c]
        add   r1, sp, #0x18
        str   r1, [sp]
        add   r0, r4, #1
        {rd}
        {wr}
        mov   r3, #0
        bl    #{p['sym_select']}
        add   sp, sp, #0x20
        """

    def assemble(reqp_va):
        asm = f"""
        push  {{r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, ip, lr}}
        mov   r0, #2
        mov   r1, #1
        mov   r2, #6
        bl    #{p['sym_socket']}
        cmp   r0, #0
        blt   out
        mov   r4, r0
        mov   r0, r4
        mov   r1, #3
        mov   r2, #0
        bl    #{p['sym_fcntl']}
        cmn   r0, #1
        beq   closef
        orr   r2, r0, #1
        mov   r0, r4
        mov   r1, #4
        bl    #{p['sym_fcntl']}
        sub   sp, sp, #0x10
        ldr   r1, sa0
        str   r1, [sp]
        ldr   r1, sa1
        str   r1, [sp, #4]
        mov   r1, #0
        str   r1, [sp, #8]
        str   r1, [sp, #0xc]
        mov   r0, r4
        add   r1, sp, #0
        mov   r2, #0x10
        bl    #{p['sym_connect']}
        add   sp, sp, #0x10
        {sel('w')}
        mov   r0, r4
        ldr   r1, reqp
        mov   r2, #{reqlen}
        bl    #{p['sym_send']}
        {sel('r')}
    closef:
        mov   r0, r4
        bl    #{p['sym_close']}
    out:
        pop   {{r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, ip, lr}}
        .word {disp_word}
        b     #{hook_va + 4}
    sa0:  .word {sa_w0}
    sa1:  .word {sa_w1}
    usec: .word {WAIT_US}
    reqp: .word {reqp_va}
        """
        return bytes(ks.asm(asm, landing_va)[0])

    code = assemble(landing_va)
    stub = assemble(landing_va + len(code)) + req
    if landing_va - p['hook_va'] + len(stub) > 0x1000:
        raise SystemExit("--beacon-http: stub overflows the hook page")
    return stub


def place_at(seg3, base, hook_va, landing_va, stub):
    """Overwrite the instruction at hook_va with `b landing`, put the stub at landing.
    The stub preserves regs, replays the displaced instruction, and returns to hook_va+4."""
    hf = hook_va - base
    lf = landing_va - base
    assert seg3[lf:lf + len(stub)] == b'\x00' * len(stub), \
        f"hook landing {landing_va:#x} is not free (zeros) -- wrong firmware/profile"
    seg3[lf:lf + len(stub)] = stub
    seg3[hf:hf + 4] = bytes(_ks().asm(f"b #{landing_va}", hook_va)[0])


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


def neuter_cloud_hosts(seg3):
    """Rewrite each EZVIZ cloud hostname C-string to 127.0.0.1 (NUL-padded in place).
    Matches only standalone NUL-delimited strings, so it can't clobber a substring of a
    larger string. Returns the list of (file_offset, host) patched."""
    patched = []
    for host in CLOUD_HOSTS:
        start = 0
        while True:
            i = seg3.find(host, start)
            if i < 0:
                break
            start = i + 1
            before_ok = (i == 0) or (seg3[i - 1] == 0)
            after_ok = (i + len(host) < len(seg3)) and (seg3[i + len(host)] == 0)
            if before_ok and after_ok:
                seg3[i:i + len(host)] = CLOUD_REDIRECT + b'\x00' * (len(host) - len(CLOUD_REDIRECT))
                patched.append((i, host.decode()))
    return patched


SYNC_TASK_STR = b"Sync_Task_Run\x00"
# unique log string inside lbs_connect() -- the ezDevSDK function that creates the socket to
# the LBS (litedev...:8666). Every cloud-dial path funnels through it.
LBS_CONNECT_STR = b"lbs_connect net_work_create error\x00"
# ARM, little-endian:  mov r0, #0 (e3a00000) ; bx lr (e12fff1e)
SYNC_RET0 = struct.pack('<II', 0xe3a00000, 0xe12fff1e)
# ARM, little-endian:  mov r0, #0xa (e3a0000a) ; bx lr (e12fff1e)
# 0xa is lbs_connect's own "net_work_create failed" return -- the code the device already
# handles with a backoff, so returning it at entry = the tolerated "network down" path.
LBS_RET_ERR = struct.pack('<II', 0xe3a0000a, 0xe12fff1e)
APCS_PROLOGUE = b'\x0d\xc0\xa0\xe1'          # mov ip, sp  (start of the std frame prologue)


def _le32_offsets(buf, value):
    """All file offsets where the little-endian 32-bit `value` appears (literal-pool scan)."""
    pat = struct.pack('<I', value)
    out, s = [], 0
    while True:
        i = buf.find(pat, s)
        if i < 0:
            break
        out.append(i)
        s = i + 1
    return out


def disable_sync_task(seg3, base):
    """Neuter the EZVIZ cloud/LBS sync thread by overwriting Sync_Task_Run's entry with
    `mov r0,#0; bx lr`. The thread still spawns and is detached exactly as sync_start
    expects, but returns immediately, so the LBS resolve/connect loop never runs and the
    offline device stops storming the (config-stored) regional LBS. This reaches what
    --neuter-cloud cannot: the regional hostname lives in devinfo config, not the image.
    pthread layer (the body has a normal return epilogue), so an immediate return is safe.
    Firmware-agnostic: the entry is found via the 'Sync_Task_Run' name string and its
    pthread-entry pointer, never a hardcoded address. Returns the patched entry VA."""
    si = seg3.find(SYNC_TASK_STR)
    if si < 0:
        raise SystemExit("--disable-cloud-sync: 'Sync_Task_Run' string not found (unexpected build)")
    name_va = base + si
    name_refs = _le32_offsets(seg3, name_va)          # literal-pool pointers to the name (used in the body)
    if not name_refs:
        raise SystemExit("--disable-cloud-sync: no pointer to the Sync_Task_Run name string")
    # The entry is the nearest std-frame prologue before a name-load that is ALSO used as a
    # pthread entry -- i.e. some literal-pool word equals its VA (`ldr r2,=entry; bl create`).
    best = None
    for nref in name_refs:
        off = (nref - 4) & ~3
        limit = max(0, nref - 0x800)
        while off >= limit:
            if seg3[off:off + 4] == APCS_PROLOGUE:
                entry_va = base + off
                if _le32_offsets(seg3, entry_va):     # entry VA appears in a literal pool -> pthread start_routine
                    if best is None or entry_va > best:
                        best = entry_va
                    break
            off -= 4
    if best is None:
        raise SystemExit("--disable-cloud-sync: could not locate the Sync_Task_Run pthread entry")
    eoff = best - base
    # sanity: `mov ip,sp` (checked) followed by `push {...}` (stmdb sp!, == 0xe92d....)
    if seg3[eoff:eoff + 4] != APCS_PROLOGUE or seg3[eoff + 6:eoff + 8] != b'\x2d\xe9':
        raise SystemExit(f"--disable-cloud-sync: entry at {best:#x} is not the expected prologue")
    seg3[eoff:eoff + 8] = SYNC_RET0
    return best


def _entry_from_unique_string(seg3, base, s, label):
    """Find the function that logs the unique string `s`: locate the string, its literal-pool
    pointer(s), then scan back to the nearest std-frame prologue. Returns the entry VA."""
    si = seg3.find(s)
    if si < 0:
        raise SystemExit(f"--disable-cloud-sync: {label} string not found (unexpected build)")
    refs = _le32_offsets(seg3, base + si)
    if not refs:
        raise SystemExit(f"--disable-cloud-sync: no pointer to the {label} string")
    for ref in refs:
        off = (ref - 4) & ~3
        limit = max(0, ref - 0x1000)
        while off >= limit:
            if seg3[off:off + 4] == APCS_PROLOGUE and seg3[off + 6:off + 8] == b'\x2d\xe9':
                return base + off
            off -= 4
    raise SystemExit(f"--disable-cloud-sync: could not locate the {label} function entry")


def disable_lbs_connect(seg3, base):
    """Neuter lbs_connect(): overwrite its entry with `mov r0,#0xa; bx lr` so it returns its
    own 'net_work_create failed' code (0xa) immediately -- no socket, no litedev:8666, no DNS
    (the resolve lives inside the net_work_create it now skips). This is the real cloud-dial
    choke in the ezDevSDK ezviz-v2 connection machine; every connect path funnels through it,
    so neutering it stops the cloud regardless of which task drives it. The 0xa path is one the
    firmware already takes (and backs off on) when the network is down, so callers tolerate it.
    Firmware-agnostic via the unique 'lbs_connect net_work_create error' log string.
    Returns the patched entry VA."""
    entry = _entry_from_unique_string(seg3, base, LBS_CONNECT_STR, "lbs_connect")
    eoff = entry - base
    seg3[eoff:eoff + 8] = LBS_RET_ERR
    return entry


def nop_call(seg3, base, va, what):
    """NOP a `bl`/`b` call site (replace with mov r0,r0). Asserts it's a branch."""
    off = va - base
    w = struct.unpack('<I', bytes(seg3[off:off + 4]))[0]
    assert ((w >> 24) & 0xf) in (0xA, 0xB), \
        f"{what} at {va:#x} is not a branch ({seg3[off:off+4].hex()}) -- wrong firmware/profile"
    seg3[off:off + 4] = NOP


def patch_seg3(p, seg3, dest_ip, dest_port, payload, set_marker, do_beacon=True,
               force_ring=False, disable_mechanical=False, disable_ring=False,
               instant_beacon=True, neuter_cloud=False, disable_cloud_sync=False,
               http_beacon=None):
    seg3 = bytearray(seg3)
    tfile, hfile = p_target_file(p), p_hook_file(p)
    assert len(seg3) == p['seg3_len'], \
        f"seg3 is {len(seg3)} bytes, expected {p['seg3_len']:#x} for {p['_name']}"

    # redirect the EZVIZ cloud hostnames to 127.0.0.1 (kills the offline DNS/connect storm)
    if neuter_cloud:
        hosts = neuter_cloud_hosts(seg3)
        if not hosts:
            raise SystemExit("--neuter-cloud: no EZVIZ cloud hostnames found (unexpected for this build)")
        print("neuter-cloud: %d cloud hostname(s) -> 127.0.0.1: %s"
              % (len(hosts), ", ".join(sorted({h for _, h in hosts}))))

    # stop the EZVIZ cloud client from ever dialing the LBS (reaches the config-stored regional
    # host that neuter-cloud's string rewrite cannot touch). Two neuters: lbs_connect() is the
    # ezDevSDK socket-create choke every dial path funnels through (the real fix); Sync_Task_Run
    # is the higher sync layer. NTP is a separate boot task and is untouched by both.
    if disable_cloud_sync:
        lbs = disable_lbs_connect(seg3, p['base'])          # required: present on every buildable profile
        msg = f"disable-cloud-sync: lbs_connect @ {lbs:#x} returns err 0xa (no socket/DNS to LBS)"
        if seg3.find(SYNC_TASK_STR) >= 0:                   # EZVIZ CS-DB1 builds only; Hik DS-HD1 has no such thread
            sync = disable_sync_task(seg3, p['base'])
            msg += f"; Sync_Task_Run @ {sync:#x} neutered"
        else:
            msg += "; Sync_Task_Run absent (Hik build) -- skipped"
        print(msg)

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
    if do_beacon and http_beacon:
        # HTTP POST beacon: hooked AFTER the chime dispatch (zero chime lag), non-blocking
        # connect so a down HA can't stall the press path. Lives high in the hook page, so it
        # does not consume a 0xC0 slot (force-ring etc. keep slot 0).
        h_ip, h_port, h_path, h_host = http_beacon
        hook_va, disp = find_post_chime_hook(seg3, p['base'], p['press_handler'], p['chime_dispatcher'])
        landing = p['hook_va'] + HTTP_LANDING_OFF
        stub = build_http_beacon_stub(p, landing, hook_va, struct.unpack('<I', disp)[0],
                                      h_ip, h_port, h_path, h_host)
        place_at(seg3, p['base'], hook_va, landing, stub)
    elif do_beacon:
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
                    help='skip the press-beacon patch (e.g. a chime-only image)')
    ap.add_argument('--beacon-http', metavar='URL',
                    help='send an HTTP POST to URL on each press instead of the UDP beacon '
                         '(e.g. http://10.0.1.2:8123/api/webhook/xyz), so HA fires a webhook directly '
                         'with no relay. Hooked AFTER the chime dispatch (no chime lag) with a '
                         'non-blocking connect so a down HA cannot stall the press path. Needs the '
                         'profile\'s fcntl/select symbols (CS-DB1-2021 for now); UDP is the default.')
    ap.add_argument('--neuter-cloud', action='store_true',
                    help='redirect the EZVIZ cloud hostnames (litedev.ezvizlife.com, *.ys7.com, ...) '
                         'to 127.0.0.1 so the offline device stops storming DNS/connect retries. '
                         'Self-contained alternative to the Part 5 router sink; safe for fully-local use.')
    ap.add_argument('--disable-cloud-sync', action='store_true',
                    help="neuter the EZVIZ cloud/LBS sync thread (Sync_Task_Run) so it never resolves or "
                         "dials the LBS. Reaches the config-stored regional host (e.g. litedev.us...) that "
                         "--neuter-cloud can't. NTP and the local SDK/RTSP/beacon are untouched. Pair with "
                         "--neuter-cloud for a no-router-config offline image.")
    ap.add_argument('--offline', action='store_true',
                    help='one-flag fully-offline image: shorthand for --neuter-cloud + --disable-cloud-sync. '
                         'The device makes no cloud connections at all (only NTP), with no router config. '
                         'The individual flags remain available for granular/debug builds.')
    ap.add_argument('--list-profiles', action='store_true', help='print supported firmware profiles and exit')
    ap.add_argument('--hikfw', default=os.path.join(HERE, 'hikfw.py'))
    ap.add_argument('--keep-tmp', action='store_true')
    args = ap.parse_args()

    if args.offline:                       # fold: --offline turns on both cloud patches
        args.neuter_cloud = True
        args.disable_cloud_sync = True

    http_beacon = None
    if args.beacon_http:
        if args.no_beacon:
            ap.error('--beacon-http and --no-beacon are mutually exclusive')
        u = urllib.parse.urlparse(args.beacon_http)
        if u.scheme != 'http' or not u.hostname:
            ap.error('--beacon-http must be an http:// URL, e.g. http://10.0.1.2:8123/api/webhook/xyz')
        try:
            ipaddress.IPv4Address(u.hostname)
        except ipaddress.AddressValueError:
            ap.error('--beacon-http host must be an IPv4 address (the stub connects by IP, no DNS)')
        h_port = u.port or 80
        h_path = u.path or '/'
        if u.query:
            h_path += '?' + u.query
        h_host = u.hostname if (u.port in (None, 80)) else f'{u.hostname}:{u.port}'
        http_beacon = (u.hostname, h_port, h_path, h_host)

    if args.list_profiles:
        for name, p in PROFILES.items():
            print(f"{name:14} {p['desc']}")
            print(f"{'':14} base={p['base']:#x} seg3={p['seg3_len']:#x} "
                  f"call_fn={p['target_va']:#x} hook={p['hook_va']:#x}")
        return
    if not args.infile or not args.outfile:
        ap.error('--in and --out are required (unless --list-profiles)')
    if args.no_beacon and not (args.force_ring or args.disable_mechanical or args.disable_ring
                               or args.neuter_cloud or args.disable_cloud_sync):
        ap.error('--no-beacon with nothing else to do; add --force-ring / --disable-mechanical '
                 '/ --disable-ring / --neuter-cloud / --disable-cloud-sync')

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
                           instant_beacon=not args.report_beacon,
                           neuter_cloud=args.neuter_cloud,
                           disable_cloud_sync=args.disable_cloud_sync,
                           http_beacon=http_beacon)
        seg3p_path = os.path.join(tmp, 'seg3_patched.bin'); open(seg3p_path, 'wb').write(seg3p)

        run(['lzop', '-9', '-f', '-o', seg3p_path + '.lzo', seg3p_path])
        lzo2 = open(seg3p_path + '.lzo', 'rb').read()
        appimg2 = boot + struct.pack('<4I', SUBHDR_MAGIC, 16, len(lzo2), 1) + lzo2
        open(os.path.join(up, 'app.img'), 'wb').write(appimg2)

        run(['python3', args.hikfw, 'repack', up, '-o', args.outfile])
        print(f"wrote {args.outfile} ({os.path.getsize(args.outfile)} bytes)")
        if http_beacon:
            h_ip, h_port, h_path, _ = http_beacon
            print(f"beacon: HTTP POST -> http://{h_ip}:{h_port}{h_path}  "
                  f"(post-chime hook in recv_bsp_cmd; non-blocking connect, no chime lag)")
        elif not args.no_beacon:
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
        if args.disable_cloud_sync:
            print("disable-cloud-sync: EZVIZ cloud LBS dial neutered via lbs_connect (NTP + local SDK untouched)")
        v = run(['python3', args.hikfw, 'verify', args.outfile]).stdout
        print(v.strip().splitlines()[0] if v.strip() else 'verified')
    finally:
        if args.keep_tmp:
            print('tmp kept at', tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
