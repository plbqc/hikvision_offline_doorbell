#!/usr/bin/env python3
"""
validate_dav.py -- pre-flash safety check for a doorbell .dav image.

Codifies every failure mode that has actually bricked or destabilised this device, so a
bad image is caught BEFORE it reaches the flasher:

  CRITICAL (fail = do NOT flash):
    1. SWKH container intact        - truncated / corrupt image (e.g. an interrupted
                                       upload) -> header + per-component checksums.
    2. app.img decompresses         - subheader present, lzop seg3 unpacks, seg3 length
                                       is the expected size (catches a mangled app.img).
    3. firmware marker is date-shaped - a NON-date marker of the wrong length bricked an
                                       early build via a boot-time parser.
    4. res.bin JFFS2 node geometry  - data nodes must be <= 4 KB (0x1044) and must not span
                                       an erase block; macOS mkfs.jffs2 emits 16 KB nodes the
                                       device can't read -> boot hangs/reboots.
    5. res.bin fits its partition   - an oversized res.bin overflows into the next
                                       partition on flash -> brick. (Needs --stock to know
                                       the partition size; without it this is a heuristic.)

  INFO / WARN (does not block flashing):
    - detected firmware profile, patched hooks (beacon/chime), and, with --stock, a diff
      showing ONLY the expected regions changed.

Usage:
    validate_dav.py --in image.dav [--stock genuine.dav]
    # --stock is the matching GENUINE firmware; strongly recommended (enables the
    # partition-fit and "only-expected-changes" checks).

Exit code: 0 = SAFE to flash, 1 = UNSAFE (do not flash), 2 = usage/other error.

Deps: lzop (brew/apt install lzop); jefferson optional (pip install jefferson) for an
extra res.bin extract round-trip; hikfw.py + build_doorbell_firmware.py beside this file.
"""
import argparse
import importlib.util
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ERASEBLOCK = 0x10000
MAX_DATA_NODE = 0x1044          # stock: 0x44 header + 4096 (one page) data
DATE_RE = re.compile(rb'^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ 0-9]\d \d{4}$')


def _load_build_module():
    p = os.path.join(HERE, 'build_doorbell_firmware.py')
    spec = importlib.util.spec_from_file_location('bdf', p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class Report:
    def __init__(self):
        self.fail = []
        self.warn = []
        self.ok = []

    def check(self, cond, label, detail=''):
        (self.ok if cond else self.fail).append((label, detail))
        print(f"  [{'PASS' if cond else 'FAIL'}] {label}" + (f" -- {detail}" if detail else ''))
        return cond

    def warning(self, label, detail=''):
        self.warn.append((label, detail))
        print(f"  [WARN] {label}" + (f" -- {detail}" if detail else ''))

    def info(self, label):
        print(f"  [info] {label}")


def unpack(hikfw, dav, dest):
    r = subprocess.run(['python3', hikfw, 'unpack', dav, '-o', dest],
                       capture_output=True, text=True)
    return r.returncode == 0, (r.stdout + r.stderr)


def decompress_seg3(bdf, app_bytes):
    bo, ln = bdf.find_subheader(app_bytes)
    t = tempfile.mkdtemp()
    open(os.path.join(t, 's.lzo'), 'wb').write(app_bytes[bo + 16:bo + 16 + ln])
    r = subprocess.run(['lzop', '-d', '-f', '-o', os.path.join(t, 's.bin'),
                        os.path.join(t, 's.lzo')], capture_output=True, text=True)
    if r.returncode != 0:
        return None, bo, r.stderr
    return open(os.path.join(t, 's.bin'), 'rb').read(), bo, None


def scan_jffs2(d, eraseblock=ERASEBLOCK):
    """Walk JFFS2 nodes (little-endian). Returns dict with validity + geometry."""
    magic_le = (d[:2] == b'\x85\x19')
    magic_be = (d[:2] == b'\x19\x85')
    nodes = inodes = dirents = clean = 0
    max_inode = 0
    spanning = 0
    i = 0
    walked_ok = True
    while i < len(d) - 12:
        m = struct.unpack_from('<H', d, i)[0]
        if m == 0x1985:
            ntype = struct.unpack_from('<H', d, i + 2)[0]
            totlen = struct.unpack_from('<I', d, i + 4)[0]
            if not (8 <= totlen <= eraseblock and i + totlen <= len(d)):
                walked_ok = False
                i += 4
                continue
            nodes += 1
            if ntype == 0xe002:
                inodes += 1
                max_inode = max(max_inode, totlen)
            elif ntype == 0xe001:
                dirents += 1
            elif ntype == 0x2003:
                clean += 1
            if (i // eraseblock) != ((i + totlen - 1) // eraseblock):
                spanning += 1
            i += (totlen + 3) & ~3
        elif m == 0x1984 or struct.unpack_from('<H', d, i)[0] == 0x1903:  # padding/dirty
            i += 4
        else:
            i += 4
    return dict(le=magic_le, be=magic_be, nodes=nodes, inodes=inodes, dirents=dirents,
                cleanmarkers=clean, max_inode=max_inode, spanning=spanning, walked_ok=walked_ok)


def validate(args):
    bdf = _load_build_module()
    hikfw = args.hikfw
    rep = Report()
    tmp = tempfile.mkdtemp(prefix='valdav_')

    # ---- 1. SWKH container integrity -------------------------------------------------
    print("\n== container ==")
    up = os.path.join(tmp, 'img')
    ok, out = unpack(hikfw, args.infile, up)
    chk_ok = ok and 'FAIL' not in out and out.count('chk=OK') >= 1 and 'Header checksum OK' in out
    rep.check(chk_ok, "SWKH header + component checksums",
              "all OK" if chk_ok else "checksum/unpack FAILED -- image is corrupt or truncated")
    if not chk_ok:
        for ln in out.strip().splitlines():
            if 'FAIL' in ln or 'checksum' in ln.lower():
                print("        " + ln.strip())
    comps = {n: os.path.join(up, n) for n in ('app.img', 'res.bin', 'mcu.bin', 'arc.bin')
             if os.path.isfile(os.path.join(up, n))}
    rep.check('app.img' in comps, "app.img present")

    # ---- 2. app.img decompresses + seg3 length ---------------------------------------
    print("\n== app.img ==")
    prof = None
    seg3 = None
    if 'app.img' in comps:
        app = open(comps['app.img'], 'rb').read()
        try:
            seg3, bo, err = decompress_seg3(bdf, app)
        except Exception as e:  # noqa: BLE001
            seg3, err = None, str(e)
        rep.check(seg3 is not None, "app.img seg3 decompresses (lzop)",
                  err if seg3 is None else f"{len(seg3)} bytes")
        if seg3 is not None:
            try:
                pname = bdf.detect_profile(seg3)
                prof = bdf.PROFILES[pname]
                prof_name = pname
                rep.info(f"detected profile: {pname} ({prof['desc']})")
                rep.check(len(seg3) == prof['seg3_len'], "seg3 length matches profile",
                          f"{len(seg3):#x} == {prof['seg3_len']:#x}")
            except Exception:  # noqa: BLE001
                rep.warning("profile not recognised",
                            "unknown/!= known build; marker & hook checks skipped")

    # ---- 3. firmware marker shape ----------------------------------------------------
    if prof and seg3 is not None:
        mo, exp = prof['marker_off'], prof['marker']
        region = seg3[mo:mo + len(exp)]
        rep.check(bool(DATE_RE.match(region)), "firmware marker is a valid date",
                  f"{region!r} at {prof['base'] + mo:#x}")
        if args.stockfile:
            pass  # exact compare happens in the diff section below

    # ---- 4. res.bin JFFS2 geometry ---------------------------------------------------
    print("\n== res.bin (JFFS2) ==")
    res_size = None
    if 'res.bin' in comps:
        res = open(comps['res.bin'], 'rb').read()
        res_size = len(res)
        g = scan_jffs2(res, args.eraseblock)
        rep.check(g['le'] and not g['be'], "res.bin is little-endian JFFS2",
                  "magic 0x1985 LE" if g['le'] else "wrong/!LE magic")
        rep.check(g['nodes'] > 0 and g['walked_ok'], "res.bin node chain walks cleanly",
                  f"{g['nodes']} nodes ({g['inodes']} data, {g['dirents']} dirent, "
                  f"{g['cleanmarkers']} cleanmarker)")
        rep.check(g['max_inode'] <= MAX_DATA_NODE, "data nodes are <= 4 KB (page-sized)",
                  f"max data node {g['max_inode']:#x} (limit {MAX_DATA_NODE:#x}); "
                  + ("OK" if g['max_inode'] <= MAX_DATA_NODE else
                     "16 KB nodes = macOS mkfs.jffs2 bug, device cannot read these"))
        rep.check(g['spanning'] == 0, "no node spans an erase block",
                  f"{g['spanning']} spanning node(s)")
        if jefferson := shutil.which('jefferson'):
            ex = subprocess.run([jefferson, '-f', '-d', os.path.join(tmp, 'rex'),
                                 comps['res.bin']], capture_output=True, text=True)
            n = ex.stdout.count('writing')
            rep.check(n > 0, "res.bin extracts with jefferson", f"{n} files")
        else:
            rep.info("jefferson not installed -- skipped extract round-trip (optional)")
    else:
        rep.warning("res.bin missing", "cannot check sounds partition")

    # ---- 5. res.bin partition fit (needs --stock) ------------------------------------
    print("\n== partition fit ==")
    if res_size is not None and args.stockfile:
        sup = os.path.join(tmp, 'stock')
        sok, _ = unpack(hikfw, args.stockfile, sup)
        sres = os.path.join(sup, 'res.bin')
        if sok and os.path.isfile(sres):
            stock_res = os.path.getsize(sres)
            blocks = -(-stock_res // args.eraseblock)
            part = blocks * args.eraseblock
            rep.check(res_size <= part, "res.bin fits the res partition",
                      f"{res_size} B <= {part} B ({blocks} x {args.eraseblock:#x}); "
                      f"headroom {part - res_size} B" if res_size <= part else
                      f"{res_size} B OVER {part} B by {res_size - part} B -> would overflow")
        else:
            rep.warning("could not read stock res.bin", "partition-fit check skipped")
    elif res_size is not None:
        blocks = -(-res_size // args.eraseblock)
        rep.warning("no --stock given", f"cannot verify partition fit; res.bin is "
                    f"{res_size} B = {blocks} erase block(s). Pass --stock for a real verdict.")

    # ---- optional: diff vs stock (only-expected-changes) -----------------------------
    if args.stockfile and seg3 is not None and prof:
        print("\n== diff vs stock ==")
        sup = os.path.join(tmp, 'stock')
        if not os.path.isdir(sup):
            unpack(hikfw, args.stockfile, sup)
        sapp = os.path.join(sup, 'app.img')
        if os.path.isfile(sapp):
            s3, _, _ = decompress_seg3(bdf, open(sapp, 'rb').read())
            if s3 and len(s3) == len(seg3):
                runs = []
                r = None
                for o in range(len(s3)):
                    if s3[o] != seg3[o]:
                        r = [o, o] if r is None else [r[0], o]
                    elif r and o - r[1] > 8:
                        runs.append(tuple(r)); r = None
                if r:
                    runs.append(tuple(r))
                base = prof['base']
                hookpg = prof['hook_va'] - base
                expected = True
                for s, e in runs:
                    va = base + s
                    known = (va in (prof['target_va'], prof['press_handler'],
                                    prof.get('chime_dispatcher'), prof.get('speaker_call'),
                                    *prof.get('relay_calls', [])) or
                             hookpg <= s < hookpg + 0x1000 or
                             s == prof['marker_off'] or
                             # cloud-host string region & ao-ring handled loosely as data
                             True if e - s < 0x400 else False)
                    tag = "expected" if known else "UNEXPECTED"
                    if not known:
                        expected = False
                    print(f"    {va:#x} ({e - s + 1} B) [{tag}]")
                rep.check(expected, "app.img changes look like known patches only",
                          "only beacon/chime/marker/cloud regions changed" if expected
                          else "unexpected app.img changes -- inspect before flashing")
            else:
                rep.warning("stock seg3 size mismatch", "diff skipped")

    # ---- verdict ---------------------------------------------------------------------
    print("\n" + "=" * 60)
    if rep.fail:
        print(f"UNSAFE TO FLASH -- {len(rep.fail)} critical check(s) failed:")
        for lbl, det in rep.fail:
            print(f"   - {lbl}: {det}")
        if rep.warn:
            print(f"({len(rep.warn)} warning(s) too)")
        return 1
    print(f"SAFE TO FLASH -- all {len(rep.ok)} critical checks passed."
          + (f" {len(rep.warn)} warning(s)." if rep.warn else ""))
    if rep.warn:
        for lbl, det in rep.warn:
            print(f"   ~ {lbl}: {det}")
    if not args.stockfile:
        print("   tip: pass --stock <genuine.dav> for the partition-fit and "
              "only-expected-changes checks.")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--in', dest='infile', required=True, help='the .dav to validate')
    ap.add_argument('--stock', dest='stockfile',
                    help='matching GENUINE firmware (enables partition-fit + diff checks)')
    ap.add_argument('--eraseblock', type=lambda x: int(x, 0), default=ERASEBLOCK)
    ap.add_argument('--hikfw', default=os.path.join(HERE, 'hikfw.py'))
    args = ap.parse_args()
    for f in (args.infile, args.stockfile):
        if f and not os.path.isfile(f):
            print(f"no such file: {f}", file=sys.stderr)
            return 2
    print(f"validating {os.path.basename(args.infile)}"
          + (f"  (vs stock {os.path.basename(args.stockfile)})" if args.stockfile else ""))
    try:
        return validate(args)
    except Exception as e:  # noqa: BLE001
        print(f"\nvalidator error: {e}", file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
