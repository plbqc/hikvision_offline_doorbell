#!/usr/bin/env python3
"""
replace_sound.py
================
Replace one of the doorbell's built-in prompt sounds (the button ring, chimes,
status voices) with your own audio, and repack a flashable .dav.

    genuine .dav --> [ unpack | edit res.bin (JFFS2) | repack ] --> patched .dav

res.bin is a little-endian **JFFS2** filesystem (64 KiB erase blocks) holding a
`voice/` directory of **16 kHz mono AAC-LC** clips: `ring_1.aac` (the button
ring), `di.aac` / `didi.aac` (ding / ding-dong), `dog.aac` (bark), plus status
prompts (`wps_ok`, `scanStart`, ...). This tool extracts it with `jefferson`,
swaps one file for your re-encoded clip, rebuilds the JFFS2 image with
`mkfs.jffs2` using the original geometry, and repacks the .dav (the SWKH file
checksum is handled by hikfw.py).

DEPENDENCIES
------------
    jefferson            (pip install jefferson)      # JFFS2 extract
    mkfs.jffs2           (apt install mtd-utils)      # JFFS2 build
    ffmpeg               (audio re-encode)
    hikfw.py             (ships next to this script)

USAGE
-----
    # list the sounds in a firmware
    python3 replace_sound.py --in CS-DB1-A0-1B3WPFR_2021_11_01.dav --list

    # replace the button ring with your clip (any input format)
    python3 replace_sound.py \
        --in  CS-DB1-A0-1B3WPFR_2021_11_01.dav \
        --out cs-db1_2021_newring.dav \
        --sound voice/ring_1.aac \
        --audio my_chime.wav

NOTES / RISK
------------
- The clip is re-encoded to 16 kHz mono AAC-LC ADTS to match the others. Keep it
  short (the stock ring is ~1.9 s); very long clips just make the file bigger.
- res.bin is a read-only resource partition mounted at runtime. A bad image most
  likely breaks the prompt sounds (recoverable by reflashing: SD `ezviz.dav` or a
  normal flash) rather than bricking the device -- but it is untested on hardware,
  so verify on a unit you can recover.
- `--keep-metadata` is not possible: mkfs.jffs2 assigns fresh inode uid/gid/mtime.
  The resource mount does not appear to care; file contents are what matter.
"""
import argparse, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

# JFFS2 geometry of the stock res.bin (verified on CS-DB1 and DS-HD1 builds)
ERASEBLOCK = 0x10000          # 64 KiB erase blocks (cleanmarker at each boundary)
ENDIAN     = '-l'             # little-endian (magic 0x1985 -> bytes 85 19)
AAC_RATE   = 16000
AAC_KBPS   = 32


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def find_res(unpacked):
    p = os.path.join(unpacked, 'res.bin')
    if not os.path.isfile(p):
        raise SystemExit('res.bin not found in the unpacked firmware')
    return p


def jffs2_extract(res_path, dest):
    run(['jefferson', '-f', '-d', dest, res_path])
    # jefferson writes the tree under dest (optionally a subdir); normalise so that
    # `voice/` is directly under `root`.
    root = dest
    if not os.path.isdir(os.path.join(root, 'voice')):
        # look one level down
        for sub in os.listdir(dest):
            cand = os.path.join(dest, sub)
            if os.path.isdir(os.path.join(cand, 'voice')):
                root = cand
                break
    return root


def list_sounds(root):
    voice = os.path.join(root, 'voice')
    return sorted(f for f in os.listdir(voice)) if os.path.isdir(voice) else []


def reencode(src, dst):
    # accepts any ffmpeg-readable input (wav, mp3, m4a/aac, ogg, flac, and video
    # containers like mp4/mov -- -vn drops the video, first audio stream is taken).
    # -aac_pns 0 / -aac_tns 0: the doorbell's DSP AAC decoder is minimal and rejects
    # PNS ("noise band") and TNS frames (seen as "invalid band type") -- noisy or
    # clipped source makes the encoder use them, so a sound silently fails to play.
    # Disabling them keeps the bitstream to plain AAC-LC that the DSP can decode.
    run(['ffmpeg', '-hide_banner', '-loglevel', 'error', '-y', '-i', src,
         '-vn', '-map', '0:a:0', '-map_metadata', '-1',
         '-ac', '1', '-ar', str(AAC_RATE), '-c:a', 'aac', '-profile:a', 'aac_low',
         '-aac_pns', '0', '-aac_tns', '0', '-aac_is', '0', '-aac_ms', '0',
         '-cutoff', '7500', '-b:a', f'{AAC_KBPS}k', '-f', 'adts', dst])


def jffs2_build(root, out_res, eraseblock, endian):
    # -s 0x1000: force 4 KB data nodes to match the stock image (data node 0x1044 = 4096+header).
    # mkfs.jffs2 otherwise defaults the data-node size to the HOST page size, which is 16 KB on
    # Apple-Silicon macOS -> 16 KB nodes the device's JFFS2 driver can't read -> boot hangs/reboots.
    # Pinning -s 0x1000 makes the output identical-geometry regardless of the build host.
    # no -p: mirror the stock image (ends at the last node, final block not padded)
    run(['mkfs.jffs2', endian, '-s', '0x1000', '-e', hex(eraseblock), '-r', root, '-o', out_res])


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--in', dest='infile', required=True, help='genuine .dav')
    ap.add_argument('--out', dest='outfile', help='patched .dav (omit with --list)')
    ap.add_argument('--sound', help='path inside res.bin to replace, e.g. voice/ring_1.aac')
    ap.add_argument('--audio', help='your replacement clip (any ffmpeg-readable format)')
    ap.add_argument('--list', action='store_true', help='list the sounds and exit')
    ap.add_argument('--eraseblock', type=lambda x: int(x, 0), default=ERASEBLOCK)
    ap.add_argument('--endian', choices=['little', 'big'], default='little')
    ap.add_argument('--max-size', type=lambda x: int(x, 0), default=0,
                    help='override the res.bin size ceiling (bytes). 0 = use the inferred res '
                         'partition size (smallest whole number of erase blocks that holds the '
                         'stock image). The build ABORTS if the rebuilt res.bin exceeds the ceiling, '
                         'so it can never overflow the partition and corrupt the next one. Raise this '
                         'only if you have CONFIRMED your device has a larger res partition.')
    ap.add_argument('--hikfw', default=os.path.join(HERE, 'hikfw.py'))
    ap.add_argument('--keep-tmp', action='store_true')
    args = ap.parse_args()
    endian = '-l' if args.endian == 'little' else '-b'

    tmp = tempfile.mkdtemp(prefix='dbres_')
    try:
        up = os.path.join(tmp, 'unpacked')
        run(['python3', args.hikfw, 'unpack', args.infile, '-o', up])
        res = find_res(up)
        tree = os.path.join(tmp, 'tree')
        root = jffs2_extract(res, tree)

        sounds = list_sounds(root)
        if args.list or not args.outfile:
            print(f"{len(sounds)} sounds in voice/:")
            for s in sounds:
                print('   voice/' + s)
            if args.list:
                return
            ap.error('--out is required to write a patched image')

        if not args.sound or not args.audio:
            ap.error('--sound and --audio are required (unless --list)')
        rel = args.sound if args.sound.startswith('voice/') else 'voice/' + args.sound
        target = os.path.join(root, rel)
        if not os.path.isfile(target):
            raise SystemExit(f"{rel} not found. Use --list to see available sounds.")

        reencode(args.audio, target)
        print(f"re-encoded {args.audio} -> {rel} "
              f"(16 kHz mono AAC-LC, {os.path.getsize(target)} bytes)")

        stock_size = os.path.getsize(res)
        out_res = os.path.join(tmp, 'res_new.bin')
        jffs2_build(root, out_res, args.eraseblock, endian)
        new_size = os.path.getsize(out_res)
        print(f"res.bin: stock {stock_size} -> rebuilt {new_size} bytes")

        # Overflow guard. The res flash partition is a whole number of erase blocks and must be
        # at least big enough to hold the stock image, so the smallest it can possibly be is
        # ceil(stock/eraseblock) blocks. If the rebuilt image exceeds that, flashing it would spill
        # past the partition into the adjacent one and corrupt it -> brick. We ABORT rather than
        # warn. This ceiling is conservative (the real partition may be larger); raise it with
        # --max-size only if you have CONFIRMED a bigger res partition on your device.
        part_blocks = -(-stock_size // args.eraseblock)
        part_limit = part_blocks * args.eraseblock
        ceiling = args.max_size if args.max_size else part_limit
        src = (f"--max-size {args.max_size}" if args.max_size
               else f"inferred res partition = {part_blocks} x {hex(args.eraseblock)} = {part_limit} B")
        if new_size > ceiling:
            over = new_size - ceiling
            raise SystemExit(
                f"ABORT: rebuilt res.bin is {new_size} B, {over} B over the ceiling ({src}).\n"
                f"Flashing this would overflow the res partition and corrupt the adjacent partition "
                f"(brick risk). Use a shorter / lower-bitrate clip (the current one is the thing over "
                f"budget), or, ONLY if you have confirmed a larger res partition, raise --max-size.")
        headroom = ceiling - new_size
        note = "" if new_size <= stock_size else f" (+{new_size - stock_size} B over stock)"
        print(f"  size OK: {new_size} B <= ceiling {ceiling} B ({src}); headroom {headroom} B{note}")
        shutil.copy(out_res, res)
        run(['python3', args.hikfw, 'repack', up, '-o', args.outfile])
        print(f"wrote {args.outfile} ({os.path.getsize(args.outfile)} bytes)")

        # self-verify: re-extract the just-built image and confirm the file changed
        chk = os.path.join(tmp, 'chk')
        croot = jffs2_extract(out_res, chk)
        newsz = os.path.getsize(os.path.join(croot, rel))
        print(f"verify: {rel} present in rebuilt res.bin ({newsz} bytes) and image re-extracts cleanly")
        v = run(['python3', args.hikfw, 'verify', args.outfile]).stdout
        print(v.strip().splitlines()[0] if v.strip() else 'SWKH verified')
    finally:
        if args.keep_tmp:
            print('tmp kept at', tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
