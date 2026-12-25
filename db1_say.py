#!/usr/bin/env python3
"""db1_say.py — play a random (or named) sound file through the EZVIZ DB1
doorbell speaker via the native SDK-protocol talk channel (native_talk.py).

Designed to be invoked by a Home Assistant shell_command.
Sounds: $DB1_SOUNDS (default /config/sounds), any ffmpeg-readable format.
A named file argument must resolve inside the sounds directory.
Password: /config/scripts/.db1_pw (0600) or DB1PW env.
"""
import argparse
import glob
import math
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SOUNDS = os.environ.get('DB1_SOUNDS', '/config/sounds')
DEV = os.environ.get('DB1_IP', '192.168.2.7')


def get_pw():
    pw = os.environ.get('DB1PW')
    if pw:
        return pw
    for p in (os.path.join(HERE, '.db1_pw'), '/config/.db1_pw'):
        try:
            with open(p) as f:
                return f.read().strip()
        except OSError:
            pass
    sys.exit('no db1 password found (DB1PW or .db1_pw)')


def pick_file(name):
    if name:
        real = os.path.realpath(name)
        root = os.path.realpath(SOUNDS)
        if not real.startswith(root + os.sep):
            sys.exit(f'refusing file outside {root}')
        if not os.path.isfile(real):
            sys.exit(f'not a file: {real}')
        return real
    files = sorted(glob.glob(os.path.join(SOUNDS, '*.mp3')))
    if not files:
        sys.exit('no .mp3 sound files in ' + SOUNDS)
    return random.choice(files)


def probe_duration(f):
    try:
        out = subprocess.check_output(
            ['ffprobe', '-v', 'error', '-show_entries', 'format=duration',
             '-of', 'csv=p=0', f], stderr=subprocess.PIPE)
        dur = float(out.strip())
    except (subprocess.CalledProcessError, ValueError) as ex:
        err = getattr(ex, 'stderr', b'') or b''
        sys.exit(f'ffprobe failed for {f}: {err.decode(errors="replace")[:200]}')
    if not (math.isfinite(dur) and 0 < dur <= 600):
        sys.exit(f'implausible duration {dur}s for {f}')
    return dur


def main():
    ap = argparse.ArgumentParser(
        description='Play a sound file through the doorbell speaker. '
                    'With no argument, picks a random .mp3 from the sounds '
                    'directory. Env overrides: DB1_SOUNDS, DB1_IP, DB1PW.')
    ap.add_argument('file', nargs='?',
                    help='sound file inside the sounds directory')
    a = ap.parse_args()
    f = pick_file(a.file)
    dur = probe_duration(f)
    env = dict(os.environ, DB1PW=get_pw())
    ff = subprocess.Popen(
        ['ffmpeg', '-v', 'error', '-i', f, '-ac', '1', '-ar', '16000',
         '-b:a', '32k', '-f', 'adts', '-'],
        stdout=subprocess.PIPE, env=env)
    try:
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, 'native_talk.py'),
             '--host', DEV, '--seconds', str(dur + 2.0)],
            stdin=ff.stdout, env=env, capture_output=True, text=True)
    finally:
        ff.stdout.close()  # read end gone -> ffmpeg exits on EPIPE
        try:
            ff.wait(timeout=5)
        except subprocess.TimeoutExpired:
            ff.kill()
            ff.wait()
    print(os.path.basename(f), '->',
          (r.stdout or '').strip().replace('\n', ' | '))
    if r.returncode != 0:
        print('ERR', (r.stderr or '')[-300:])
        sys.exit(1)


if __name__ == '__main__':
    main()
