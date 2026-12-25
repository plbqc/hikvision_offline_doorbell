#!/usr/bin/env python3
"""db1_talk_exec.py — go2rtc exec backchannel sink for the EZVIZ DB1 doorbell.

Configured as: exec:/config/db1/db1_talk_exec.py#backchannel=1#format=pcm#audio=s16le/16000
go2rtc writes raw s16le 16 kHz mono PCM to stdin whenever a client pushes talk
audio (HA WebRTC card mic, go2rtc WebUI talk, WebRTC clients). We lazily open a
native SDK-protocol session (native_talk.py, pure Python) to the doorbell and
stream the audio to its speaker as AAC. The session closes after DB1_IDLE
seconds of silence so the doorbell's single talk channel is never held open.

Deploy alongside native_talk.py and v99sum.py. Needs ffmpeg on PATH.
Password: DB1PW env or /config/db1/.db1_pw (0600).
"""
import math
import os
import select
import signal
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from native_talk import (ip_magic, local_ip_for, login, talk_a, talk_b,
                         keepalive_loop)

DEV = os.environ.get('DB1_IP', '192.168.2.7')
USER = os.environ.get('DB1_USER', 'admin')
try:
    IDLE = float(os.environ.get('DB1_IDLE', '10'))
except ValueError:
    IDLE = -1.0
if not (math.isfinite(IDLE) and 0 < IDLE <= 3600):
    raise SystemExit('DB1_IDLE must be finite and in (0, 3600]')

_TERM = threading.Event()


def log(m):
    print('[db1-talk] ' + m, file=sys.stderr, flush=True)


_pw_cache = None


def get_pw():
    global _pw_cache
    if _pw_cache:
        return _pw_cache
    pw = os.environ.get('DB1PW')
    if pw:
        _pw_cache = pw.encode()
        return _pw_cache
    for p in ('/config/db1/.db1_pw', '/config/.db1_pw',
              os.path.expanduser('~/.db1_pw')):
        try:
            with open(p) as f:
                _pw_cache = f.read().strip().encode()
            return _pw_cache
        except OSError:
            pass
    raise SystemExit('no DB1 password (DB1PW or .db1_pw)')


def read_stdin(stdin, n, timeout=None):
    """Return available bytes (>=1), None on timeout-silence, b'' on EOF."""
    while True:
        if timeout is not None:
            r, _, _ = select.select([stdin], [], [], timeout)
            if not r:
                return None
        try:
            return os.read(stdin.fileno(), n)
        except InterruptedError:
            continue
        except OSError:
            return b''


def send_live(c, out, stop_evt):
    """Split ffmpeg ADTS output and push frames to talk-b (len = body only).

    No pacing: live mic audio arrives paced by the browser already.
    """
    buf = b''
    frames = 0
    try:
        while not stop_evt.is_set():
            while buf and buf[0] != 0xFF:
                buf = buf[1:]
            if len(buf) < 7:
                d = out.read(1024)
                if not d:
                    break
                buf += d
                continue
            flen = ((buf[3] & 0x03) << 11) | (buf[4] << 3) | (buf[5] >> 5)
            if flen < 7 or flen > 0x2000:
                buf = buf[1:]  # implausible frame length — resync
                continue
            while len(buf) < flen:
                d = out.read(1024)
                if not d:
                    break
                buf += d
            if len(buf) < flen:
                break
            frame, buf = buf[:flen], buf[flen:]
            c.s.sendall(struct.pack('>I', flen) + frame)
            frames += 1
    except OSError as ex:
        # socket closed underneath us during teardown — expected race
        log(f'pumper stopped: {ex}')
    log(f'pushed {frames} ADTS frames')


def drain_mic(c):
    """Consume doorbell mic PDUs on talk-b so the socket stays drained."""
    try:
        while True:
            c.recv_pdu()
    except Exception:
        pass


def stop_ffmpeg(ff):
    try:
        ff.stdin.close()
    except Exception:
        pass
    try:
        ff.terminate()
        ff.wait(timeout=2)
    except subprocess.TimeoutExpired:
        ff.kill()
        try:
            ff.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
    except Exception:
        pass


def main():
    sys.stdout = sys.stderr  # keep the go2rtc stdout pipe clean
    log(f'backchannel sink up for {DEV} (idle close {IDLE}s)')
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, lambda *_: _TERM.set())
        except (ValueError, OSError):
            pass  # not main thread / unsupported
    stdin = sys.stdin.buffer
    magic = ip_magic(local_ip_for(DEV))
    while not _TERM.is_set():
        data = read_stdin(stdin, 320)
        if data == b'':
            log('stdin closed; exiting')
            return
        if data is None:
            continue
        last = time.monotonic()
        c0 = ca = cb = None
        try:
            c0, sess = login(DEV, USER, get_pw(), magic)
            c0.rst_close()
            c0 = None
            ca = talk_a(DEV, magic, sess)
            cb = talk_b(DEV, magic, sess)
        except Exception as ex:
            # close anything partially acquired so the single talk channel
            # is not left occupied by a half-open session
            for c in (c0, ca, cb):
                if c is not None:
                    c.close()
            log(f'session open failed: {ex}')
            time.sleep(2)
            continue
        log('talk session open')
        stop = threading.Event()
        threading.Thread(target=keepalive_loop,
                         args=(DEV, magic, sess, stop), daemon=True).start()
        threading.Thread(target=drain_mic, args=(cb,), daemon=True).start()
        ff = subprocess.Popen(
            ['ffmpeg', '-hide_banner', '-loglevel', 'error',
             '-f', 's16le', '-ar', '16000', '-ac', '1', '-i', 'pipe:0',
             '-c:a', 'aac', '-b:a', '64k', '-ar', '16000', '-ac', '1',
             '-f', 'adts', 'pipe:1'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        pumper = threading.Thread(target=send_live, args=(cb, ff.stdout, stop),
                                  daemon=True)
        pumper.start()
        ffmpeg_failed = False
        try:
            ff.stdin.write(data)
            ff.stdin.flush()
        except Exception as ex:
            log(f'ffmpeg write failed: {ex}')
            ffmpeg_failed = True
        while not ffmpeg_failed and not _TERM.is_set() \
                and time.monotonic() - last < IDLE:
            d = read_stdin(stdin, 320, timeout=IDLE)
            if d == b'':
                break
            if d is None:
                continue
            last = time.monotonic()
            try:
                ff.stdin.write(d)
                ff.stdin.flush()
            except Exception as ex:
                log(f'ffmpeg write failed: {ex}')
                ffmpeg_failed = True
        stop.set()
        stop_ffmpeg(ff)
        ca.close()
        cb.close()
        log('session closed (idle)' if not ffmpeg_failed
            else 'session closed (ffmpeg failure)')


if __name__ == '__main__':
    main()
