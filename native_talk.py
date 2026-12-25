#!/usr/bin/env python3
"""native_talk.py — SDK-free HCNetSDK :8000 voice-talk client (EZVIZ DB1).

Protocol (RE'd 2026-12-22 against a CS-DB1-A0; wire format is Hikvision
HCNetSDK-compatible across models):

  conn0: 224B login (RSA-1024 DER pubkey) -> 144B ack (12 hdr + 128B RSA blob;
         token = last 32 bytes of raw RSA decrypt, nonstandard PKCS padding)
         -> 84B (HMAC-MD5(tok,user) | HMAC-MD5(tok,pw)) -> 108B info
  connN: v99 (0x63) commands on fresh connections; header[8..12] is an
         AES-128-4-round checksum (see v99sum.py) binding (sessB, sessID,
         cmd, mac=b42e993d2149, key=token[:16], tick=sessA+elapsed_secs).
         The mac/key constants were lifted from the HCNetSDK binary's
         login/command path. The tick must advance with elapsed time; we
         use a monotonic clock so NTP steps cannot invalidate a live
         session. Unsigned commands get status 0x97
         (NET_DVR_INVALID_COMMUNICATION).
         talk-a sub 00110044, talk-b sub 00111030, keepalive 00010100.
         talk-b then carries: send [BE u32 len][ADTS];
         mic return [BE len][BE 0x14][ADTS].
         NOTE: audio-frame len = BODY only (the ADTS frame length, no +4),
         unlike command PDUs (len = body + 4). Verified 80/80 frames clean.
  Login conn must be closed (RST) before opening talk conns.
  The device holds exactly ONE talk channel; a second talk-a/talk-b while
  it is occupied returns a non-success ack (we raise TalkError with the
  raw ack hex).

Usage: ffmpeg ... -f adts - | native_talk.py --host 192.168.2.7 [--mic out.aac]
Password from env DB1PW.
"""
import argparse
import hashlib
import hmac
import math
import os
import select
import socket
import struct
import sys
import threading
import time
from contextlib import nullcontext

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from v99sum import v99_checksum

CLIENT_CONST = bytes.fromhex('b42e993d')
CLIENT_CONST2 = bytes.fromhex('21496f00')      # login packets
CLIENT_CONST3 = bytes.fromhex('21490000')      # cmd99 packets
CLIENT_MAC = bytes.fromhex('b42e993d2149')     # v99 checksum "MAC" field
MAX_PDU = 1 << 20                              # sanity bound on peer lengths


class TalkError(Exception):
    pass


def ip_magic(ip):
    return bytes(int(x) for x in reversed(ip.split('.')))


def hmac_md5(key, msg):
    return hmac.new(key, msg, hashlib.md5).digest()


def local_ip_for(target):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target, 9))
        return s.getsockname()[0]
    finally:
        s.close()


class Conn:
    def __init__(self, host, port=8000, timeout=10):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.buf = b''

    def send_pdu(self, body):
        self.s.sendall(struct.pack('>I', len(body) + 4) + body)

    def recv_pdu(self):
        while len(self.buf) < 4:
            d = self.s.recv(65536)
            if not d:
                raise ConnectionError('closed')
            self.buf += d
        n = struct.unpack('>I', self.buf[:4])[0]
        if n < 4 or n > MAX_PDU:
            raise ConnectionError(f'bad pdu length {n}')
        while len(self.buf) < n:
            d = self.s.recv(65536)
            if not d:
                raise ConnectionError('closed')
            self.buf += d
        pdu, self.buf = self.buf[:n], self.buf[n:]
        return pdu[4:]

    def rst_close(self):
        try:
            self.s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                              struct.pack('ii', 1, 0))
        except Exception:
            pass
        self.close()

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass


class Session:
    def __init__(self, sessA, sessID, sessB, token):
        self.sessA = int.from_bytes(sessA, 'big')
        self.sessID = int.from_bytes(sessID, 'big')
        self.sessB = sessB
        self.user_id = int.from_bytes(sessB, 'big')
        self.aes_key = token[:16]
        self.t0 = time.monotonic()

    def tick(self):
        return (self.sessA + int(time.monotonic() - self.t0)) & 0xffffffff

    def checksum(self, cmd):
        return v99_checksum(self.user_id, self.sessID, cmd, CLIENT_MAC,
                            self.aes_key, self.tick())


def login(host, user, pw, magic, verbose=False):
    """Authenticate; returns (login_conn, Session).

    Call conn.rst_close() before opening any talk connections.
    The session token is never printed; ``verbose`` only adds non-secret
    diagnostics (device model).
    """
    ub = user.encode()
    if len(ub) > 48:
        raise ValueError('username longer than 48 bytes')
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    der = key.public_key().public_bytes(serialization.Encoding.DER,
                                        serialization.PublicFormat.PKCS1)
    c = Conn(host)
    body = (bytes.fromhex('5a000000') + b'\x00' * 4 + b'\x00\x01\x00\x00' +
            bytes.fromhex('05013d4b00000101') + magic + CLIENT_CONST +
            CLIENT_CONST2)
    c.send_pdu(body + ub.ljust(48, b'\x00') + der)
    ack = c.recv_pdu()          # 144B PDU: 12B hdr + 128B RSA blob
    if len(ack) < 140:
        c.close()
        raise TalkError(f'login ack too short: {len(ack)}B')
    sessA, blob = ack[0:4], ack[12:140]
    priv = key.private_numbers()
    modulus = priv.public_numbers.n
    blob_int = int.from_bytes(blob, 'big')
    if blob_int >= modulus:
        c.close()
        raise TalkError('RSA blob out of range (unexpected device reply)')
    m = pow(blob_int, priv.d, modulus)
    raw = m.to_bytes(128, 'big')
    token = raw[-32:]
    if not all(32 <= b < 127 for b in token):
        c.close()
        raise TalkError('token not printable ASCII — login rejected?')
    body2 = (bytes.fromhex('5a000000') + b'\x00' * 4 + b'\x00\x01\x00\x00' +
             bytes.fromhex('05013d4b00000101') + magic + CLIENT_CONST +
             CLIENT_CONST2 +
             hmac_md5(token, ub) + b'\x00' * 16 + hmac_md5(token, pw))
    c.send_pdu(body2)
    info = c.recv_pdu()
    if len(info) < 16:
        c.close()
        raise TalkError(f'login info too short: {len(info)}B')
    sessID, sessB = info[0:4], info[12:16]
    if verbose:
        model = info[16:].split(b'\x00')[0]
        print('login ok, model:', model.decode(errors='replace'), flush=True)
    return c, Session(sessA, sessID, sessB, token)


def cmd99_body(sub, magic, sess):
    cmd = int.from_bytes(sub, 'big')
    ck = sess.checksum(cmd)
    return (bytes.fromhex('63000000') + struct.pack('>I', ck) + sub +
            magic + sess.sessB + CLIENT_CONST + CLIENT_CONST3)


def _check_talk_ack(name, r):
    # Success acks for talk-a and talk-b both carry dword[1] == 1
    # (talk-a: 00000008 00000001 ..., talk-b: 00000001 00000001 ...).
    # Anything else — e.g. the single talk channel already occupied — is
    # an error; surface the raw hex so other models can be diagnosed.
    if len(r) < 8 or struct.unpack('>I', r[4:8])[0] != 1:
        raise TalkError(f'{name} rejected, ack={r.hex()} '
                        f'(channel busy or protocol change?)')


def talk_a(host, magic, sess):
    c = Conn(host)
    extra = b'\x00' * 4 + struct.pack('<I', 1) + b'\x00' * 28
    c.send_pdu(cmd99_body(bytes.fromhex('00110044'), magic, sess) + extra)
    r = c.recv_pdu()
    _check_talk_ack('talk-a', r)
    return c


def talk_b(host, magic, sess):
    c = Conn(host)
    c.send_pdu(cmd99_body(bytes.fromhex('00111030'), magic, sess) + b'\x00' * 4)
    r = c.recv_pdu()
    _check_talk_ack('talk-b', r)
    return c


def mic_reader(c, outfile):
    f = open(outfile, 'wb') if outfile else nullcontext()
    n = 0
    try:
        with f as fh:
            while True:
                pdu = c.recv_pdu()
                if len(pdu) >= 4 and struct.unpack('>I', pdu[:4])[0] == 0x14:
                    n += 1
                    if fh is not None:
                        fh.write(pdu[4:])
                else:
                    print('mic-side pdu:', pdu[:20].hex(), flush=True)
    except Exception as e:
        print('mic reader end:', e, flush=True)
    print('mic frames:', n, flush=True)


def keepalive_loop(host, magic, sess, stop):
    fails = 0
    while not stop.is_set():
        c = None
        try:
            c = Conn(host, timeout=5)
            c.send_pdu(cmd99_body(bytes.fromhex('00010100'), magic, sess))
            c.recv_pdu()
        except Exception as e:
            fails += 1
            if fails <= 2:  # rate-limited: a dead session shows early
                print(f'keepalive failed ({fails}): {e}', flush=True)
        finally:
            if c is not None:
                c.close()
        stop.wait(5)


def send_adts(c, stream, seconds):
    """Frame-split an ADTS stream and push to talk-b (len = body only).

    Paces at 64 ms/frame (1024 samples @ 16 kHz); if the producer falls
    behind by more than 0.25 s the schedule resyncs instead of bursting.
    ``seconds`` is a hard deadline: reads time out and the loop exits.
    """
    buf = b''
    t0 = time.monotonic()
    deadline = t0 + seconds
    frames = 0
    fd = stream.fileno() if hasattr(stream, 'fileno') else None

    def rd(n=4096):
        if fd is None:
            return stream.read(n)
        rem = deadline - time.monotonic()
        if rem <= 0:
            return b''
        r, _, _ = select.select([fd], [], [], rem)
        if not r:
            return b''
        try:
            return os.read(fd, n)
        except OSError:
            return b''

    while time.monotonic() < deadline:
        while buf and buf[0] != 0xFF:
            buf = buf[1:]
        if len(buf) < 7:
            d = rd()
            if not d:
                break
            buf += d
            continue
        flen = ((buf[3] & 0x03) << 11) | (buf[4] << 3) | (buf[5] >> 5)
        if flen < 7 or flen > 0x2000:
            buf = buf[1:]  # implausible frame length — resync
            continue
        while len(buf) < flen:
            d = rd()
            if not d:
                break
            buf += d
        if len(buf) < flen:
            break
        frame, buf = buf[:flen], buf[flen:]
        # audio frames: len = BODY ONLY (no +4) — see module docstring
        c.s.sendall(struct.pack('>I', flen) + frame)
        frames += 1
        target = t0 + frames * 0.064
        now = time.monotonic()
        if target > now:
            time.sleep(target - now)
        elif now - target > 0.256:
            t0 = now - frames * 0.064  # resync; cap the catch-up burst
    print('sent', frames, 'ADTS frames', flush=True)


def main():
    ap = argparse.ArgumentParser(
        description='Push an ADTS/AAC stream (stdin) to a Hikvision/EZVIZ '
                    'doorbell speaker over the private :8000 talk channel.')
    ap.add_argument('--host', default='192.168.2.7')
    ap.add_argument('--user', default='admin')
    ap.add_argument('--seconds', type=float, default=15.0,
                    help='hard send deadline in seconds (default 15)')
    ap.add_argument('--mic', default=None,
                    help='write doorbell mic AAC frames to this file')
    ap.add_argument('--verbose-session', action='store_true',
                    help='print non-secret session diagnostics')
    a = ap.parse_args()
    if not (math.isfinite(a.seconds) and 0 < a.seconds <= 3600):
        sys.exit('--seconds must be finite and in (0, 3600]')
    pw = os.environ.get('DB1PW', '').encode()
    if not pw:
        sys.exit('set DB1PW env')
    magic = ip_magic(local_ip_for(a.host))
    c0, sess = login(a.host, a.user, pw, magic, verbose=a.verbose_session)
    c0.rst_close()   # SDK aborts login conn (RST) before talk conns
    ca = cb = None
    stop = threading.Event()
    try:
        ca = talk_a(a.host, magic, sess)
        cb = talk_b(a.host, magic, sess)
        threading.Thread(target=keepalive_loop,
                         args=(a.host, magic, sess, stop),
                         daemon=True).start()
        threading.Thread(target=mic_reader, args=(cb, a.mic),
                         daemon=True).start()
        send_adts(cb, sys.stdin.buffer, a.seconds)
    finally:
        stop.set()
        time.sleep(0.5)
        for c in (ca, cb):
            if c is not None:
                c.close()
    print('done', flush=True)


if __name__ == '__main__':
    main()
