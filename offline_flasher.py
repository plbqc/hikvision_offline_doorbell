#!/usr/bin/env python3
"""offline_flasher.py — pure-Python HCNetSDK port-8000 firmware upgrade.

No Wine, no HCNetSDK DLLs, stdlib only. Device-verified on an EZVIZ CS-DB1-A0
(2026-12-26): full login -> upgrade-start -> 4.2 MB upload -> progress ACKs ->
commit -> reboot.

Protocol (all fields verified on the wire against the reference SDK session):

  login (224 B frame): 32 B constant header + user@32 + RSA-1024 DER public
    key@80. The device replies with a 128 B PKCS#1 v1.5 blob encrypted to our
    key; decrypting yields a 32-ASCII-hex session secret (token).
    dword0 of the login-ack body is sessA.

  auth (84 B frame): same constant header + HMAC-MD5(token, user)@32 +
    16 zeros@48 + HMAC-MD5(token, password)@64. The reply body carries
    sessID (dword0) and sessB (dword3, the 4 bytes before the 'CS-' model
    string; sessB doubles as the session cookie in command frames).

  every command: fresh TCP connection, frame =
    BE(len) + '63000000' + BE(v99 checksum) + sub + 0902a8c0 + sessB +
    b42e993d + 21490000 [+ extra].
    The v99 checksum (see v99sum.py) binds (sessB as user_id, sessID, cmd,
    client_mac=b42e993d2149, key=token[:16], tick=sessA+elapsed_secs) with a
    deliberately 4-round AES-128 fold. Commands sent UNSIGNED are rejected
    with code 151 (NET_DVR_INVALID_COMMUNICATION) — this is the single most
    common failure when re-implementing this protocol.

  upgrade sequence:
    1. cmd99 sub 00113028 extra 01000000  -> code 1002 + serial string
       (upgrade-start; MUST be signed)
    2. cmd99 sub 00030b00 on the upload connection -> code 1 (pre-frame)
    3. BE(len(file)+4) + raw .dav bytes (plaintext); the device streams 16 B
       progress ACKs (word1=0x18, word3=percent) and a final success frame
       (code 1), then FINs. Do NOT abort early — partial uploads leave the
       device in a wedged state recoverable only by power cycle.
    4. logout (sub 00010100) on the AUTH socket, then a fresh login and
       cmd99 sub 00030900 (commit) -> code 1, device reboots (~20 s for a
       same-base package).

  the login/auth connection is kept ESTABLISHED through the whole session
  with a 12 B keepalive (0000000c 61000000 <rand4>, ~every 10 s); the device
  ties session lifetime to it. Always logout in the exit path: sessions left
  open poison the device session table (later logins -> code 14).

Usage:
  HIK_PW=... offline_flasher.py <ip> <package.dav> [--gate] [--no-commit]
  --gate:       login + signed upgrade-start only (zero-risk handshake test)
  --no-commit:  upload fully but do not commit (device discards on reboot)
Password via HIK_PW env or --password. Never log the password or token.
"""
import argparse
import hashlib
import hmac
import os
import random
import select
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v99sum import v99_checksum

CONST = bytes.fromhex(
    '5a000000000000000001000005013d4b000001010902a8c0b42e993d21490f00')
C99_A = bytes.fromhex('0902a8c0')
C99_B = bytes.fromhex('b42e993d')
CLIENT_CONST3 = bytes.fromhex('21490000')
CLIENT_MAC = bytes.fromhex('b42e993d2149')

SUB_UPGRADE_START = bytes.fromhex('00113028')
SUB_UPLOAD_PRE = bytes.fromhex('00030b00')
SUB_COMMIT = bytes.fromhex('00030900')
SUB_LOGOUT = bytes.fromhex('00010100')


class Session:
    """v99 command-header signing state for one authenticated session."""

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

    def cmd_frame(self, sub, extra=b''):
        ck = self.checksum(int.from_bytes(sub, 'big'))
        body = (bytes.fromhex('63000000') + struct.pack('>I', ck) + sub +
                C99_A + self.sessB + C99_B + CLIENT_CONST3 + extra)
        return struct.pack('>I', 4 + len(body)) + body


# ---- minimal RSA-1024 keygen + PKCS#1 v1.5 decrypt (stdlib only) ----

def _is_prime(n):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits, rng):
    while True:
        p = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_prime(p):
            return p


def der_pubkey(n, e=65537):
    nb = b'\x00' + n.to_bytes(128, 'big')  # SDK DER always carries leading 00
    inner = b'\x02\x81\x81' + nb + b'\x02\x03\x01\x00\x01'
    return b'\x30\x81\x89' + inner  # 140 bytes


def rsa_decrypt_int(c_int, d, n):
    eb = pow(c_int, d, n).to_bytes(128, 'big')
    if eb[0] != 0 or eb[1] != 2:
        raise ValueError('bad PKCS#1 v1.5 padding')
    return eb[eb.index(b'\x00', 2) + 1:]


def connect(ip, timeout=15):
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.settimeout(timeout)
    c.connect((ip, 8000))
    return c


def recv_frame(sock, timeout=30):
    sock.settimeout(timeout)
    hdr = b''
    while len(hdr) < 4:
        ch = sock.recv(4 - len(hdr))
        if not ch:
            return None
        hdr += ch
    ln = struct.unpack('>I', hdr)[0]
    if ln < 4 or ln > 1 << 20:
        return hdr
    body = b''
    while len(body) < ln - 4:
        ch = sock.recv(ln - 4 - len(body))
        if not ch:
            break
        body += ch
    return hdr + body


def reply_code(frame):
    """Device reply status word (dword1, BIG-endian). 1 = success."""
    if frame and len(frame) >= 8:
        return struct.unpack('>I', frame[4:8])[0]
    return None


def login(sock, user, password, rng):
    """Authenticate on sock; returns (token, Session, model)."""
    ub = user.encode()
    if len(ub) > 48:
        raise ValueError('username longer than 48 bytes')
    p = _gen_prime(512, rng)
    q = _gen_prime(512, rng)
    while p == q:
        q = _gen_prime(512, rng)
    n = p * q
    e = 65537
    d = pow(e, -1, (p - 1) * (q - 1))

    body = bytearray(CONST)
    body[32:32 + len(ub)] = ub
    body += b'\x00' * (80 - len(body))
    body += der_pubkey(n, e)
    sock.sendall(struct.pack('>I', 224) + bytes(body))

    dev = b''
    while len(dev) < 144:
        ch = sock.recv(4096)
        if not ch:
            raise IOError('device closed before login ack')
        dev += ch
    sessA = dev[4:8]
    blob = dev[16:144]
    try:
        token = rsa_decrypt_int(int.from_bytes(blob, 'big'), d, n)
    except ValueError:
        token = rsa_decrypt_int(int.from_bytes(dev[17:145], 'big'), d, n)
    token = token.strip(b'\x00')

    seal = bytearray(CONST)
    seal[32:48] = hmac.new(token, ub, hashlib.md5).digest()
    seal += b'\x00' * (64 - len(seal))
    seal[64:80] = hmac.new(token, password.encode(), hashlib.md5).digest()
    sock.sendall(struct.pack('>I', 84) + bytes(seal))

    resp = dev[144:]
    while b'CS-' not in resp and len(resp) < 120:
        ch = sock.recv(4096)
        if not ch:
            break
        resp += ch
    if b'CS-' not in resp:
        raise IOError('auth rejected: ' + resp[:16].hex())
    i = resp.index(b'CS-')
    sessB = resp[i - 4:i]
    sessID = resp[4:8]
    model = resp[i:i + 64].split(b'\x00')[0]
    return token, Session(sessA, sessID, sessB, token), model


def run_command(ip, sess, sub, extra=b'', timeout=30):
    c = connect(ip)
    try:
        c.sendall(sess.cmd_frame(sub, extra=extra))
        try:
            return recv_frame(c, timeout=timeout)
        except socket.timeout:
            return None
    finally:
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        c.close()


def flash(ip, user, password, package, gate=False, no_commit=False):
    rng = random.SystemRandom()
    auth = connect(ip)
    token, sess, model = login(auth, user, password, rng)
    print('LOGIN ok model=%s cookie=%s' % (model.decode(), sess.sessB.hex()))

    ka_stop = [False]

    def keepalive():
        # 12 B monitor frame on the auth socket, ~every 10 s (matches SDK).
        while not ka_stop[0]:
            try:
                auth.sendall(struct.pack('>I', 12) + bytes.fromhex('61000000') +
                             rng.getrandbits(32).to_bytes(4, 'big'))
            except OSError:
                return
            for _ in range(20):
                if ka_stop[0]:
                    return
                try:
                    if select.select([auth], [], [], 0.5)[0]:
                        auth.recv(4096)
                except OSError:
                    return

    ka_thread = threading.Thread(target=keepalive, daemon=True)
    ka_thread.start()
    time.sleep(0.05)

    auth_closed = False
    sess2 = None
    try:
        r = run_command(ip, sess, SUB_UPGRADE_START,
                        extra=bytes.fromhex('01000000'))
        code = reply_code(r)
        print('upgrade-start code=%s' % code)
        if code != 1002:
            raise SystemExit(
                'upgrade-start rejected (code %s); 151 means the v99 header '
                'checksum failed or the session is stale' % code)
        if gate:
            print('GATE OK — signed upgrade-start accepted, no upload')
            return

        up = connect(ip)
        up.sendall(sess.cmd_frame(SUB_UPLOAD_PRE))
        try:
            r = recv_frame(up, timeout=10)
        except socket.timeout:
            r = None
        code = reply_code(r)
        print('upload pre-frame code=%s' % code)
        if code not in (None, 0, 1):
            raise SystemExit('upload pre-frame rejected (code %s)' % code)
        up.sendall(struct.pack('>I', len(package) + 4) + package)
        print('upload sent: %d bytes' % len(package))

        final = None
        deadline = time.time() + 300
        while time.time() < deadline:
            try:
                r = recv_frame(up, timeout=60)
            except socket.timeout:
                r = None
            if r is None:
                break
            if len(r) == 16 and reply_code(r) == 1:
                final = r
                break
            if len(r) == 16 and reply_code(r) == 0x18:
                print('progress: %d%%' % struct.unpack('>I', r[12:16])[0])
        if final is None:
            raise SystemExit('upload did not complete — NOT committing')
        print('upload complete (success ACK)')
        try:
            up.close()
        except OSError:
            pass

        if no_commit:
            print('NO-COMMIT: package uploaded but not committed; '
                  'device discards it on next reboot')
            return

        ka_stop[0] = True
        ka_thread.join(timeout=3)
        try:
            auth.sendall(sess.cmd_frame(SUB_LOGOUT))
            recv_frame(auth, timeout=10)
        except Exception as ex:
            print('auth-socket logout note: %s' % ex)
        auth.close()
        auth_closed = True

        s2 = connect(ip)
        _, sess2, _ = login(s2, user, password, rng)
        s2.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                      struct.pack('ii', 1, 0))
        s2.close()
        r = run_command(ip, sess2, SUB_COMMIT, timeout=60)
        code = reply_code(r)
        print('commit code=%s — device rebooting (~20 s same-base)' % code)
        if code != 1:
            raise SystemExit('commit rejected (code %s)' % code)
    finally:
        # Always logout: lingering sessions poison the device session table.
        ka_stop[0] = True
        if not auth_closed:
            try:
                auth.sendall(sess.cmd_frame(SUB_LOGOUT))
                recv_frame(auth, timeout=10)
            except Exception:
                pass
            try:
                auth.close()
            except Exception:
                pass
        try:
            run_command(ip, sess2 if sess2 is not None else sess, SUB_LOGOUT,
                        timeout=15)
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('ip')
    ap.add_argument('package', nargs='?', help='.dav upgrade package')
    ap.add_argument('--user', default='admin')
    ap.add_argument('--password', default=os.environ.get('HIK_PW'))
    ap.add_argument('--gate', action='store_true',
                    help='login + signed upgrade-start only')
    ap.add_argument('--no-commit', action='store_true',
                    help='upload fully but do not commit')
    a = ap.parse_args()
    if not a.password:
        ap.error('password required (HIK_PW env or --password)')
    if not a.gate and not a.package:
        ap.error('package required unless --gate')
    pkg = b'' if a.gate else open(a.package, 'rb').read()
    flash(a.ip, a.user, a.password, pkg, gate=a.gate, no_commit=a.no_commit)
    print('DONE')


if __name__ == '__main__':
    main()
