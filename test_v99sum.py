#!/usr/bin/env python3
"""Tests for v99sum.py. Run: python3 test_v99sum.py"""
from v99sum import aes128_encrypt_rounds, v99_checksum, M


def test_fips197_known_answer():
    # FIPS-197 appendix C.1 AES-128 vector — proves the core is a correct
    # AES-128 when given the standard 10 rounds.
    key = bytes(range(0x00, 0x10))
    pt = bytes.fromhex('00112233445566778899aabbccddeeff')
    ct = aes128_encrypt_rounds(pt, key, rounds=10)
    assert ct.hex() == '69c4e0d86a7b0430d8cdb78070b4c55a', ct.hex()


def test_checksum_deterministic_and_tick_additive():
    args = dict(user_id=0x2d7a2b18, s2_session=0x1b89b22f,
                cmd=0x00110044, client_mac=bytes.fromhex('b42e993d2149'),
                aes_key=bytes(range(16)))
    a = v99_checksum(**args, server_tick=1000)
    b = v99_checksum(**args, server_tick=1000)
    c = v99_checksum(**args, server_tick=1001)
    assert a == b
    assert c == (a + 1) & M  # tick is added post-fold


def test_checksum_u32_wrap():
    args = dict(user_id=0xffffffff, s2_session=0xffffffff,
                cmd=0xffffffff, client_mac=bytes.fromhex('b42e993d2149'),
                aes_key=bytes(range(16)))
    v = v99_checksum(**args, server_tick=M)
    assert 0 <= v <= M


def test_validation():
    import sys
    ok = 0
    try:
        v99_checksum(1, 2, 3, bytes(6), bytes(15), 0)
    except ValueError:
        ok += 1
    try:
        v99_checksum(1, 2, 3, bytes(5), bytes(16), 0)
    except ValueError:
        ok += 1
    try:
        v99_checksum(1 << 32, 2, 3, bytes(6), bytes(16), 0)
    except ValueError:
        ok += 1
    try:
        aes128_encrypt_rounds(bytes(16), bytes(16), rounds=11)
    except ValueError:
        ok += 1
    assert ok == 4, f'expected 4 validation errors, got {ok}'
    print('validation ok', file=sys.stderr)


if __name__ == '__main__':
    for fn in (test_fips197_known_answer,
               test_checksum_deterministic_and_tick_additive,
               test_checksum_u32_wrap,
               test_validation):
        fn()
        print('PASS', fn.__name__)
