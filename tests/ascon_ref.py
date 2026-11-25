#!/usr/bin/env python3
"""Reference implementation of Ascon-128 (v1.2) written directly from the specification.

It is deliberately simple and slow. It is used only to cross-check the C code:
    python3 tests/ascon_ref.py kat        # prints the official LWC KAT 'Count = 1'
    python3 tests/ascon_ref.py vectors    # prints the vectors used in AsconOriginal.c
    python3 tests/ascon_ref.py cross      # reads 'ad_len pt_len hex' lines from stdin, compares
"""
import sys

M = (1 << 64) - 1
RC = [0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b]
ROT = [(19, 28), (61, 39), (1, 6), (10, 17), (7, 41)]


def ror(x, n):
    return ((x >> n) | (x << (64 - n))) & M


def permutation(s, rounds):
    x = list(s)
    for c in RC[12 - rounds:]:
        x[2] ^= c
        x[0] ^= x[4]; x[4] ^= x[3]; x[2] ^= x[1]
        t = [(~x[i] & M) & x[(i + 1) % 5] for i in range(5)]
        for i in range(5):
            x[i] ^= t[(i + 1) % 5]
        x[1] ^= x[0]; x[0] ^= x[4]; x[3] ^= x[2]; x[2] = ~x[2] & M
        for i, (a, b) in enumerate(ROT):
            x[i] ^= ror(x[i], a) ^ ror(x[i], b)
    return x


def be(b):
    return int.from_bytes(b, "big")


def encrypt(key, nonce, ad, pt):
    k1, k2, n1, n2 = be(key[:8]), be(key[8:]), be(nonce[:8]), be(nonce[8:])
    s = permutation([0x80400c0600000000, k1, k2, n1, n2], 12)
    s[3] ^= k1; s[4] ^= k2
    if ad:
        a = ad + b"\x80" + b"\x00" * ((-len(ad) - 1) % 8)
        for i in range(0, len(a), 8):
            s[0] ^= be(a[i:i + 8]); s = permutation(s, 6)
    s[4] ^= 1
    ct = b""
    full = len(pt) // 8 * 8
    for i in range(0, full, 8):
        s[0] ^= be(pt[i:i + 8]); ct += s[0].to_bytes(8, "big"); s = permutation(s, 6)
    rest = pt[full:]
    s[0] ^= be(rest + b"\x80" + b"\x00" * (7 - len(rest)))
    ct += s[0].to_bytes(8, "big")[:len(rest)]
    s[1] ^= k1; s[2] ^= k2
    s = permutation(s, 12)
    s[3] ^= k1; s[4] ^= k2
    return ct, s[3].to_bytes(8, "big") + s[4].to_bytes(8, "big")


def pattern_inputs(ad_len, pt_len):
    key = bytes((i * 7 + 1) % 256 for i in range(16))
    nonce = bytes((i * 5 + 3) % 256 for i in range(16))
    ad = bytes((i * 3 + ad_len) % 256 for i in range(ad_len))
    pt = bytes((i * 11 + pt_len) % 256 for i in range(pt_len))
    return key, nonce, ad, pt


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "kat"
    if cmd == "kat":
        k = bytes(range(16))
        ct, tag = encrypt(k, k, b"", b"")
        print("Count = 1 key=nonce=000102..0f, empty AD, empty PT -> tag", tag.hex().upper())
        print("official LWC KAT value  E355159F292911F794CB1432A0103A8A")
    elif cmd == "vectors":
        h = bytes.fromhex
        cases = [(h("000102030405060708090a0b0c0d0e0f"), h("000102030405060708090a0b0c0d0e0f"), b"", b""),
                 (h("01" * 16), h("02" * 16), h("00"), h("0001")),
                 (h("03" * 16), h("04" * 16), h("0001020304050607"), h("08090a0b0c0d0e0f")),
                 (h("05" * 16), h("06" * 16), b"", bytes(range(16))),
                 (h("07" * 16), h("08" * 16), h("000102"), bytes(range(11)))]
        for k, n, a, p in cases:
            ct, tag = encrypt(k, n, a, p)
            print(f'{{"{k.hex()}", "{n.hex()}", "{a.hex()}", "{p.hex()}", "{ct.hex()}", "{tag.hex()}"}},')
    elif cmd == "cross":
        bad = total = 0
        for line in sys.stdin:
            ad_len, pt_len, got = line.split()
            ad_len, pt_len = int(ad_len), int(pt_len)
            ct, tag = encrypt(*pattern_inputs(ad_len, pt_len))
            total += 1
            if (ct + tag).hex() != got:
                bad += 1
                print(f"MISMATCH ad_len={ad_len} pt_len={pt_len}")
        print(f"{total} cases, {bad} mismatches")
        sys.exit(1 if bad else 0)
