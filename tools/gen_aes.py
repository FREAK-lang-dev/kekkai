#!/usr/bin/env python3
"""Generate src/aesblock.fk: constant-time bitsliced AES (FIPS 197) for
FREAK V3.5, four blocks at a time in eight 64-bit words, and GCM's GHASH
multiply (SP 800-38D §6.3) by integer multiplication with holes
(BearSSL's ghash_ctmul64).

The layout and the circuits are those of BearSSL's aes_ct64 (Thomas
Pornin, MIT licence): the bits of four blocks are spread over q0..q7 so
that every AES step is a fixed sequence of &, |, ^ and shifts on all four
blocks at once. SubBytes is the Boyar-Peralta circuit (113 gates, "A depth-
16 circuit for the AES S-box", 2011). No table lookup, branch or index ever
depends on a key or data bit.

V3.5 integers are signed and + - * trap on overflow (docs/audit I2), so the
AES code uses no arithmetic on secret words at all: only bit operations.
GHASH uses wrapping_mul (Freak-lang #469), which never traps and is
constant time wherever 64-bit multiplication is. `>>` is arithmetic in V3.5, so every right shift that must be
logical is followed by a mask that clears the top bits; constants with the
top bit set are written as negative decimals (V3.5 literals stop at
0x7FFF...).

Every circuit here is written once, against a tiny backend interface, and
runs twice: once on Python integers that model V3.5 semantics exactly
(arithmetic >>, 64-bit wrap), checked against an independent textbook AES
below (S-box from the field inverse, FIPS 197 Appendix C vectors), and once
to print the FREAK source. `--self-test` runs the first part only.

    python3 -I tools/gen_aes.py > src/aesblock.fk
    python3 -I tools/gen_aes.py --check src/aesblock.fk   # up to date?
    python3 -I tools/gen_aes.py --self-test

The circuits ported from BearSSL (src/symcipher/aes_ct64*.c and the
S-box of aes_ct.c) carry BearSSL's notice:

    Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>

    Permission is hereby granted, free of charge, to any person obtaining
    a copy of this software and associated documentation files (the
    "Software"), to deal in the Software without restriction, including
    without limitation the rights to use, copy, modify, merge, publish,
    distribute, sublicense, and/or sell copies of the Software, and to
    permit persons to whom the Software is furnished to do so, subject to
    the following conditions:

    The above copyright notice and this permission notice shall be
    included in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
    EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
    MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
    NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
    BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
    ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
    CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.
"""
import functools
import random
import sys

M64 = (1 << 64) - 1
M32 = 0xFFFFFFFF


def lit(c):
    """A FREAK V3.5 literal for the 64-bit pattern c."""
    c &= M64
    if c < 1 << 63:
        return f"0x{c:X}" if c > 9 else str(c)
    neg = (1 << 64) - c
    if neg == 1 << 63:
        return "(-9223372036854775807 - 1)"
    return f"(0 - {neg})"


# ---- Backends ------------------------------------------------------------

class Eval:
    """Python integers in [0, 2^64), with V3.5's arithmetic >>."""

    def let(self, name, v):
        return v & M64

    def xor(self, *a):
        r = 0
        for v in a:
            r ^= v
        return r

    def band(self, a, b):
        return a & b

    def bor(self, *a):
        r = 0
        for v in a:
            r |= v
        return r

    def bnot(self, a):
        return a ^ M64

    def shl(self, a, n):
        return (a << n) & M64

    def sar(self, a, n):
        s = a - (1 << 64) if a >> 63 else a
        return (s >> n) & M64

    def const(self, c):
        return c & M64


class Emit:
    """FREAK source. Every let is one assignment line."""

    def __init__(self, indent):
        self.lines = []
        self.indent = indent
        self.names = []

    def let(self, name, v):
        if name not in self.names:
            self.names.append(name)
        self.lines.append(f"{self.indent}{name} = {v}")
        return name

    def xor(self, *a):
        return "(" + " ^ ".join(a) + ")"

    def band(self, a, b):
        return f"({a} & {b})"

    def bor(self, *a):
        return "(" + " | ".join(a) + ")"

    def bnot(self, a):
        return f"({a} ^ ones)"

    def shl(self, a, n):
        return f"({a} << {n})"

    def sar(self, a, n):
        return f"({a} >> {n})"

    def const(self, c):
        return lit(c)


def shr(B, a, n):
    """Logical right shift: arithmetic shift, then clear the top n bits."""
    return B.band(B.sar(a, n), B.const(M64 >> n))


# ---- The circuits (BearSSL aes_ct64) ----------------------------------------

def sbox(B, q):
    """Bitsliced SubBytes on q[0..7] (q[7] holds the top bit of each byte)."""
    L = B.let
    x0, x1, x2, x3, x4, x5, x6, x7 = q[7], q[6], q[5], q[4], q[3], q[2], q[1], q[0]
    v = {}

    def t(name, e):
        v[name] = L(name, e)
        return v[name]

    X = B.xor
    A = B.band
    # Top linear transformation.
    y14 = t("y14", X(x3, x5))
    y13 = t("y13", X(x0, x6))
    y9 = t("y9", X(x0, x3))
    y8 = t("y8", X(x0, x5))
    t0 = t("t0", X(x1, x2))
    y1 = t("y1", X(t0, x7))
    y4 = t("y4", X(y1, x3))
    y12 = t("y12", X(y13, y14))
    y2 = t("y2", X(y1, x0))
    y5 = t("y5", X(y1, x6))
    y3 = t("y3", X(y5, y8))
    t1 = t("t1", X(x4, y12))
    y15 = t("y15", X(t1, x5))
    y20 = t("y20", X(t1, x1))
    y6 = t("y6", X(y15, x7))
    y10 = t("y10", X(y15, t0))
    y11 = t("y11", X(y20, y9))
    y7 = t("y7", X(x7, y11))
    y17 = t("y17", X(y10, y11))
    y19 = t("y19", X(y10, y8))
    y16 = t("y16", X(t0, y11))
    y21 = t("y21", X(y13, y16))
    y18 = t("y18", X(x0, y16))
    # Non-linear section.
    t2 = t("t2", A(y12, y15))
    t3 = t("t3", A(y3, y6))
    t4 = t("t4", X(t3, t2))
    t5 = t("t5", A(y4, x7))
    t6 = t("t6", X(t5, t2))
    t7 = t("t7", A(y13, y16))
    t8 = t("t8", A(y5, y1))
    t9 = t("t9", X(t8, t7))
    t10 = t("t10", A(y2, y7))
    t11 = t("t11", X(t10, t7))
    t12 = t("t12", A(y9, y11))
    t13 = t("t13", A(y14, y17))
    t14 = t("t14", X(t13, t12))
    t15 = t("t15", A(y8, y10))
    t16 = t("t16", X(t15, t12))
    t17 = t("t17", X(t4, t14))
    t18 = t("t18", X(t6, t16))
    t19 = t("t19", X(t9, t14))
    t20 = t("t20", X(t11, t16))
    t21 = t("t21", X(t17, y20))
    t22 = t("t22", X(t18, y19))
    t23 = t("t23", X(t19, y21))
    t24 = t("t24", X(t20, y18))
    t25 = t("t25", X(t21, t22))
    t26 = t("t26", A(t21, t23))
    t27 = t("t27", X(t24, t26))
    t28 = t("t28", A(t25, t27))
    t29 = t("t29", X(t28, t22))
    t30 = t("t30", X(t23, t24))
    t31 = t("t31", X(t22, t26))
    t32 = t("t32", A(t31, t30))
    t33 = t("t33", X(t32, t24))
    t34 = t("t34", X(t23, t33))
    t35 = t("t35", X(t27, t33))
    t36 = t("t36", A(t24, t35))
    t37 = t("t37", X(t36, t34))
    t38 = t("t38", X(t27, t36))
    t39 = t("t39", A(t29, t38))
    t40 = t("t40", X(t25, t39))
    t41 = t("t41", X(t40, t37))
    t42 = t("t42", X(t29, t33))
    t43 = t("t43", X(t29, t40))
    t44 = t("t44", X(t33, t37))
    t45 = t("t45", X(t42, t41))
    z0 = t("z0", A(t44, y15))
    z1 = t("z1", A(t37, y6))
    z2 = t("z2", A(t33, x7))
    z3 = t("z3", A(t43, y16))
    z4 = t("z4", A(t40, y1))
    z5 = t("z5", A(t29, y7))
    z6 = t("z6", A(t42, y11))
    z7 = t("z7", A(t45, y17))
    z8 = t("z8", A(t41, y10))
    z9 = t("z9", A(t44, y12))
    z10 = t("z10", A(t37, y3))
    z11 = t("z11", A(t33, y4))
    z12 = t("z12", A(t43, y13))
    z13 = t("z13", A(t40, y5))
    z14 = t("z14", A(t29, y2))
    z15 = t("z15", A(t42, y9))
    z16 = t("z16", A(t45, y14))
    z17 = t("z17", A(t41, y8))
    # Bottom linear transformation.
    t46 = t("t46", X(z15, z16))
    t47 = t("t47", X(z10, z11))
    t48 = t("t48", X(z5, z13))
    t49 = t("t49", X(z9, z10))
    t50 = t("t50", X(z2, z12))
    t51 = t("t51", X(z2, z5))
    t52 = t("t52", X(z7, z8))
    t53 = t("t53", X(z0, z3))
    t54 = t("t54", X(z6, z7))
    t55 = t("t55", X(z16, z17))
    t56 = t("t56", X(z12, t48))
    t57 = t("t57", X(t50, t53))
    t58 = t("t58", X(z4, t46))
    t59 = t("t59", X(z3, t54))
    t60 = t("t60", X(t46, t57))
    t61 = t("t61", X(z14, t57))
    t62 = t("t62", X(t52, t58))
    t63 = t("t63", X(t49, t58))
    t64 = t("t64", X(z4, t59))
    t65 = t("t65", X(t61, t62))
    t66 = t("t66", X(z1, t63))
    s0 = X(t59, t63)
    s6 = X(t56, B.bnot(t62))
    s7 = X(t48, B.bnot(t60))
    t67 = t("t67", X(t64, t65))
    s3 = t("s3", X(t53, t66))
    s4 = X(t51, t66)
    s5 = X(t47, t65)
    s1 = X(t64, B.bnot(s3))
    s2 = X(t55, B.bnot(t67))
    out = [s7, s6, s5, s4, s3, s2, s1, s0]
    for i in range(8):
        q[i] = L(f"q{i}", out[i])


def swapn(B, q, cl, s, i, j):
    a = B.let("sa", q[i])
    b = B.let("sb", q[j])
    q[i] = B.let(f"q{i}", B.bor(B.band(a, B.const(cl)), B.shl(B.band(b, B.const(cl)), s)))
    # (a & ~cl) >> s, logically, is (a >> s) & cl: cl's top s bits are 0.
    q[j] = B.let(f"q{j}", B.bor(B.band(B.sar(a, s), B.const(cl)), B.band(b, B.const(cl ^ M64))))


def ortho(B, q):
    """The 8x8 bit transposition that moves between byte and bitsliced form."""
    for (i, j) in ((0, 1), (2, 3), (4, 5), (6, 7)):
        swapn(B, q, 0x5555555555555555, 1, i, j)
    for (i, j) in ((0, 2), (1, 3), (4, 6), (5, 7)):
        swapn(B, q, 0x3333333333333333, 2, i, j)
    for (i, j) in ((0, 4), (1, 5), (2, 6), (3, 7)):
        swapn(B, q, 0x0F0F0F0F0F0F0F0F, 4, i, j)


def interleave_in(B, w, qa, qb, na, nb):
    """Block words w[0..3] (little-endian) into two words named na, nb."""
    x = []
    for i in range(4):
        v = B.let(f"w{i}", w[i])
        v = B.let(f"w{i}", B.band(B.bor(v, B.shl(v, 16)), B.const(0x0000FFFF0000FFFF)))
        v = B.let(f"w{i}", B.band(B.bor(v, B.shl(v, 8)), B.const(0x00FF00FF00FF00FF)))
        x.append(v)
    return (B.let(na, B.bor(x[0], B.shl(x[2], 8))), B.let(nb, B.bor(x[1], B.shl(x[3], 8))))


def interleave_out(B, qa, qb, names):
    """Two words back into four 32-bit block words, named names[0..3]."""
    m8 = B.const(0x00FF00FF00FF00FF)
    m16 = B.const(0x0000FFFF0000FFFF)
    src = [B.band(qa, m8), B.band(qb, m8), B.band(B.sar(qa, 8), m8), B.band(B.sar(qb, 8), m8)]
    out = []
    for i in range(4):
        v = B.let(names[i], src[i])
        v = B.let(names[i], B.band(B.bor(v, B.sar(v, 8)), m16))
        v = B.let(names[i], B.band(B.bor(v, B.sar(v, 16)), B.const(M32)))
        out.append(v)
    return out


def shift_rows(B, q):
    terms = [  # (mask, shift): shift > 0 is left, < 0 right
        (0x000000000000FFFF, 0), (0x00000000FFF00000, -4), (0x00000000000F0000, 12),
        (0x0000FF0000000000, -8), (0x000000FF00000000, 8), (0xF000000000000000, -12),
        (0x0FFF000000000000, 4),
    ]
    for i in range(8):
        parts = []
        for (m, s) in terms:
            if s == 0:
                parts.append(B.band(q[i], B.const(m)))
            elif s > 0:
                parts.append(B.shl(B.band(q[i], B.const(m)), s))
            else:
                parts.append(B.band(B.sar(q[i], -s), B.const(m >> -s)))
        q[i] = B.let(f"q{i}", B.bor(*parts))


def rotr32(B, x):
    return B.bor(B.shl(x, 32), B.band(B.sar(x, 32), B.const(M32)))


def mix_columns(B, q):
    r = []
    for i in range(8):
        # (q >> 16) | (q << 48), with a logical >>.
        r.append(B.let(f"r{i}", B.bor(B.band(B.sar(q[i], 16), B.const(M64 >> 16)), B.shl(q[i], 48))))
    X = B.xor
    n = [None] * 8
    n[0] = X(q[7], r[7], r[0], rotr32(B, X(q[0], r[0])))
    n[1] = X(q[0], r[0], q[7], r[7], r[1], rotr32(B, X(q[1], r[1])))
    n[2] = X(q[1], r[1], r[2], rotr32(B, X(q[2], r[2])))
    n[3] = X(q[2], r[2], q[7], r[7], r[3], rotr32(B, X(q[3], r[3])))
    n[4] = X(q[3], r[3], q[7], r[7], r[4], rotr32(B, X(q[4], r[4])))
    n[5] = X(q[4], r[4], r[5], rotr32(B, X(q[5], r[5])))
    n[6] = X(q[5], r[5], r[6], rotr32(B, X(q[6], r[6])))
    n[7] = X(q[6], r[6], r[7], rotr32(B, X(q[7], r[7])))
    # Every n[i] reads the old q and r: keep them in m0..m7 first.
    tmp = [B.let(f"m{i}", n[i]) for i in range(8)]
    for i in range(8):
        q[i] = B.let(f"q{i}", tmp[i])


def round_key_words(B, w):
    """One round key (four little-endian words) as eight bitsliced words."""
    q = [None] * 8
    q[0], q[4] = interleave_in(B, w, None, None, "q0", "q4")
    for i in (1, 2, 3):
        q[i] = B.let(f"q{i}", q[0])
    for i in (5, 6, 7):
        q[i] = B.let(f"q{i}", q[4])
    ortho(B, q)
    out = []
    for half in (0, 4):
        comp = B.bor(*[B.band(q[half + i], B.const(0x1111111111111111 << i)) for i in range(4)])
        c = B.let("comp", comp)
        for i in range(4):
            # Bit i of each nibble, spread over the whole nibble.
            x = B.let("cx", B.band(B.sar(c, i), B.const(0x1111111111111111)))
            out.append(B.let(f"k{len(out)}", B.bor(x, B.shl(x, 1), B.shl(x, 2), B.shl(x, 3))))
    return out


def sub_word(B, x):
    q = [B.let("q0", x)] + [B.let(f"q{i}", B.const(0)) for i in range(1, 8)]
    ortho(B, q)
    sbox(B, q)
    ortho(B, q)
    return B.band(q[0], B.const(M32))


def encrypt4(B, q, round_key, rounds_loop):
    """FIPS 197 Cipher on the four blocks in q. round_key(B, r) gives the
    eight words of round key r; rounds_loop(body) runs rounds 1 .. Nr-1."""
    def ark(r):
        k = round_key(B, r)
        for i in range(8):
            q[i] = B.let(f"q{i}", B.xor(q[i], k[i]))
    ark(0)

    def middle(r):
        sbox(B, q)
        shift_rows(B, q)
        mix_columns(B, q)
        ark(r)
    rounds_loop(middle)
    sbox(B, q)
    shift_rows(B, q)
    ark("last")


# ---- Python model: the circuits on Python integers ---------------------------

def py_schedule(key):
    B = Eval()
    nk = len(key) // 4
    rounds = nk + 6
    w = [int.from_bytes(key[4 * i:4 * i + 4], "little") for i in range(nk)]
    rcon = [1, 2, 4, 8, 16, 32, 64, 128, 27, 54]
    tmp = w[-1]
    j = k = 0
    for i in range(nk, 4 * (rounds + 1)):
        if j == 0:
            tmp = ((tmp << 24) | (tmp >> 8)) & M32
            tmp = sub_word(B, tmp) ^ rcon[k]
        elif nk > 6 and j == 4:
            tmp = sub_word(B, tmp)
        tmp ^= w[i - nk]
        w.append(tmp)
        j += 1
        if j == nk:
            j = 0
            k += 1
    sk = []
    for r in range(rounds + 1):
        sk += round_key_words(B, w[4 * r:4 * r + 4])
    return rounds, sk


def py_encrypt_blocks(key, blocks):
    """Encrypt up to four 16-byte blocks with the bitsliced model."""
    B = Eval()
    rounds, sk = py_schedule(key)
    blocks = blocks + [bytes(16)] * (4 - len(blocks))
    q = [0] * 8
    for b in range(4):
        w = [int.from_bytes(blocks[b][4 * i:4 * i + 4], "little") for i in range(4)]
        q[b], q[b + 4] = interleave_in(B, w, None, None, "a", "b")
    ortho(B, q)

    def rk(B_, r):
        r = rounds if r == "last" else r
        return sk[8 * r:8 * r + 8]

    def loop(body):
        for r in range(1, rounds):
            body(r)
    encrypt4(B, q, rk, loop)
    ortho(B, q)
    out = []
    for b in range(4):
        w = interleave_out(B, q[b], q[b + 4], ["a", "b", "c", "d"])
        out.append(b"".join(x.to_bytes(4, "little") for x in w))
    return out


# ---- Independent textbook AES (FIPS 197 §5), for the self-test --------------

def gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ (0x11B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return r


@functools.lru_cache(maxsize=None)
def text_sbox():
    box = []
    for x in range(256):
        inv = 0 if x == 0 else next(y for y in range(1, 256) if gf_mul(x, y) == 1)
        s = inv
        for k in range(1, 5):
            s ^= ((inv << k) | (inv >> (8 - k))) & 0xFF
        box.append(s ^ 0x63)
    return tuple(box)


def text_encrypt(key, block):
    S = text_sbox()
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rc = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [S[b] for b in t[1:] + t[:1]]
            t[0] ^= rc
            rc = gf_mul(rc, 2)
        elif nk > 6 and i % nk == 4:
            t = [S[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    s = list(block)

    def ark(r):
        for c in range(4):
            for j in range(4):
                s[4 * c + j] ^= w[4 * r + c][j]
    ark(0)
    for r in range(1, nr + 1):
        s[:] = [S[b] for b in s]
        s[:] = [s[(4 * (c + j) + j) % 16] for c in range(4) for j in range(4)]
        if r != nr:
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                s[4 * c:4 * c + 4] = [
                    gf_mul(a[0], 2) ^ gf_mul(a[1], 3) ^ a[2] ^ a[3],
                    a[0] ^ gf_mul(a[1], 2) ^ gf_mul(a[2], 3) ^ a[3],
                    a[0] ^ a[1] ^ gf_mul(a[2], 2) ^ gf_mul(a[3], 3),
                    gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ gf_mul(a[3], 2),
                ]
        ark(r)
    return bytes(s)


FIPS197_C = [  # Appendix C.1-C.3
    ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
    ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
    ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"),
]


def self_test():
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    for key_hex, ct_hex in FIPS197_C:
        key = bytes.fromhex(key_hex)
        assert text_encrypt(key, pt).hex() == ct_hex, "textbook AES vs FIPS 197 C"
        assert py_encrypt_blocks(key, [pt])[0].hex() == ct_hex, "bitsliced model vs FIPS 197 C"
    # The S-box circuit on all 256 inputs, bit-plane by bit-plane.
    S = text_sbox()
    B = Eval()
    for base in range(0, 256, 64):
        q = [0] * 8
        for lane in range(64):
            for bit in range(8):
                q[bit] |= ((base + lane) >> bit & 1) << lane
        sbox(B, q)
        for lane in range(64):
            got = sum(((q[bit] >> lane) & 1) << bit for bit in range(8))
            assert got == S[base + lane], f"S-box circuit at {base + lane:#x}"
    rng = random.Random(197)
    for n in range(300):
        key = bytes(rng.randrange(256) for _ in range((16, 24, 32)[n % 3]))
        blocks = [bytes(rng.randrange(256) for _ in range(16)) for _ in range(4)]
        got = py_encrypt_blocks(key, blocks)
        for b in range(4):
            assert got[b] == text_encrypt(key, blocks[b]), "bitsliced model vs textbook AES"
    for _ in range(300):
        y, h = rng.getrandbits(128), rng.getrandbits(128)
        zh, zl = ghash_mul_model(y >> 64, y & M64, h >> 64, h & M64)
        assert (zh << 64) | zl == gf128_textbook(y, h), "GHASH multiply model"
    # SP 800-38D / McGrew-Viega test case 2: H = E(0^128, 0^128) and
    # GHASH(H, {}, C) for C = 0388dace...; X1 = C * H, X2 = (X1 ^ L) * H.
    h = int("66e94bd4ef8a2c3b884cfa59ca342b2e", 16)
    c = int("0388dace60b6a392f328c2b971b2fe78", 16)
    x1 = gf128_textbook(c, h)
    assert gf128_textbook(x1 ^ 128, h) == int("f38cbb1ad69223dcc3457ae5b6b0f885", 16), "GHASH test case 2"
    return ("ok: FIPS 197 C.1-C.3, 256 S-box inputs, 300 random keys x 4 blocks, "
            "300 GHASH products, GCM test case 2 GHASH")


# ---- FREAK emission -----------------------------------------------------------

HEADER = """\
-- GENERATED by tools/gen_aes.py (BearSSL aes_ct64 layout, Boyar-Peralta
-- S-box). Do not edit.
-- ===================================================================
-- kekkai::aesblock: constant-time bitsliced AES (FIPS 197) and the
-- GHASH multiply (SP 800-38D)
-- ===================================================================
-- Four blocks travel together in q0..q7; every step is a fixed sequence of
-- &, |, ^ and shifts, with no table, branch or index that depends on a key
-- or data bit, and no arithmetic (V3.5 + - * trap on overflow). `>>` is
-- arithmetic in V3.5: a right shift that must be logical is always followed
-- by a mask that clears the top bits. GHASH multiplies with wrapping_mul
-- (BearSSL ghash_ctmul64): integer products of operands with holes.
--
-- Expanded keys are List<int>: (Nr + 1) round keys of eight words each.
-- ===================================================================
-- The circuits are ported from BearSSL and carry its notice:
--
-- Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>
--
-- Permission is hereby granted, free of charge, to any person obtaining
-- a copy of this software and associated documentation files (the
-- "Software"), to deal in the Software without restriction, including
-- without limitation the rights to use, copy, modify, merge, publish,
-- distribute, sublicense, and/or sell copies of the Software, and to
-- permit persons to whom the Software is furnished to do so, subject to
-- the following conditions:
--
-- The above copyright notice and this permission notice shall be
-- included in all copies or substantial portions of the Software.
--
-- THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
-- EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
-- MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
-- NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
-- BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
-- ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
-- CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
-- SOFTWARE.
-- ===================================================================

use self::core::{kk_secret_buffer, kk_wipe_bytes}

shape KkPair {
    hi: int,
    lo: int,
}

shape KkRoundKey {
    k0: int, k1: int, k2: int, k3: int,
    k4: int, k5: int, k6: int, k7: int,
}"""


def declare(names, indent):
    return [f"{indent}pilot mut {n} = 0" for n in names]


def gen_sub_word():
    E = Emit("    ")
    r = sub_word(E, "x")
    body = E.lines + [f"    give back {r}"]
    out = ["", "-- SubWord of FIPS 197 §5.2 on a 32-bit word, through the S-box circuit.",
           "task kk_aes_sub_word(x: int) -> int {", "    pilot ones = 0 - 1"]
    out += declare(E.names, "    ") + body + ["}"]
    return out


def gen_round_key():
    E = Emit("    ")
    k = round_key_words(E, ["w0in", "w1in", "w2in", "w3in"])
    out = ["", "-- Round key (w0in .. w3in, little-endian schedule words) as eight",
           "-- bitsliced words. No list or buffer inside, so the qualification",
           "-- gate can check the compiled body has no branch (qual/run_qual.py).",
           "task kk_aes_round_key(w0in: int, w1in: int, w2in: int, w3in: int) -> KkRoundKey {"]
    out += declare(E.names, "    ") + E.lines
    out += ["    give back KkRoundKey { " + ", ".join(f"k{i}: {x}" for i, x in enumerate(k)) + " }", "}"]
    return out


def bswap32(x):
    return (f"((({x} >> 24) & 0xFF) | (({x} >> 8) & 0xFF00) | "
            f"(({x} << 8) & 0xFF0000) | (({x} & 0xFF) << 24))")


def gen_ctr():
    ind = "        "
    E = Emit(ind)
    q = [None] * 8
    for b in range(4):
        E.lines.append(f"{ind}cb = (ctr + {b}) & 0xFFFFFFFF")
        q[b], q[b + 4] = interleave_in(E, ["n0", "n1", "n2", bswap32("cb")], None, None, f"q{b}", f"q{b + 4}")
    ortho(E, q)

    def rk(B, r):
        # Round keys live in locals, loaded once per call: no runtime call
        # per use. The last round's keys are picked for the key size.
        if r == "last":
            return [f"fk{i}" for i in range(8)]
        return [f"k{8 * r + i}" for i in range(8)]

    def loop(body):
        # Rounds 1 .. 9 always run; 10 .. 11 for AES-192 and -256, 12 .. 13
        # for AES-256. `rounds` is public (it follows from the key length).
        for r in range(1, 10):
            body(r)
        for lo, hi, need in ((10, 12, 10), (12, 14, 12)):
            E.lines.append(f"{E.indent}if rounds > {need} {{")
            saved = E.indent
            E.indent = saved + "    "
            for r in range(lo, hi):
                body(r)
            E.indent = saved
            E.lines.append(f"{E.indent}}}")
    encrypt4(E, q, rk, loop)
    ortho(E, q)
    ks = []
    for b in range(4):
        ks += interleave_out(E, q[b], q[b + 4], [f"x{4 * b + i}" for i in range(4)])
    names = list(E.names)
    out = ["",
           "-- dst gets src[from .. from + n) xor the AES-CTR keystream: block i is",
           "-- E(K, n0 n1 n2 || BE32(counter + i mod 2^32)), the GCM layout of",
           "-- SP 800-38D §6.5 (n0..n2 are the first 12 bytes as little-endian",
           "-- words). sk[kb ..] is an expanded key of `rounds` rounds. Four",
           "-- blocks per pass; full 64-byte chunks move as little-endian lanes,",
           "-- a final partial chunk byte by byte. Lengths and counters are public.",
           "task kk_aes_ctr_xor(sk: List<int>, kb: int, rounds: int, n0: int, n1: int, n2: int, counter: int, src: ByteBuffer, from: int, n: int, dst: ByteBuffer) -> void {",
           "    pilot mut s = src",
           "    pilot mut o = dst",
           "    pilot ones = 0 - 1",
           "    -- The round keys, in locals for the whole call."]
    out += [f"    pilot mut k{i} = sk[kb + {i}]" for i in range(80)]
    out += [f"    pilot mut k{i} = 0" for i in range(80, 112)]
    out += ["    if rounds > 10 {"] + [f"        k{i} = sk[kb + {i}]" for i in range(80, 96)] + ["    }",
            "    if rounds > 12 {"] + [f"        k{i} = sk[kb + {i}]" for i in range(96, 112)] + ["    }"]
    out += [f"    pilot mut fk{i} = sk[kb + 8 * rounds + {i}]" for i in range(8)]
    out += [
           "    pilot mut cb = 0",
           "    pilot mut ctr = counter",
           "    pilot mut moved = 0"]
    out += declare(names, "    ")
    out += ["    s.seek(from)", "    repeat while moved < n {"]
    out += E.lines
    out += ["        if n - moved >= 64 {"]
    for i in range(8):
        out.append(f"            o.write_int(s.read_int() ^ ({ks[2 * i]} | ({ks[2 * i + 1]} << 32)))")
    out += ["            moved += 64",
            "        } else {",
            "            -- The last, partial chunk: keystream bytes in order.",
            "            pilot kw: List<int> = [" + ", ".join(ks) + "]",
            "            pilot mut j = 0",
            "            repeat while moved < n {",
            "                o.write_byte(s.read_byte() ^ ((kw[j >> 2] >> ((j & 3) << 3)) & 255))",
            "                j += 1",
            "                moved += 1",
            "            }",
            "            repeat 16 times {",
            "                kw[j & 15] = 0",
            "                j += 1",
            "            }",
            "        }",
            "        ctr = (ctr + 4) & 0xFFFFFFFF",
            "    }",
            "    -- Don't leave keystream or state in the locals."]
    out += [f"    {n} = 0" for n in names]
    out += [f"    k{i} = 0" for i in range(112)]
    out += [f"    fk{i} = 0" for i in range(8)]
    out += ["    s.seek(0)", "}"]
    return out


# ---- GHASH by integer multiplication (BearSSL ghash_ctmul64) ---------------
#
# A carryless 64x64 product from four ordinary multiplications per term:
# x and y are split into the bits at positions = 0, 1, 2, 3 (mod 4), so in
# each integer product the carries pile up only in the three bit positions
# between two kept ones and never reach a kept bit (BearSSL's bmul64). The
# product's low 64 bits come straight out; the high 64 bits are the low
# bits of the product of the bit-reversed operands, reversed back. Karatsuba
# makes it three products per 128-bit half, six in all; then the 256-bit
# result is shifted left one bit (GCM's reflected bit order) and reduced by
# x^128 + x^7 + x^2 + x + 1. Every step is a fixed sequence of
# wrapping_mul, &, ^, |, << and shr_logical on all words: constant time
# wherever 64-bit multiplication is (every 64-bit CPU FREAK targets).

GHASH_MASKS = (0x1111111111111111, 0x2222222222222222, 0x4444444444444444, 0x8888888888888888)
REV_STEPS = ((0x5555555555555555, 1), (0x3333333333333333, 2), (0x0F0F0F0F0F0F0F0F, 4),
             (0x00FF00FF00FF00FF, 8), (0x0000FFFF0000FFFF, 16))


def bmul64_model(x, y):
    xs = [x & m for m in GHASH_MASKS]
    ys = [y & m for m in GHASH_MASKS]
    z = 0
    for k in range(4):
        t = 0
        for i in range(4):
            t ^= (xs[i] * ys[(k - i) % 4]) & M64
        z |= t & GHASH_MASKS[k]
    return z


def rev64_model(x):
    for m, s in REV_STEPS:
        x = ((x & m) << s) & M64 | ((x >> s) & m)
    return ((x << 32) & M64) | (x >> 32)


def ghash_mul_model(yh, yl, hh, hl):
    """(yh, yl) * (hh, hl): BearSSL ghash_ctmul64's step, on 64-bit words
    (y1/h1 are the first eight bytes, big-endian)."""
    y1, y0, h1, h0 = yh, yl, hh, hl
    h0r, h1r = rev64_model(h0), rev64_model(h1)
    h2, h2r = h0 ^ h1, h0r ^ h1r
    y1r, y0r = rev64_model(y1), rev64_model(y0)
    y2, y2r = y0 ^ y1, y0r ^ y1r
    z0, z1, z2 = bmul64_model(y0, h0), bmul64_model(y1, h1), bmul64_model(y2, h2)
    z0h, z1h, z2h = bmul64_model(y0r, h0r), bmul64_model(y1r, h1r), bmul64_model(y2r, h2r)
    z2 ^= z0 ^ z1
    z2h ^= z0h ^ z1h
    z0h, z1h, z2h = rev64_model(z0h) >> 1, rev64_model(z1h) >> 1, rev64_model(z2h) >> 1
    v0, v1, v2, v3 = z0, z0h ^ z2, z1 ^ z2h, z1h
    v3 = ((v3 << 1) & M64) | (v2 >> 63)
    v2 = ((v2 << 1) & M64) | (v1 >> 63)
    v1 = ((v1 << 1) & M64) | (v0 >> 63)
    v0 = (v0 << 1) & M64
    v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7)
    v1 ^= ((v0 << 63) ^ (v0 << 62) ^ (v0 << 57)) & M64
    v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7)
    v2 ^= ((v1 << 63) ^ (v1 << 62) ^ (v1 << 57)) & M64
    return v3, v2


def gf128_textbook(x, y):
    """The product in GCM's bit order, straight from §6.3."""
    R = 0xE1 << 120
    z, v = 0, y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ R if v & 1 else v >> 1
    return z


def rev64_lines(ind, dst, src):
    out = [f"{ind}{dst} = {src}"]
    for m, s in REV_STEPS:
        out.append(f"{ind}{dst} = (({dst} & 0x{m:016X}) << {s}) | ({dst}.shr_logical({s}) & 0x{m:016X})")
    out.append(f"{ind}{dst} = ({dst} << 32) | {dst}.shr_logical(32)")
    return out


def bmul64_lines(ind, dst, x, y):
    """dst = bmul64(x, y), through the scratch locals a0..a3 / b0..b3."""
    out = []
    for i, m in enumerate(GHASH_MASKS):
        out.append(f"{ind}a{i} = {x} & 0x{m:016X}")
    for i, m in enumerate(GHASH_MASKS):
        out.append(f"{ind}b{i} = {y} & 0x{m:016X}")
    terms = []
    for k in range(4):
        prods = " ^ ".join(f"a{i}.wrapping_mul(b{(k - i) % 4})" for i in range(4))
        terms.append(f"(({prods}) & 0x{GHASH_MASKS[k]:016X})")
    out.append(f"{ind}{dst} = " + " | ".join(terms))
    return out


GHASH_LOCALS = ["a0", "a1", "a2", "a3", "b0", "b1", "b2", "b3", "y0r", "y1r", "y2",
                "y2r", "z0", "z1", "z2", "z0h", "z1h", "z2h", "v0", "v1", "v2", "v3"]


def ghash_step_lines(ind):
    """y1, y0 = (y1, y0) * H; needs h1, h0, h2 and their reversals."""
    out = []
    out += rev64_lines(ind, "y1r", "y1")
    out += rev64_lines(ind, "y0r", "y0")
    out += [f"{ind}y2 = y0 ^ y1", f"{ind}y2r = y0r ^ y1r"]
    out += bmul64_lines(ind, "z0", "y0", "h0")
    out += bmul64_lines(ind, "z1", "y1", "h1")
    out += bmul64_lines(ind, "z2", "y2", "h2")
    out += bmul64_lines(ind, "z0h", "y0r", "h0r")
    out += bmul64_lines(ind, "z1h", "y1r", "h1r")
    out += bmul64_lines(ind, "z2h", "y2r", "h2r")
    out += [f"{ind}z2 = z2 ^ z0 ^ z1", f"{ind}z2h = z2h ^ z0h ^ z1h"]
    for z in ("z0h", "z1h", "z2h"):
        out += rev64_lines(ind, z, z)
        out.append(f"{ind}{z} = {z}.shr_logical(1)")
    out += [f"{ind}v0 = z0", f"{ind}v1 = z0h ^ z2", f"{ind}v2 = z1 ^ z2h", f"{ind}v3 = z1h",
            f"{ind}v3 = (v3 << 1) | v2.shr_logical(63)",
            f"{ind}v2 = (v2 << 1) | v1.shr_logical(63)",
            f"{ind}v1 = (v1 << 1) | v0.shr_logical(63)",
            f"{ind}v0 = v0 << 1",
            f"{ind}v2 = v2 ^ v0 ^ v0.shr_logical(1) ^ v0.shr_logical(2) ^ v0.shr_logical(7)",
            f"{ind}v1 = v1 ^ (v0 << 63) ^ (v0 << 62) ^ (v0 << 57)",
            f"{ind}v3 = v3 ^ v1 ^ v1.shr_logical(1) ^ v1.shr_logical(2) ^ v1.shr_logical(7)",
            f"{ind}v2 = v2 ^ (v1 << 63) ^ (v1 << 62) ^ (v1 << 57)",
            f"{ind}y0 = v2",
            f"{ind}y1 = v3"]
    return out


def ghash_key_lines(ind):
    out = [f"{ind}pilot h1 = hh", f"{ind}pilot h0 = hl", f"{ind}pilot mut h1r = 0", f"{ind}pilot mut h0r = 0"]
    out += rev64_lines(ind, "h1r", "h1")
    out += rev64_lines(ind, "h0r", "h0")
    out += [f"{ind}pilot h2 = h0 ^ h1", f"{ind}pilot h2r = h0r ^ h1r"]
    out += [f"{ind}pilot mut {n} = 0" for n in GHASH_LOCALS]
    return out


def gen_ghash_mul():
    """GHASH multiply and the whole-block GHASH loop (ghash_ctmul64)."""
    out = ["",
           "-- (xh, xl) * (hh, hl) in GF(2^128), GCM's bit order (SP 800-38D §6.3),",
           "-- by integer multiplication with holes (BearSSL ghash_ctmul64): no",
           "-- table, branch or index on any bit. Ints in, a KkPair out.",
           "task kk_ghash_mul(xh: int, xl: int, hh: int, hl: int) -> KkPair {"]
    out += ghash_key_lines("    ")
    out += ["    pilot mut y1 = xh", "    pilot mut y0 = xl"]
    out += ghash_step_lines("    ")
    out += ["    give back KkPair { hi: y1, lo: y0 }", "}", "",
            "-- Y = (Y xor X) * H for nb whole 16-byte blocks X read from d's read",
            "-- position (st: 0..1 Y, 2..3 H, big-endian halves). The key's",
            "-- reversals are computed once per call.",
            "task kk_ghash_blocks(st: List<int>, data: ByteBuffer, nb: int) -> void {",
            "    pilot mut d = data",
            "    pilot hh = st[2]",
            "    pilot hl = st[3]"]
    out += ghash_key_lines("    ")
    out += ["    pilot mut y1 = st[0]", "    pilot mut y0 = st[1]",
            "    repeat nb times {",
            "        -- Two statements: the reads must happen in this order.",
            "        pilot bh = d.read_int_be()",
            "        pilot bl = d.read_int_be()",
            "        y1 = y1 ^ bh",
            "        y0 = y0 ^ bl"]
    out += ghash_step_lines("        ")
    out += ["    }",
            "    st[0] = y1",
            "    st[1] = y0",
            "    -- Don't leave products of the hash key in the locals."]
    out += [f"    {n} = 0" for n in GHASH_LOCALS]
    out += ["    h1r = 0", "    h0r = 0", "}"]
    return out


def generate():
    out = HEADER.split("\n")
    out += gen_sub_word()
    out += gen_round_key()
    out += gen_ctr()
    out += gen_ghash_mul()
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        print(self_test())
        return
    self_test()
    text = generate()
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        with open(sys.argv[2], encoding="utf-8") as f:
            if f.read() != text:
                sys.exit(f"{sys.argv[2]} is out of date: run tools/gen_aes.py")
        return
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
