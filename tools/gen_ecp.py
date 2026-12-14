#!/usr/bin/env python3
"""Generate src/p256.fk or src/p384.fk: arithmetic for the NIST prime
curves P-256 and P-384 (FIPS 186-5, SP 800-186 §3.2.1) in FREAK V3.5.

Two prime fields per curve: GF(p) for coordinates and GF(n) for scalars
(ECDSA). An element is L limbs of 28 bits, nonnegative, in Montgomery
form (a * 2^(28 L) mod m) and always canonical: every operation returns
a value in [0, m) with every limb in [0, 2^28). Multiplication is
Montgomery's REDC, word by word, on product-scanned columns (a column
holds at most 2 L products of 56 bits: below 2^61); addition and
subtraction carry and then add or subtract the modulus under a mask.
Everything is straight-line: no branch, table index or loop depends on a
limb value.

The curve formulas are the complete ones of Renes, Costello and Batina,
"Complete addition formulas for prime order elliptic curves" (EUROCRYPT
2016, eprint 2015/1060), Algorithms 4 (addition) and 6 (doubling) for
a = -3, on homogeneous projective points (X : Y : Z). Complete: they
give the right answer for every pair of points, the point at infinity
(0 : 1 : 0) and P + P and P + (-P) included, so a scalar multiplication
built from them has no exceptional case to branch on.

Each circuit is written once against a backend and runs three ways: on
Python integers that model V3.5 (an int64 + - * overflow raises),
checked against Python big integers; on ranges (Bound), which proves no
+ - * leaves int64 for any input, so the FREAK can use wrapping_* with
no overflow branch; and to print FREAK. The point formulas are printed
whole, every field operation inlined on locals, so a point add or double
reads its inputs from the list once and writes the result once.

    python3 -I tools/gen_ecp.py 256 > src/p256.fk
    python3 -I tools/gen_ecp.py 384 > src/p384.fk
    python3 -I tools/gen_ecp.py 256 --check src/p256.fk
    python3 -I tools/gen_ecp.py --self-test
"""
import random
import sys

W = 28
MASK = (1 << W) - 1
I64 = 1 << 63

# FIPS 186-5 / SP 800-186 §3.2.1.3 (P-256) and §3.2.1.4 (P-384).
CURVES = {
    256: dict(
        p=(1 << 256) - (1 << 224) + (1 << 192) + (1 << 96) - 1,
        n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
        b=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
        gx=0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        gy=0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5,
    ),
    384: dict(
        p=(1 << 384) - (1 << 128) - (1 << 96) + (1 << 32) - 1,
        n=int("ffffffffffffffffffffffffffffffffffffffffffffffff"
              "c7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16),
        b=int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe814112"
              "0314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16),
        gx=int("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b98"
               "59f741e082542a385502f25dbf55296c3a545e3872760ab7", 16),
        gy=int("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c"
               "e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", 16),
    ),
}


class Field:
    """A prime modulus m as L limbs of W bits, with REDC constants."""

    def __init__(self, m, bits):
        self.m = m
        self.bits = bits
        self.nbytes = bits // 8
        self.L = -(-bits // W)
        self.R = 1 << (W * self.L)
        assert self.R > 4 * m
        self.limbs = to_limbs(m, self.L)
        self.n0 = (-pow(m, -1, 1 << W)) % (1 << W)
        self.r2 = self.R * self.R % m

    def mont(self, v):
        return v * self.R % self.m

    def unmont(self, v):
        return v * pow(self.R, -1, self.m) % self.m


def to_limbs(v, L):
    return [(v >> (W * i)) & MASK for i in range(L)]


def value(h):
    return sum(x << (W * i) for i, x in enumerate(h))


class Eval:
    """V3.5 semantics on Python ints: + - * raise where V3.5 would trap,
    >> is arithmetic."""

    def __init__(self):
        self.peak = 0

    def line(self, text):
        pass

    def _chk(self, v):
        if not -I64 <= v < I64:
            raise OverflowError("V3.5 would trap")
        self.peak = max(self.peak, abs(v))
        return v

    def let(self, name, v):
        return v

    def add(self, a, b):
        return self._chk(a + b)

    def sub(self, a, b):
        return self._chk(a - b)

    def mul(self, a, b):
        return self._chk(a * b)

    def sar(self, a, n):
        return a >> n

    def band(self, a, b):
        return a & b

    def bxor(self, a, b):
        return a ^ b

    def const(self, c):
        return c


class Bound:
    """Interval arithmetic over the same circuits: a value is (lo, hi), the
    range it can take for every input in the ranges given. add / sub / mul
    raise when a range leaves int64, so a pass proves that no input in
    range makes an operation wrap: the generated wrapping_* never does.
    & and ^ are bounded only where an operand is nonnegative or the -1 / 0
    mask of the circuits; anything else is int64's full range, which then
    fails the next + - *."""

    FULL = (-I64, I64 - 1)

    def __init__(self):
        self.peak = 0

    def line(self, text):
        pass

    @staticmethod
    def iv(x):
        return x if isinstance(x, tuple) else (int(x), int(x))

    def _chk(self, lo, hi):
        if not (-I64 <= lo and hi < I64):
            raise OverflowError(f"range [{lo}, {hi}] leaves int64")
        self.peak = max(self.peak, abs(lo), abs(hi))
        return (lo, hi)

    def let(self, name, v):
        return v

    def add(self, a, b):
        (al, ah), (bl, bh) = self.iv(a), self.iv(b)
        return self._chk(al + bl, ah + bh)

    def sub(self, a, b):
        (al, ah), (bl, bh) = self.iv(a), self.iv(b)
        return self._chk(al - bh, ah - bl)

    def mul(self, a, b):
        (al, ah), (bl, bh) = self.iv(a), self.iv(b)
        c = (al * bl, al * bh, ah * bl, ah * bh)
        return self._chk(min(c), max(c))

    def sar(self, a, n):
        lo, hi = self.iv(a)
        return (lo >> n, hi >> n)

    def band(self, a, b):
        (al, ah), (bl, bh) = self.iv(a), self.iv(b)
        if al >= 0 and bl >= 0:
            return (0, min(ah, bh))
        if al >= 0 or bl >= 0:
            return (0, ah if al >= 0 else bh)
        if bl >= -1 and bh <= 0:             # x & mask, mask in {-1, 0}
            return (min(0, al), max(0, ah))
        if al >= -1 and ah <= 0:
            return (min(0, bl), max(0, bh))
        return self.FULL

    def bxor(self, a, b):
        (al, ah), (bl, bh) = self.iv(a), self.iv(b)
        if al >= 0 and bl >= 0:
            return (0, (1 << max(ah, bh).bit_length()) - 1)
        return self.FULL

    def const(self, c):
        return c


def receiver(a):
    """a as the receiver of a method call: a bare literal gets parentheses."""
    a = str(a)
    return f"({a})" if a[0].isdigit() or a[0] == "-" else a


class Emit:
    def __init__(self):
        self.lines = []
        self.declared = set()
        self.indent = "    "

    def line(self, text):
        self.lines.append(self.indent + text)

    def let(self, name, v):
        if v == name:
            return name
        if name in self.declared:
            self.line(f"{name} = {v}")
        else:
            self.declared.add(name)
            self.line(f"pilot mut {name} = {v}")
        return name

    # Limb arithmetic is printed as wrapping_* (Freak-lang #469): no
    # overflow test and branch per operation, which made the inlined point
    # formulas slow to compile and slow to run. They never wrap: Bound
    # (below) proves every + - * of every circuit stays inside int64 for
    # all canonical inputs, and Eval checks the same on the tested values.
    def add(self, a, b):
        return f"{receiver(a)}.wrapping_add({b})"

    def sub(self, a, b):
        return f"{receiver(a)}.wrapping_sub({b})"

    def mul(self, a, b):
        return f"{receiver(a)}.wrapping_mul({b})"

    def sar(self, a, n):
        return f"({a} >> {n})"

    def band(self, a, b):
        return f"({a} & {b})"

    def bxor(self, a, b):
        return f"({a} ^ {b})"

    def const(self, c):
        return str(c)


# ----------------------------------------------------------------- circuits
# An operand is a list of L limbs: names (Emit), ints (Eval), or Python
# ints standing for constants (both). A constant limb of 0 drops its
# products.

def term(B, a, b):
    """a * b, or None for a constant zero."""
    ca, cb = is_const_limb(a), is_const_limb(b)
    if (ca and a == 0) or (cb and b == 0):
        return None
    if ca and cb:
        return B.const(a * b)
    if ca:
        return B.mul(b, B.const(a))
    if cb:
        return B.mul(a, B.const(b))
    return B.mul(a, b)


def is_const_limb(x):
    return isinstance(x, Const)


class Const(int):
    """A limb known when generating (a constant of the formulas)."""


def const_limbs(v, L):
    return [Const(x) for x in to_limbs(v, L)]


def total(B, parts):
    parts = [t for t in parts if t is not None]
    if not parts:
        return B.const(0)
    acc = parts[0]
    for t in parts[1:]:
        acc = B.add(acc, t)
    return acc


def redc(B, F, t, out):
    """t (2L columns, each below 2^61, value below m * R) / R mod m, as
    a canonical element. Word-by-word REDC: column i takes the carry of
    column i - 1 (exact: that column is now a multiple of 2^W), then
    m_i = column * n0 mod 2^W and m_i * m is added from column i on."""
    L = F.L
    t = list(t)
    for i in range(L):
        if i > 0:
            c = B.let("cc", B.sar(t[i - 1], W))
            t[i] = B.let(f"u{i}", B.add(t[i], c))
        q = B.let("mq", B.band(B.mul(B.band(t[i], B.const(MASK)), B.const(F.n0)), B.const(MASK)))
        for j in range(L):
            if F.limbs[j] == 0:
                continue
            t[i + j] = B.let(f"u{i + j}", B.add(t[i + j], B.mul(q, B.const(F.limbs[j]))))
    # Columns L .. 2L - 1 hold the quotient (below 2m < R), uncarried.
    r = []
    c = B.let("cc", B.sar(t[L - 1], W))
    for k in range(L):
        v = B.let(f"u{L + k}", B.add(t[L + k], c))
        if k < L - 1:
            c = B.let("cc", B.sar(v, W))
            r.append(B.let(f"{out}{k}", B.band(v, B.const(MASK))))
        else:
            r.append(B.let(f"{out}{k}", v))
    return cond_sub(B, F, r, out)


def cond_sub(B, F, h, out):
    """h (limbs in [0, 2^W), the top one may run to 2^W too; value below
    2m) minus m when that doesn't go negative: canonical."""
    L = F.L
    s = []
    c = B.const(0)
    for i in range(L):
        v = B.let("sv", B.add(B.sub(h[i], B.const(F.limbs[i])), c) if i else B.sub(h[i], B.const(F.limbs[i])))
        c = B.let("sc", B.sar(v, W))
        s.append(B.let(f"s{i}", B.band(v, B.const(MASK))))
    # sc is -1 when h < m (keep h), 0 otherwise (keep s). Either way the
    # result is below m, so its top limb fits in W bits; the & MASK there
    # changes no value but bounds the limb syntactically, so Bound proves
    # each operation for any inputs with limbs in [0, 2^W) on its own.
    keep = B.let("sk", c)
    r = [B.bxor(s[i], B.band(B.bxor(s[i], h[i]), keep)) for i in range(L)]
    r[L - 1] = B.band(r[L - 1], B.const(MASK))
    return [B.let(f"{out}{i}", r[i]) for i in range(L)]


def columns(B, F, f, g, square):
    L = F.L
    cols = [[] for _ in range(2 * L)]
    if square:
        dbl = [None] * L
        for i in range(L):
            for j in range(i, L):
                if i == j:
                    cols[2 * i].append(B.mul(f[i], f[i]))
                else:
                    if dbl[i] is None:
                        dbl[i] = B.let(f"d{i}", B.add(f[i], f[i]))
                    cols[i + j].append(B.mul(dbl[i], f[j]))
    else:
        for i in range(L):
            for j in range(L):
                cols[i + j].append(term(B, f[i], g[j]))
    return [B.let(f"u{k}", total(B, cols[k])) for k in range(2 * L)]


def mmul(B, F, f, g, out="r"):
    return redc(B, F, columns(B, F, f, g, False), out)


def msq(B, F, f, out="r"):
    return redc(B, F, columns(B, F, f, f, True), out)


def madd(B, F, f, g, out="r"):
    """f + g mod m (canonical inputs)."""
    L = F.L
    h = []
    c = None
    for i in range(L):
        v = B.add(f[i], g[i]) if c is None else B.add(B.add(f[i], g[i]), c)
        v = B.let("av", v)
        if i < L - 1:
            c = B.let("ac", B.sar(v, W))
            h.append(B.let(f"h{i}", B.band(v, B.const(MASK))))
        else:
            h.append(B.let(f"h{i}", v))
    return cond_sub(B, F, h, out)


def msub(B, F, f, g, out="r"):
    """f - g mod m (canonical inputs): borrow chain, then + m under the
    final borrow's mask."""
    L = F.L
    t = []
    c = None
    for i in range(L):
        v = B.sub(f[i], g[i]) if c is None else B.add(B.sub(f[i], g[i]), c)
        v = B.let("bv", v)
        c = B.let("bc", B.sar(v, W))
        t.append(B.let(f"h{i}", B.band(v, B.const(MASK))))
    keep = B.let("bk", c)
    r = []
    c = None
    for i in range(L):
        add = B.band(B.const(F.limbs[i]), keep)
        v = B.add(t[i], add) if c is None else B.add(B.add(t[i], add), c)
        v = B.let("bv", v)
        c = B.let("bc", B.sar(v, W))
        r.append(B.let(f"{out}{i}", B.band(v, B.const(MASK))))
    return r


def from_bytes_raw(B, F, s):
    """Big-endian bytes s (F.nbytes of them) as L limbs of W bits."""
    nb = F.nbytes
    h = []
    for i in range(F.L):
        lo, hi = W * i, min(W * i + W, 8 * nb)
        parts = []
        for k in range(nb):
            bit = 8 * (nb - 1 - k)          # lowest bit of byte k
            if bit + 8 <= lo or bit >= hi:
                continue
            if bit >= lo:
                parts.append(shl(B, s[k], bit - lo))
            else:
                parts.append(B.sar(s[k], lo - bit))
        v = parts[0]
        for x in parts[1:]:
            v = B.add(v, x)
        h.append(B.let(f"h{i}", B.band(v, B.const(MASK))))
    return h


def shl(B, a, n):
    """a << n for a small nonnegative a, as a multiply (no shift needed
    on bytes; V3.5 << would do too)."""
    if n == 0:
        return a
    return B.mul(a, B.const(1 << n))


def to_bytes(B, F, h):
    """Canonical limbs as F.nbytes big-endian byte expressions."""
    nb = F.nbytes
    out = []
    for k in range(nb):
        lo = 8 * (nb - 1 - k)
        parts = []
        for i in range(F.L):
            a, b = W * i, W * i + W
            if b <= lo or a >= lo + 8:
                continue
            if a <= lo:
                parts.append(B.sar(h[i], lo - a))
            else:
                parts.append(shl(B, h[i], a - lo))
        v = parts[0]
        for x in parts[1:]:
            v = B.bxor(v, x)
        out.append(B.band(v, B.const(255)))
    return out


# ------------------------------------------------------- composite circuits

def into(B, F, prefix, h):
    return [B.let(f"{prefix}{i}", h[i]) for i in range(F.L)]


class LimbOps:
    """Field operations on limb lists (the model): each result is copied
    into locals named by its destination."""

    def __init__(self, B, C):
        self.B, self.F, self.b = B, C.F, C.bm

    def mul(self, pre, f, g):
        return into(self.B, self.F, pre, mmul(self.B, self.F, f, g))

    def sq(self, pre, f):
        return into(self.B, self.F, pre, msq(self.B, self.F, f))

    def add(self, pre, f, g):
        return into(self.B, self.F, pre, madd(self.B, self.F, f, g))

    def sub(self, pre, f, g):
        return into(self.B, self.F, pre, msub(self.B, self.F, f, g))

    def one_if_zero(self, pre, z, f):
        """f, or 1 (Montgomery form) where z is the zero element, picked
        with a mask: the limbs of a canonical z are nonnegative, so z = 0
        exactly when their sum is, and (sum - 1) >> 63 is then -1."""
        B, F = self.B, self.F
        m = B.let("zm", B.sar(B.sub(total(B, z), B.const(1)), 63))
        one = const_limbs(F.mont(1), F.L)
        return [B.let(f"{pre}{i}", B.bxor(f[i], B.band(B.bxor(f[i], B.const(one[i])), m)))
                for i in range(F.L)]


def pt_add(O, p, q):
    """Renes-Costello-Batina 2016 Algorithm 4: complete addition for
    a = -3. p, q, result: (X, Y, Z)."""
    b = O.b
    X1, Y1, Z1 = p
    X2, Y2, Z2 = q
    mul, add, sub = O.mul, O.add, O.sub
    t0 = mul("t0_", X1, X2)
    t1 = mul("t1_", Y1, Y2)
    t2 = mul("t2_", Z1, Z2)
    t3 = add("t3_", X1, Y1)
    t4 = add("t4_", X2, Y2)
    t3 = mul("t3_", t3, t4)
    t4 = add("t4_", t0, t1)
    t3 = sub("t3_", t3, t4)
    t4 = add("t4_", Y1, Z1)
    X3 = add("x3_", Y2, Z2)
    t4 = mul("t4_", t4, X3)
    X3 = add("x3_", t1, t2)
    t4 = sub("t4_", t4, X3)
    X3 = add("x3_", X1, Z1)
    Y3 = add("y3_", X2, Z2)
    X3 = mul("x3_", X3, Y3)
    Y3 = add("y3_", t0, t2)
    Y3 = sub("y3_", X3, Y3)
    Z3 = mul("z3_", b, t2)
    X3 = sub("x3_", Y3, Z3)
    Z3 = add("z3_", X3, X3)
    X3 = add("x3_", X3, Z3)
    Z3 = sub("z3_", t1, X3)
    X3 = add("x3_", t1, X3)
    Y3 = mul("y3_", b, Y3)
    t1 = add("t1_", t2, t2)
    t2 = add("t2_", t1, t2)
    Y3 = sub("y3_", Y3, t2)
    Y3 = sub("y3_", Y3, t0)
    t1 = add("t1_", Y3, Y3)
    Y3 = add("y3_", t1, Y3)
    t1 = add("t1_", t0, t0)
    t0 = add("t0_", t1, t0)
    t0 = sub("t0_", t0, t2)
    t1 = mul("t1_", t4, Y3)
    t2 = mul("t2_", t0, Y3)
    Y3 = mul("y3_", X3, Z3)
    Y3 = add("y3_", Y3, t2)
    X3 = mul("x3_", t3, X3)
    X3 = sub("x3_", X3, t1)
    Z3 = mul("z3_", t4, Z3)
    t1 = mul("t1_", t3, t0)
    Z3 = add("z3_", Z3, t1)
    return [X3, Y3, Z3]


def pt_double(O, p):
    """Renes-Costello-Batina 2016 Algorithm 6: doubling for a = -3."""
    b = O.b
    X, Y, Z = p
    mul, sq, add, sub = O.mul, O.sq, O.add, O.sub
    t0 = sq("t0_", X)
    t1 = sq("t1_", Y)
    t2 = sq("t2_", Z)
    t3 = mul("t3_", X, Y)
    t3 = add("t3_", t3, t3)
    Z3 = mul("z3_", X, Z)
    Z3 = add("z3_", Z3, Z3)
    Y3 = mul("y3_", b, t2)
    Y3 = sub("y3_", Y3, Z3)
    X3 = add("x3_", Y3, Y3)
    Y3 = add("y3_", X3, Y3)
    X3 = sub("x3_", t1, Y3)
    Y3 = add("y3_", t1, Y3)
    Y3 = mul("y3_", X3, Y3)
    X3 = mul("x3_", X3, t3)
    t3 = add("t3_", t2, t2)
    t2 = add("t2_", t2, t3)
    Z3 = mul("z3_", b, Z3)
    Z3 = sub("z3_", Z3, t2)
    Z3 = sub("z3_", Z3, t0)
    t3 = add("t3_", Z3, Z3)
    Z3 = add("z3_", Z3, t3)
    t3 = add("t3_", t0, t0)
    t0 = add("t0_", t3, t0)
    t0 = sub("t0_", t0, t2)
    t0 = mul("t0_", t0, Z3)
    Y3 = add("y3_", Y3, t0)
    t0 = mul("t0_", Y, Z)
    t0 = add("t0_", t0, t0)
    Z3 = mul("z3_", t0, Z3)
    X3 = sub("x3_", X3, Z3)
    Z3 = mul("z3_", t0, t1)
    Z3 = add("z3_", Z3, Z3)
    Z3 = add("z3_", Z3, Z3)
    return [X3, Y3, Z3]


def jac_from_proj(O, p):
    """Homogeneous (X : Y : Z), x = X/Z, y = Y/Z, as Jacobian
    (XZ, YZ^2, Z), x = X/Z^2, y = Y/Z^3. The point at infinity (0 : Y : 0)
    becomes (0, 0, 0), which jac_double keeps and jac_to_proj sends back
    to (0 : 1 : 0)."""
    X, Y, Z = p
    zz = O.sq("zz_", Z)
    return [O.mul("jx_", X, Z), O.mul("jy_", Y, zz), Z]


def jac_double(O, p):
    """Jacobian doubling for a = -3 (dbl-2001-b, Bernstein-Lange EFD
    g1p/auto-shortw-jacobian-3, with Z3 = 2 Y Z): 4M + 4S. No exception on
    P-256 / P-384: Z3 = 2 Y Z is 0 only for Z = 0 (the curves have no
    point of order 2, so Y != 0 elsewhere), and Z = 0 stays the identity."""
    X, Y, Z = p
    mul, sq, add, sub = O.mul, O.sq, O.add, O.sub
    delta = sq("dl_", Z)
    gamma = sq("gm_", Y)
    beta = mul("bt_", X, gamma)
    t = sub("t0_", X, delta)
    u = add("t1_", X, delta)
    alpha = mul("al_", t, u)
    t = add("t0_", alpha, alpha)
    alpha = add("al_", t, alpha)
    b2 = add("b2_", beta, beta)
    b4 = add("b4_", b2, b2)
    b8 = add("b8_", b4, b4)
    X3 = sq("x3_", alpha)
    X3 = sub("x3_", X3, b8)
    Z3 = mul("z3_", Y, Z)
    Z3 = add("z3_", Z3, Z3)
    t = sub("t0_", b4, X3)
    Y3 = mul("y3_", alpha, t)
    g = sq("g2_", gamma)
    g = add("g2_", g, g)
    g = add("g2_", g, g)
    g = add("g2_", g, g)
    Y3 = sub("y3_", Y3, g)
    return [X3, Y3, Z3]


def jac_to_proj(O, p):
    """Jacobian (X, Y, Z) as homogeneous (XZ : Y : Z^3); Y = 1 when Z = 0,
    so the identity comes back as a valid (0 : 1 : 0)."""
    X, Y, Z = p
    zz = O.sq("zz_", Z)
    z3 = O.mul("pz_", Z, zz)
    return [O.mul("px_", X, Z), O.one_if_zero("py_", z3, Y), z3]


class Curve:
    def __init__(self, bits):
        c = CURVES[bits]
        self.bits = bits
        self.p, self.n, self.b = c["p"], c["n"], c["b"]
        self.gx, self.gy = c["gx"], c["gy"]
        self.F = Field(self.p, bits)
        self.N = Field(self.n, bits)
        self.bm = const_limbs(self.F.mont(self.b), self.F.L)


# ------------------------------------------------------------- reference

def aff_add(C, P1, P2):
    """Affine addition on y^2 = x^3 - 3x + b; None is the identity."""
    p = C.p
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    (x1, y1), (x2, y2) = P1, P2
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)


def aff_mul(C, k, P):
    R = None
    while k:
        if k & 1:
            R = aff_add(C, R, P)
        P = aff_add(C, P, P)
        k >>= 1
    return R


def on_curve(C, P):
    x, y = P
    return (y * y - (x * x * x - 3 * x + C.b)) % C.p == 0


def proj_model(C, rng, P):
    """P (affine or None) as Montgomery projective limbs, random Z."""
    F = C.F
    if P is None:
        z = rng.randrange(1, F.m)
        return [to_limbs(0, F.L), to_limbs(F.mont(z), F.L), to_limbs(0, F.L)]
    z = rng.randrange(1, F.m)
    x, y = P
    return [to_limbs(F.mont(x * z % F.m), F.L), to_limbs(F.mont(y * z % F.m), F.L),
            to_limbs(F.mont(z), F.L)]


def proj_affine(C, r):
    F = C.F
    X, Y, Z = (F.unmont(value(h)) for h in r)
    if Z == 0:
        assert Y != 0
        return None
    zi = pow(Z, -1, F.m)
    return (X * zi % F.m, Y * zi % F.m)


def canonical(F, h):
    return all(0 <= x <= MASK for x in h) and value(h) < F.m


def chain(e):
    """The fixed square-and-multiply schedule for a^e from the top bit:
    the ops the generated inv / sqrt tasks emit, in order ("sq" or "mul",
    a multiplication by a)."""
    ops = []
    for bit in bin(e)[3:]:
        ops.append("sq")
        if bit == "1":
            ops.append("mul")
    return ops


def chains(F, what):
    """(name, exponent, doc) of the fixed-exponent tasks for a field."""
    out = [("inv", F.m - 2, f"a^({what} - 2) = 1/a (0 for a = 0)")]
    if what == "p":
        out.append(("sqrt", (F.m + 1) // 4, f"a^(({what} + 1) / 4), a square root of a when one exists"))
    return out


def chain_test(rng, E, F, what):
    """Run the emitted inv / sqrt schedules on the model: a^e in Montgomery
    form for 0, 1, p - 1 and random a; inverses multiply to 1, square roots
    of squares square back."""
    n = 0
    for name, e, _ in chains(F, what):
        ops = chain(e)
        for a in [0, 1, F.m - 1] + [rng.randrange(F.m) for _ in range(4)]:
            if name == "sqrt" and a > 1:
                a = a * a % F.m
            fa = to_limbs(F.mont(a), F.L)
            t = fa
            for op in ops:
                t = msq(E, F, t) if op == "sq" else mmul(E, F, t, fa)
            assert canonical(F, t), (name, a)
            got = F.unmont(value(t))
            assert got == pow(a, e, F.m), (name, a)
            if name == "inv" and a != 0:
                assert got * a % F.m == 1
            if name == "sqrt":
                assert got * got % F.m == a
            n += 1
    return n


def field_test(rng, E, F):
    L = F.L
    n = 0
    edge = [0, 1, 2, F.m - 1, F.m - 2, F.m // 2, (1 << (F.bits - 1)), MASK]
    for _ in range(4000):
        a = rng.choice(edge + [rng.randrange(F.m)] * 6)
        b = rng.choice(edge + [rng.randrange(F.m)] * 6)
        fa, fb = to_limbs(a, L), to_limbs(b, L)
        for name, got, want in (
            ("mul", mmul(E, F, fa, fb), a * b * pow(F.R, -1, F.m)),
            ("sq", msq(E, F, fa), a * a * pow(F.R, -1, F.m)),
            ("add", madd(E, F, fa, fb), a + b),
            ("sub", msub(E, F, fa, fb), a - b),
            ("constmul", mmul(E, F, const_limbs(b, L), fa), a * b * pow(F.R, -1, F.m)),
        ):
            assert canonical(F, got), (name, got)
            assert value(got) == want % F.m, name
            n += 1
    for _ in range(3000):
        v = rng.choice([rng.randrange(1 << F.bits), F.m, F.m - 1, F.m + 1,
                        (1 << F.bits) - 1, 0, rng.randrange(F.m)])
        raw = list(v.to_bytes(F.nbytes, "big"))
        h = from_bytes_raw(E, F, raw)
        assert value(h) == v
        r = cond_sub(E, F, h, "r")
        assert canonical(F, r) and value(r) == v % F.m
        out = to_bytes(E, F, r)
        assert bytes(out) == (v % F.m).to_bytes(F.nbytes, "big")
        n += 1
    return n


def curve_test(rng, E, C):
    n = 0
    G = (C.gx, C.gy)
    assert on_curve(C, G)
    assert aff_mul(C, C.n, G) is None, "n G != O"
    assert C.F.m % 4 == 3
    pts = [None, G, (C.gx, C.p - C.gy)]
    for _ in range(60):
        k = rng.randrange(1, C.n)
        pts.append(aff_mul(C, k, G))
    for case in range(120):
        P = rng.choice(pts)
        Q = rng.choice(pts + [P, None if P is None else (P[0], (-P[1]) % C.p)])
        ep, eq = proj_model(C, rng, P), proj_model(C, rng, Q)
        r = pt_add(LimbOps(E, C), ep, eq)
        assert all(canonical(C.F, h) for h in r)
        assert proj_affine(C, r) == aff_add(C, P, Q), ("add", case)
        d = pt_double(LimbOps(E, C), ep)
        assert proj_affine(C, d) == aff_add(C, P, P), ("double", case)
        j = jac_from_proj(LimbOps(E, C), ep)
        want = P
        for _ in range(1 + case % 4):
            j = jac_double(LimbOps(E, C), j)
            want = aff_add(C, want, want)
        h = jac_to_proj(LimbOps(E, C), j)
        assert all(canonical(C.F, x) for x in h)
        assert proj_affine(C, h) == want, ("jacobian doubling", case)
        n += 3
    return n


def bound_test(C):
    """Bound passes over every circuit the generator prints, for all inputs
    with limbs in [0, 2^28) (a superset of the canonical elements the
    tasks take) and bytes in [0, 256): field and scalar mul / sq / add /
    sub, frombytes, tolist, and the point formulas (add, double, and the
    Jacobian conversions and doubling) whole, as inlined: every operation
    returns limbs in [0, 2^28) by construction, so the next one starts
    from the same ranges. Returns (circuits, largest bound)."""
    peak, n = 0, 0
    for F in (C.F, C.N):
        B = Bound()
        x = [(0, MASK)] * F.L
        mmul(B, F, x, x)
        msq(B, F, x)
        madd(B, F, x, x)
        msub(B, F, x, x)
        h = cond_sub(B, F, from_bytes_raw(B, F, [(0, 255)] * F.nbytes), "c")
        mmul(B, F, h, const_limbs(F.r2, F.L))
        to_bytes(B, F, mmul(B, F, x, const_limbs(1, F.L)))
        peak, n = max(peak, B.peak), n + 6
    B = Bound()
    P = [[(0, MASK)] * C.F.L for _ in range(3)]
    pt_add(LimbOps(B, C), P, P)
    pt_double(LimbOps(B, C), P)
    jac_from_proj(LimbOps(B, C), P)
    jac_double(LimbOps(B, C), P)
    jac_to_proj(LimbOps(B, C), P)
    return n + 5, max(peak, B.peak)


def self_test():
    if not __debug__:
        sys.exit("--self-test checks with assert: run it without python -O")
    rng = random.Random(186)
    E = Eval()
    n, nb, peak = 0, 0, 0
    for bits in (256, 384):
        C = Curve(bits)
        n += field_test(rng, E, C.F)
        n += field_test(rng, E, C.N)
        n += chain_test(rng, E, C.F, "p")
        n += chain_test(rng, E, C.N, "n")
        n += curve_test(rng, E, C)
        k, top = bound_test(C)
        nb, peak = nb + k, max(peak, top)
    return (f"P-256/P-384 model: {n} checks pass, largest intermediate 2^{E.peak.bit_length()}; "
            f"bounds: {nb} circuits proved inside int64 for every input, largest bound 2^{peak.bit_length()}")


# ------------------------------------------------------------- FREAK text

def task(sig, doc, body):
    return f"{doc}\ntask {sig} {{\n" + "\n".join(body) + "\n}\n"


def load(B, F, lst, off, prefix):
    for i in range(F.L):
        B.lines.append(f"    pilot {prefix}{i} = {lst}[{off} + {i}]")
    return [f"{prefix}{i}" for i in range(F.L)]


def store(B, F, h, lst, off):
    for i in range(F.L):
        B.lines.append(f"    {lst}[{off} + {i}] = {h[i]}")


def gen_field(pre, F, what):
    L = F.L
    out = []
    B = Emit()
    f, g = load(B, F, "a", "ao", "f"), load(B, F, "b", "bo", "g")
    store(B, F, mmul(B, F, f, g), "r", "ro")
    out.append(task(f"{pre}_mul(r: List<int>, ro: int, a: List<int>, ao: int, b: List<int>, bo: int) -> void",
                    f"-- r = a * b mod {what} (Montgomery: a, b, r in Montgomery form).", B.lines))
    B = Emit()
    f = load(B, F, "a", "ao", "f")
    store(B, F, msq(B, F, f), "r", "ro")
    out.append(task(f"{pre}_sq(r: List<int>, ro: int, a: List<int>, ao: int) -> void",
                    f"-- r = a^2 mod {what}.", B.lines))
    for name, fn, doc in (("add", madd, "a + b"), ("sub", msub, "a - b")):
        B = Emit()
        f, g = load(B, F, "a", "ao", "f"), load(B, F, "b", "bo", "g")
        store(B, F, fn(B, F, f, g), "r", "ro")
        out.append(task(f"{pre}_{name}(r: List<int>, ro: int, a: List<int>, ao: int, b: List<int>, bo: int) -> void",
                        f"-- r = {doc} mod {what}.", B.lines))
    # frombytes: big-endian, reduce once, into Montgomery form.
    B = Emit()
    B.lines.append("    pilot d = buf")
    s = []
    for k in range(F.nbytes):
        B.lines.append(f"    pilot bt{k} = d.byte_at(from + {k})")
        s.append(f"bt{k}")
    h = from_bytes_raw(B, F, s)
    r = cond_sub(B, F, h, "c")
    B.let("below", "sk")
    r = mmul(B, F, r, const_limbs(F.r2, L))
    store(B, F, r, "r", "ro")
    B.lines.append("    give back below != 0")
    out.append(task(f"{pre}_frombytes(r: List<int>, ro: int, buf: ByteBuffer, from: int) -> bool",
                    f"-- r = the {F.nbytes}-byte big-endian number in buf[from ..) mod {what}, in\n"
                    f"-- Montgomery form. True when the number was below {what} (the reduction\n"
                    f"-- is one masked subtraction either way). The caller checks the range.",
                    B.lines))
    B = Emit()
    f = load(B, F, "a", "ao", "f")
    h = mmul(B, F, f, const_limbs(1, L))
    for k, v in enumerate(to_bytes(B, F, h)):
        B.lines.append(f"    r[ro + {k}] = {v}")
    out.append(task(f"{pre}_tolist(r: List<int>, ro: int, a: List<int>, ao: int) -> void",
                    f"-- r[ro .. ro + {F.nbytes}) = the bytes of a (out of Montgomery form), big-endian.",
                    B.lines))
    # Fixed-exponent power, square and multiply from the top bit: the
    # exponent is a public constant, so its bits may steer the sequence.
    for name, e, doc in chains(F, what):
        B = Emit()
        body = [f"    pilot t = List::filled(0, {L})", f"    {pre}_copy(t, 0, a, ao)"]
        for op in chain(e):
            if op == "sq":
                body.append(f"    {pre}_sq(t, 0, t, 0)")
            else:
                body.append(f"    {pre}_mul(t, 0, t, 0, a, ao)")
        body.append(f"    {pre}_copy(r, ro, t, 0)")
        body += wipe("t", L)
        out.append(task(f"{pre}_{name}(r: List<int>, ro: int, a: List<int>, ao: int) -> void",
                        f"-- r = {doc}: a fixed chain of squarings and multiplications.", body))
    B = Emit()
    store(B, F, load(B, F, "a", "ao", "c"), "r", "ro")
    out.append(task(f"{pre}_copy(r: List<int>, ro: int, a: List<int>, ao: int) -> void",
                    "-- r = a (all limbs read first, so the ranges may overlap).", B.lines))
    return out


def wipe(name, n):
    """Zero a scratch list of n entries with straight-line stores: a call
    to the kk_wipe_list loop gets inlined at -O3 (C backend), and its loop
    branch would sit inside a task the ct-shape check holds branch-free."""
    return [f"    {name}[{k}] = 0" for k in range(n)]


def gen_points(pre, C):
    """Point add / double generated whole: inputs read into locals, every
    field operation inlined on locals (the formulas' b as constant limbs),
    the result stored at the end. No list traffic in between, and r may
    alias p or q."""
    F = C.F
    L = F.L
    out = []

    def emit(sig, doc, fn, names):
        B = Emit()
        pts = []
        for lst, off, tag in names:
            pts.append([load(B, F, lst, f"{off} + {L * c}", f"{tag}{'xyz'[c]}") for c in range(3)])
        res = fn(LimbOps(B, C), *pts)
        for c, h in enumerate(res):
            store(B, F, h, "r", f"ro + {L * c}")
        return task(sig, doc, B.lines)

    out.append(emit(f"{pre}_add(r: List<int>, ro: int, p: List<int>, po: int, q: List<int>, qo: int) -> void",
                    f"-- r = p + q on projective points of {3 * L} limbs (X, Y, Z in Montgomery\n"
                    "-- form): Renes-Costello-Batina Algorithm 4, complete for every pair of\n"
                    "-- points (infinity, p = q and p = -q included); r may alias p or q.",
                    pt_add, (("p", "po", "p"), ("q", "qo", "q"))))
    out.append(emit(f"{pre}_double(r: List<int>, ro: int, p: List<int>, po: int) -> void",
                    "-- r = 2p: Renes-Costello-Batina Algorithm 6 (complete); r may alias p.",
                    pt_double, (("p", "po", "p"),)))
    out.append(emit(f"{pre}_tojac(r: List<int>, ro: int, p: List<int>, po: int) -> void",
                    "-- r = p (projective) in Jacobian coordinates, for runs of kk_..._jdouble;\n"
                    "-- the identity becomes (0, 0, 0). r may alias p.",
                    jac_from_proj, (("p", "po", "p"),)))
    out.append(emit(f"{pre}_jdouble(r: List<int>, ro: int, p: List<int>, po: int) -> void",
                    "-- r = 2p in Jacobian coordinates (4M + 4S; the identity stays (0, 0, 0)).\n"
                    "-- r may alias p.",
                    jac_double, (("p", "po", "p"),)))
    out.append(emit(f"{pre}_fromjac(r: List<int>, ro: int, p: List<int>, po: int) -> void",
                    "-- r = p (Jacobian) back in projective coordinates; (0, 0, 0) becomes\n"
                    "-- (0 : 1 : 0). r may alias p.",
                    jac_to_proj, (("p", "po", "p"),)))
    return out


def gen_select(pre, C):
    """r = tab[idx] for a table of 16 points: every entry read, each limb
    an OR of the entries masked by (idx == j), so which entry is taken
    shows in no branch and no index. One store per limb."""
    s = 3 * C.F.L
    body = [f"    pilot m{j} = (idx ^ {j}).wrapping_sub(1) >> 63" for j in range(16)]
    for k in range(s):
        terms = " | ".join(f"(tab[{j * s + k}] & m{j})" for j in range(16))
        body.append(f"    r[ro + {k}] = {terms}")
    return [task(f"{pre}_select(r: List<int>, ro: int, tab: List<int>, idx: int) -> void",
                 f"-- r = entry idx (0 .. 15) of a table of 16 points of {s} limbs at tab[0 ..),\n"
                 "-- in constant time: all 16 are read and masked.", body)]


def lit_task(name, F, v, doc):
    body = [f"    r[ro + {i}] = {x}" for i, x in enumerate(to_limbs(v, F.L))]
    return task(f"{name}(r: List<int>, ro: int) -> void", f"-- r = {doc}.", body)


def generate(bits):
    C = Curve(bits)
    F, N = C.F, C.N
    pre = f"kk_p{bits}"
    out = [
        f"-- GENERATED by tools/gen_ecp.py {bits}. Do not edit.",
        "-- ===================================================================",
        f"-- kekkai::p{bits}: field, scalar and point arithmetic for P-{bits}",
        "-- ===================================================================",
        f"-- P-{bits} (FIPS 186-5, SP 800-186 §3.2.1): y^2 = x^3 - 3x + b over GF(p),",
        "-- prime order n, cofactor 1. Elements of GF(p) and GF(n) are "
        f"{F.L} limbs of",
        "-- 28 bits in a List<int> at an offset, in Montgomery form, always",
        "-- canonical (below the modulus, every limb in [0, 2^28)). Every",
        "-- operation reads its inputs into locals first, so the output may alias",
        "-- an input. Nothing branches, indexes or loops on a limb value; the",
        "-- generator proves every limb + - * stays inside int64 for all inputs",
        "-- (so they are wrapping_*, without overflow branches) and checks every",
        "-- operation and formula against big integers (tools/gen_ecp.py",
        "-- --self-test).",
        "-- ===================================================================",
        "",
        "-- Limbs per element.",
        f"pilot KK_P{bits}_L = {F.L}",
        "",
    ]
    out += gen_field(f"{pre}_f", F, "p")
    out += gen_field(f"{pre}_n", N, "n")
    out += gen_points(pre, C)
    out += gen_select(pre, C)
    out.append(lit_task(f"{pre}_f_one", F, F.mont(1), "1 (Montgomery form) in GF(p)"))
    out.append(lit_task(f"{pre}_f_b", F, F.mont(C.b), "the curve's b (Montgomery form)"))
    out.append(lit_task(f"{pre}_gx", F, F.mont(C.gx), "x of the base point G (Montgomery form)"))
    out.append(lit_task(f"{pre}_gy", F, F.mont(C.gy), "y of G (Montgomery form)"))
    out.append(lit_task(f"{pre}_n_one", N, N.mont(1), "1 (Montgomery form) in GF(n)"))
    out.append(lit_task(f"{pre}_n_raw", N, C.n, "n itself, plain limbs (for comparisons)"))
    return "\n".join(out)


def main():
    args = sys.argv[1:]
    if args == ["--self-test"]:
        print(self_test())
        return
    usage = "usage: gen_ecp.py 256|384 [--check FILE] | --self-test"
    if not args or args[0] not in [str(b) for b in CURVES]:
        sys.exit(usage)
    if len(args) not in (1, 3) or (len(args) == 3 and args[1] != "--check"):
        sys.exit(usage)
    text = generate(int(args[0]))
    if len(args) == 3:
        with open(args[2], encoding="utf-8") as f:
            if f.read() != text:
                sys.exit(f"{args[2]} is out of date: run tools/gen_ecp.py {args[0]}")
        return
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
