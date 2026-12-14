#!/usr/bin/env python3
"""Generate src/fe25519.fk: arithmetic in GF(2^255 - 19) for FREAK V3.5,
the field under X25519 (RFC 7748) and Ed25519 (RFC 8032).

An element is 10 signed limbs in radix 2^25.5 (26, 25, 26, 25, ... bits),
the representation of the ref10 implementation (Bernstein, Duif, Lange,
Schwabe, Yang, "High-speed high-security signatures", 2011; public domain).
Every operation is generated straight-line: the limbs live in locals, the
products are int64 multiplies whose bounds ref10 documents, and the carry
chain uses arithmetic shifts (V3.5 `>>` copies the sign bit). Nothing
branches, indexes or loops on limb values.

Each circuit is written once against a backend and runs twice: on Python
integers that model V3.5 exactly (a + - * that would leave int64 raises,
like the V3.5 trap), checked against Python big integers mod p on random
and worst-case inputs; and to print FREAK.

    python3 -I tools/gen_25519.py > src/fe25519.fk
    python3 -I tools/gen_25519.py --check src/fe25519.fk
    python3 -I tools/gen_25519.py --self-test
"""
import random
import sys

P = (1 << 255) - 19
# Limb i starts at bit OFF[i]; it holds WIDTH[i] bits (26 for even i).
WIDTH = [26, 25] * 5
OFF = [sum(WIDTH[:i]) for i in range(11)]
I64 = 1 << 63

# RFC 8032 §5.1: d = -121665/121666, sqrt(-1) = 2^((p-1)/4), base point.
D = (-121665 * pow(121666, P - 2, P)) % P
SQRTM1 = pow(2, (P - 1) // 4, P)
BY = 4 * pow(5, P - 2, P) % P


def recover_x(y, sign):
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRTM1 % P
    assert (x * x - x2) % P == 0
    if x & 1 != sign:
        x = P - x
    return x


BX = recover_x(BY, 0)


def limbs(v):
    """v (0 <= v < 2^255) as nonnegative limbs."""
    return [(v >> OFF[i]) & ((1 << WIDTH[i]) - 1) for i in range(10)]


def value(h):
    return sum(x << OFF[i] for i, x in enumerate(h))


class Eval:
    """V3.5 semantics on Python ints: + - * raise where V3.5 would trap,
    >> is arithmetic, << keeps the low 64 bits as a two's-complement int."""

    def __init__(self):
        self.peak = 0

    def line(self, text):
        pass

    def open(self, header):
        pass

    def close(self):
        pass

    def bxor(self, a, b):
        return a ^ b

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

    def shl(self, a, n):
        v = (a << n) & ((1 << 64) - 1)
        return v - (1 << 64) if v >> 63 else v

    def band(self, a, b):
        return a & b

    def bor(self, a, b):
        return a | b

    def const(self, c):
        return c


class Emit:
    def __init__(self):
        self.lines = []
        self.declared = set()
        self.scopes = []
        self.indent = "    "

    def line(self, text):
        self.lines.append(self.indent + text)

    def let(self, name, v):
        if name in self.declared:
            self.line(f"{name} = {v}")
        else:
            self.declared.add(name)
            if self.scopes:
                self.scopes[-1].append(name)
            self.line(f"pilot mut {name} = {v}")
        return name

    def open(self, header):
        self.line(header + " {")
        self.indent += "    "
        self.scopes.append([])

    def close(self):
        for name in self.scopes.pop():
            self.declared.discard(name)
        self.indent = self.indent[:-4]
        self.line("}")

    def add(self, a, b):
        return f"({a} + {b})"

    def sub(self, a, b):
        return f"({a} - {b})"

    def mul(self, a, b):
        return f"({a} * {b})"

    def sar(self, a, n):
        return f"({a} >> {n})"

    def shl(self, a, n):
        return f"({a} << {n})"

    def band(self, a, b):
        return f"({a} & {b})"

    def bor(self, a, b):
        return f"({a} | {b})"

    def bxor(self, a, b):
        return f"({a} ^ {b})"

    def const(self, c):
        return str(c)


# ----------------------------------------------------------------- circuits

# ref10's carry order: each step moves the excess of one limb up; the
# interleaving keeps every limb inside its bound at every step.
CARRY_ORDER = [0, 4, 1, 5, 2, 6, 3, 7, 4, 8, 9, 0]


def carry_step(B, h, i):
    w = WIDTH[i]
    c = B.let("c", B.sar(B.add(h[i], B.const(1 << (w - 1))), w))
    if i == 9:
        h[0] = B.let("h0", B.add(h[0], B.mul(c, B.const(19))))
    else:
        h[i + 1] = B.let(f"h{i + 1}", B.add(h[i + 1], c))
    h[i] = B.let(f"h{i}", B.sub(h[i], B.shl(c, w)))


def carry(B, h):
    for i in CARRY_ORDER:
        carry_step(B, h, i)
    return h


def product(B, f, g, square):
    """h = f * g mod p before the carry. An odd-odd product carries a
    factor 2 (both limbs sit half a bit low); a product that wraps past
    2^255 a factor 19. The factors go on the smaller operand first, as in
    ref10, so no single product passes 2^59."""
    terms = [[] for _ in range(10)]
    pre = {}

    def scaled(x, name, k):
        if k == 1:
            return x
        key = (name, k)
        if key not in pre:
            pre[key] = B.let(f"{name}_{k}", B.mul(x, B.const(k)))
        return pre[key]

    for i in range(10):
        for j in range(10):
            if square and j < i:
                continue
            k = i + j
            coef = 1
            if i % 2 and j % 2:
                coef *= 2
            if square and i != j:
                coef *= 2
            wrap = k >= 10
            gj = scaled(g[j], f"g{j}", 19) if wrap else g[j]
            fi = scaled(f[i], f"f{i}", coef)
            terms[k % 10].append(B.mul(fi, gj))
    h = []
    for k in range(10):
        acc = terms[k][0]
        for t in terms[k][1:]:
            acc = B.add(acc, t)
        h.append(B.let(f"h{k}", acc))
    return h


def fe_mul(B, f, g):
    return carry(B, product(B, f, g, False))


def fe_sq(B, f):
    return carry(B, product(B, f, f, True))


def fe_add(B, f, g):
    return carry(B, [B.let(f"h{i}", B.add(f[i], g[i])) for i in range(10)])


def fe_sub(B, f, g):
    return carry(B, [B.let(f"h{i}", B.sub(f[i], g[i])) for i in range(10)])


def fe_neg(B, f):
    return carry(B, [B.let(f"h{i}", B.sub(B.const(0), f[i])) for i in range(10)])


def fe_mul_small(B, f, c):
    """f * c for a public 0 <= c < 2^17."""
    return carry(B, [B.let(f"h{i}", B.mul(f[i], c)) for i in range(10)])


# ref10 fe_frombytes: limb i from the bytes holding bits OFF[i]..; the
# top bit of the 256-bit string is ignored (RFC 7748 §5, RFC 8032 §5.1.3
# take it apart first). Values from p to 2^255 - 1 reduce mod p.
LOADS = [(0, 4, 0), (4, 3, 6), (7, 3, 5), (10, 3, 3), (13, 3, 2),
         (16, 4, 0), (20, 3, 7), (23, 3, 5), (26, 3, 4), (29, 3, 2)]


def fe_frombytes(B, s):
    h = []
    for i, (at, n, sh) in enumerate(LOADS):
        v = s[at]
        for k in range(1, n):
            v = B.bor(v, B.shl(s[at + k], 8 * k))
        if i == 9:
            v = B.band(v, B.const(0x7FFFFF))
        h.append(B.let(f"h{i}", B.shl(v, sh)))
    # ref10's chain for loaded limbs: odd first, then even, each rounded.
    for i in (9, 1, 3, 5, 7, 0, 2, 4, 6, 8):
        carry_step(B, h, i)
    return h


def fe_tobytes(B, h):
    """ref10 fe_tobytes: the canonical value (0 <= v < p) as 32 bytes,
    little-endian, top bit 0. q = floor(v / p) by the rounding chain."""
    h = list(h)
    q = B.let("q", B.sar(B.add(B.mul(h[9], B.const(19)), B.const(1 << 24)), 25))
    for i in range(10):
        q = B.let("q", B.sar(B.add(h[i], q), WIDTH[i]))
    h[0] = B.let("h0", B.add(h[0], B.mul(q, B.const(19))))
    for i in range(9):
        c = B.let("c", B.sar(h[i], WIDTH[i]))
        h[i + 1] = B.let(f"h{i + 1}", B.add(h[i + 1], c))
        h[i] = B.let(f"h{i}", B.sub(h[i], B.shl(c, WIDTH[i])))
    c = B.let("c", B.sar(h[9], WIDTH[9]))
    h[9] = B.let("h9", B.sub(h[9], B.shl(c, WIDTH[9])))
    out = []
    for k in range(32):
        lo = 8 * k
        parts = []
        for i in range(10):
            a, b = OFF[i], OFF[i + 1]
            if b <= lo or a >= lo + 8:
                continue
            if a <= lo:
                parts.append(B.sar(h[i], lo - a))
            else:
                parts.append(B.shl(h[i], a - lo))
        v = parts[0]
        for p in parts[1:]:
            v = B.bor(v, p)
        out.append(B.band(v, B.const(255)))
    return out


# ------------------------------------------------------- composite circuits
# Whole formulas over locals: each field operation's result is copied into
# the named destination (`into`) once its scratch work is done, so an
# operation may overwrite one of its own inputs.

def into(B, prefix, h):
    return [B.let(f"{prefix}{i}", h[i]) for i in range(10)]


def cswap(B, a, b, mask):
    """Swap the limb lists a and b (names) when mask is all ones."""
    na, nb = [], []
    for i in range(10):
        x = B.let("sx", B.band(B.bxor(a[i], b[i]), mask))
        na.append(B.let(a[i] if isinstance(a[i], str) else "sa", B.bxor(a[i], x)))
        nb.append(B.let(b[i] if isinstance(b[i], str) else "sb", B.bxor(b[i], x)))
    return na, nb


def ladder_step(B, x1, x2, z2, x3, z3):
    """One RFC 7748 §5 ladder step (after the swap); returns the new
    x2, z2, x3, z3."""
    a = into(B, "la", fe_add(B, x2, z2))
    aa = into(B, "laa", fe_sq(B, a))
    b = into(B, "lb", fe_sub(B, x2, z2))
    bb = into(B, "lbb", fe_sq(B, b))
    e = into(B, "le", fe_sub(B, aa, bb))
    c = into(B, "lc", fe_add(B, x3, z3))
    d = into(B, "ld", fe_sub(B, x3, z3))
    da = into(B, "lda", fe_mul(B, d, a))
    cb = into(B, "lcb", fe_mul(B, c, b))
    t = into(B, "lt", fe_add(B, da, cb))
    nx3 = into(B, "x3_", fe_sq(B, t))
    t = into(B, "lt", fe_sub(B, da, cb))
    t = into(B, "lt", fe_sq(B, t))
    nz3 = into(B, "z3_", fe_mul(B, x1, t))
    nx2 = into(B, "x2_", fe_mul(B, aa, bb))
    t = into(B, "lt", fe_mul_small(B, e, B.const(121665)))
    t = into(B, "lt", fe_add(B, aa, t))
    nz2 = into(B, "z2_", fe_mul(B, e, t))
    return nx2, nz2, nx3, nz3


def ge_add(B, p, q, d2, out):
    """RFC 8032 §5.1.4 addition on extended points (4 limb lists: X, Y, Z,
    T), complete for edwards25519. The result goes to locals named
    out + "x0" .. out + "t9" once every intermediate is done, so out may
    name p or q."""
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = into(B, "ga", fe_mul(B, into(B, "gu", fe_sub(B, y1, x1)), into(B, "gv", fe_sub(B, y2, x2))))
    b = into(B, "gb", fe_mul(B, into(B, "gu", fe_add(B, y1, x1)), into(B, "gv", fe_add(B, y2, x2))))
    c = into(B, "gc", fe_mul(B, into(B, "gu", fe_mul(B, t1, d2)), t2))
    d = into(B, "gd", fe_mul(B, z1, z2))
    d = into(B, "gd", fe_add(B, d, d))
    e = into(B, "ge", fe_sub(B, b, a))
    f = into(B, "gf", fe_sub(B, d, c))
    g = into(B, "gg", fe_add(B, d, c))
    h = into(B, "gh", fe_add(B, b, a))
    return ge_out(B, out, e, f, g, h)


def ge_double(B, p, out):
    """RFC 8032 §5.1.4 doubling (T of the input is not read)."""
    x1, y1, z1, _ = p
    a = into(B, "ga", fe_sq(B, x1))
    b = into(B, "gb", fe_sq(B, y1))
    c = into(B, "gc", fe_sq(B, z1))
    c = into(B, "gc", fe_add(B, c, c))
    h = into(B, "gh", fe_add(B, a, b))
    e = into(B, "ge", fe_sq(B, into(B, "gu", fe_add(B, x1, y1))))
    e = into(B, "ge", fe_sub(B, h, e))
    g = into(B, "gg", fe_sub(B, a, b))
    f = into(B, "gf", fe_add(B, c, g))
    return ge_out(B, out, e, f, g, h)


def ge_out(B, out, e, f, g, h):
    """X3 = E*F, Y3 = G*H, Z3 = F*G, T3 = E*H, each copied out at once."""
    return [into(B, f"{out}x", fe_mul(B, e, f)),
            into(B, f"{out}y", fe_mul(B, g, h)),
            into(B, f"{out}z", fe_mul(B, f, g)),
            into(B, f"{out}t", fe_mul(B, e, h))]


# ------------------------------------------------------------- self test

def bound_case(rng, wide):
    """Limbs at (and around) the bounds an operation can be handed: carried
    outputs are within 2^25 / 2^24 of zero; `wide` adds a slack bit."""
    lim = [1 << (w - 1) for w in WIDTH]
    if wide:
        lim = [2 * x for x in lim]
    pick = rng.choice(["max", "min", "rand", "mix"])
    out = []
    for x in lim:
        if pick == "max":
            out.append(x)
        elif pick == "min":
            out.append(-x)
        elif pick == "rand":
            out.append(rng.randint(-x, x))
        else:
            out.append(rng.choice([x, -x, 0, rng.randint(-x, x)]))
    return out


def carried_bound_ok(h):
    return all(abs(x) <= (1 << (WIDTH[i] - 1)) + (1 << 20) for i, x in enumerate(h))


def ref_x25519(k, u):
    """RFC 7748 §5 on Python integers (k already clamped, bytes)."""
    k = int.from_bytes(bytes(k), "little")
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = x2 + z2, x2 - z2
        aa, bb = a * a, b * b
        e = aa - bb
        c, d = x3 + z3, x3 - z3
        da, cb = d * a, c * b
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return x2 * pow(z2, P - 2, P) % P


def ladder_model(E, k, u):
    """The generated ladder's steps on the model backend."""
    x1 = u
    x2, z2 = limbs(1), limbs(0)
    x3, z3 = list(u), limbs(1)
    swap = 0
    for t in range(254, -1, -1):
        kt = (k[t >> 3] >> (t & 7)) & 1
        swap ^= kt
        x2, x3 = cswap(E, x2, x3, -swap)
        z2, z3 = cswap(E, z2, z3, -swap)
        swap = kt
        x2, z2, x3, z3 = ladder_step(E, x1, x2, z2, x3, z3)
    x2, x3 = cswap(E, x2, x3, -swap)
    z2, z3 = cswap(E, z2, z3, -swap)
    return x2, z2


def ed_add(p, q):
    """Affine edwards25519 addition (a = -1) on Python integers."""
    (x1, y1), (x2, y2) = p, q
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, P - 2, P) % P,
            (y1 * y2 + x1 * x2) * pow(1 - t, P - 2, P) % P)


def ed_mul(n, p):
    r = (0, 1)
    while n:
        if n & 1:
            r = ed_add(r, p)
        p = ed_add(p, p)
        n >>= 1
    return r


def fe_model(E, v):
    """v as carried limbs, the way kk_fe_frombytes leaves them."""
    return fe_frombytes(E, list(v.to_bytes(32, "little")))


def ext_model(E, rng, pt):
    """An affine point as extended (X : Y : Z : T) with a random Z."""
    x, y = pt
    z = rng.randrange(1, P)
    return [fe_model(E, x * z % P), fe_model(E, y * z % P),
            fe_model(E, z), fe_model(E, x * y * z % P)]


def ext_affine(r):
    x, y, z, t = (value(h) % P for h in r)
    zi = pow(z, P - 2, P)
    assert (x * y - z * t) % P == 0, "T != XY/Z"
    return (x * zi % P, y * zi % P)


def composite_test(rng, E):
    """The ladder against ref_x25519; point add / double against affine
    formulas, small-order and identity points included."""
    n = 0
    for case in range(12):
        k = [rng.randrange(256) for _ in range(32)]
        k[0] &= 248
        k[31] = (k[31] & 127) | 64
        u = rng.choice([rng.randrange(P), 0, 1, P - 1, 9])
        x2, z2 = ladder_model(E, k, fe_model(E, u))
        got = value(x2) * pow(value(z2) % P, P - 2, P) % P
        assert got == ref_x25519(k, u), ("ladder", case)
        n += 1
    base = (BX, BY)
    d2 = limbs(2 * D % P)
    # Points of order 8 / 4 / 2 and the identity, plus random multiples.
    small = [(0, 1), (0, P - 1), (SQRTM1, 0)]
    for _ in range(300):
        p = rng.choice(small + [ed_mul(rng.randrange(1, 1 << 64), base)])
        q = rng.choice(small + [ed_mul(rng.randrange(1, 1 << 64), base), p])
        ep, eq = ext_model(E, rng, p), ext_model(E, rng, q)
        assert ext_affine(ge_add(E, ep, eq, d2, "r")) == ed_add(p, q), "ge_add"
        assert ext_affine(ge_double(E, ep, "r")) == ed_add(p, p), "ge_double"
        n += 2
    return n


def self_test():
    rng = random.Random(25519)
    E = Eval()
    n = 0
    for _ in range(20000):
        f = bound_case(rng, rng.random() < 0.5)
        g = bound_case(rng, rng.random() < 0.5)
        fv, gv = value(f) % P, value(g) % P
        for name, got, want in (
            ("mul", fe_mul(E, f, g), fv * gv),
            ("sq", fe_sq(E, f), fv * fv),
            ("add", fe_add(E, f, g), fv + gv),
            ("sub", fe_sub(E, f, g), fv - gv),
            ("neg", fe_neg(E, f), -fv),
            ("small", fe_mul_small(E, f, 121665), fv * 121665),
        ):
            assert value(got) % P == want % P, name
            assert carried_bound_ok(got), (name, got)
            # A carried output fed straight back in stays in bounds.
            again = fe_mul(E, got, got)
            assert value(again) % P == (want * want) % P, name
            bs = fe_tobytes(E, got)
            assert int.from_bytes(bytes(bs), "little") == want % P, name
            n += 1
    for _ in range(5000):
        raw = rng.choice([
            bytes(rng.randrange(256) for _ in range(32)),
            b"\xff" * 32, b"\x00" * 32,
            (P + rng.randrange(19)).to_bytes(32, "little"),
            ((1 << 255) - 1 - rng.randrange(19)).to_bytes(32, "little"),
        ])
        h = fe_frombytes(E, list(raw))
        v = int.from_bytes(raw, "little") & ((1 << 255) - 1)
        assert value(h) % P == v % P
        assert carried_bound_ok(h), h
        assert int.from_bytes(bytes(fe_tobytes(E, h)), "little") == v % P
        n += 1
    n += composite_test(rng, E)
    return f"fe25519 model: {n} checks pass, largest intermediate 2^{E.peak.bit_length()}"


# ------------------------------------------------------------- FREAK text

def names(prefix):
    return [f"{prefix}{i}" for i in range(10)]


def load(B, lst, off, prefix):
    for i in range(10):
        B.lines.append(f"    pilot {prefix}{i} = {lst}[{off} + {i}]")
    return names(prefix)


def store(B, h, lst, off):
    for i in range(10):
        B.lines.append(f"    {lst}[{off} + {i}] = {h[i]}")


def task(sig, doc, body):
    return f"{doc}\ntask {sig} {{\n" + "\n".join(body) + "\n}\n"


def gen_binary(name, fn, doc):
    B = Emit()
    f = load(B, "a", "ao", "f")
    g = load(B, "b", "bo", "g")
    h = fn(B, f, g)
    store(B, h, "r", "ro")
    return task(f"{name}(r: List<int>, ro: int, a: List<int>, ao: int, b: List<int>, bo: int) -> void", doc, B.lines)


def gen_unary(name, fn, doc, extra=""):
    B = Emit()
    f = load(B, "a", "ao", "f")
    h = fn(B, f)
    store(B, h, "r", "ro")
    return task(f"{name}(r: List<int>, ro: int, a: List<int>, ao: int{extra}) -> void", doc, B.lines)


def mut_load(B, lst, off, prefix):
    return [B.let(f"{prefix}{i}", f"{lst}[{off} + {i}]") for i in range(10)]


def store_at(B, h, lst, off):
    for i in range(10):
        B.line(f"{lst}[{off} + {i}] = {h[i]}")


def gen_sq_n():
    B = Emit()
    a = mut_load(B, "a", "ao", "x")
    B.let("i", "0")
    B.open("repeat while i < n")
    a = into(B, "x", fe_sq(B, a))
    B.line("i += 1")
    B.close()
    store_at(B, a, "r", "ro")
    return task("kk_fe_sq_n(r: List<int>, ro: int, a: List<int>, ao: int, n: int) -> void",
                "-- r = a^(2^n) for n >= 1 (r may be a); n squarings in locals.", B.lines)


def gen_ladder():
    B = Emit()
    x1 = load(B, "w", "0", "x1_")
    x2 = [B.let(f"x2_{i}", str(v)) for i, v in enumerate(limbs(1))]
    z2 = [B.let(f"z2_{i}", "0") for i in range(10)]
    x3 = [B.let(f"x3_{i}", x1[i]) for i in range(10)]
    z3 = [B.let(f"z3_{i}", str(v)) for i, v in enumerate(limbs(1))]
    B.let("swap", "0")
    B.let("t", "254")
    B.open("repeat while t >= 0")
    B.line("pilot kt = (k[t >> 3] >> (t & 7)) & 1")
    B.line("swap = swap ^ kt")
    B.line("pilot mask = 0 - swap")
    x2, x3 = cswap(B, x2, x3, "mask")
    z2, z3 = cswap(B, z2, z3, "mask")
    B.line("swap = kt")
    x2, z2, x3, z3 = ladder_step(B, x1, x2, z2, x3, z3)
    B.line("t -= 1")
    B.close()
    B.line("pilot last = 0 - swap")
    x2, x3 = cswap(B, x2, x3, "last")
    z2, z3 = cswap(B, z2, z3, "last")
    store_at(B, x2, "w", "10")
    store_at(B, z2, "w", "20")
    return task("kk_x25519_ladder(w: List<int>, k: List<int>) -> void",
                "-- The RFC 7748 §5 Montgomery ladder: k (32 clamped scalar bytes) times\n"
                "-- the u in w[0 .. 10); leaves x2 in w[10 .. 20) and z2 in w[20 .. 30).\n"
                "-- 255 steps whatever k is; the swaps are masks and the state stays in\n"
                "-- locals, the only memory access k's bytes by public position.",
                B.lines)


GE_PARTS = "xyzt"


def ge_load(B, lst, off, prefix, mutable=False):
    pt = []
    for c, part in enumerate(GE_PARTS):
        at = f"{off} + {10 * c}" if off != "0" else f"{10 * c}"
        if mutable:
            pt.append(mut_load(B, lst, at, f"{prefix}{part}"))
        else:
            pt.append(load(B, lst, at, f"{prefix}{part}"))
    return pt


def ge_store(B, pt, lst, off):
    for c, h in enumerate(pt):
        store_at(B, h, lst, f"{off} + {10 * c}")


def d2_consts():
    return [str(x) for x in limbs(2 * D % P)]


def gen_ge_add():
    B = Emit()
    p = ge_load(B, "p", "po", "p")
    q = ge_load(B, "q", "qo", "q")
    r = ge_add(B, p, q, d2_consts(), "r")
    ge_store(B, r, "r", "ro")
    return task("kk_ge_add(r: List<int>, ro: int, p: List<int>, po: int, q: List<int>, qo: int) -> void",
                "-- r = p + q on extended points of 40 limbs (X, Y, Z, T), RFC 8032\n"
                "-- §5.1.4; complete (any two points), r may alias p or q.", B.lines)


def gen_ge_double():
    B = Emit()
    p = ge_load(B, "p", "po", "p")
    r = ge_double(B, p, "r")
    ge_store(B, r, "r", "ro")
    return task("kk_ge_double(r: List<int>, ro: int, p: List<int>, po: int) -> void",
                "-- r = 2p (RFC 8032 §5.1.4 doubling; r may alias p).", B.lines)


def gen_scalarmult():
    B = Emit()
    tab = [ge_load(B, "tab", str(40 * j), f"t{j}") for j in range(16)]
    acc = [[B.let(f"a{part}{i}", str(v)) for i, v in enumerate(limbs(int(c == 1 or c == 2)))]
           for c, part in enumerate(GE_PARTS)]
    B.let("n", "63")
    B.open("repeat while n >= 0")
    B.open("repeat 4 times")
    acc = ge_double(B, acc, "a")
    B.close()
    B.line("pilot nib = (s[n >> 1] >> ((n & 1) * 4)) & 15")
    for j in range(16):
        B.let(f"m{j}", f"((nib ^ {j}) - 1) >> 63")
    sel = []
    for c, part in enumerate(GE_PARTS):
        limb = []
        for i in range(10):
            terms = " | ".join(f"({tab[j][c][i]} & m{j})" for j in range(16))
            limb.append(B.let(f"q{part}{i}", terms))
        sel.append(limb)
    acc = ge_add(B, acc, sel, d2_consts(), "a")
    B.line("n -= 1")
    B.close()
    ge_store(B, acc, "r", "ro")
    return task("kk_ge_scalarmult_table(r: List<int>, ro: int, tab: List<int>, s: List<int>) -> void",
                "-- r = [s]p for the 32 little-endian scalar bytes s, given tab = 0p, 1p,\n"
                "-- .., 15p (16 points of 40 limbs). Constant time in s: 64 fixed windows\n"
                "-- of 4 doublings and one addition of an entry picked by masks from all\n"
                "-- 16 (the masks come from the window's nibble, never an index). The\n"
                "-- table and the accumulator live in locals.",
                B.lines)


def gen_double_scalarmult():
    B = Emit()
    acc = [[B.let(f"a{part}{i}", str(v)) for i, v in enumerate(limbs(int(c == 1 or c == 2)))]
           for c, part in enumerate(GE_PARTS)]
    B.let("n", "63")
    B.open("repeat while n >= 0")
    B.open("repeat 4 times")
    acc = ge_double(B, acc, "a")
    B.close()
    B.line("pilot shift = (n & 1) * 4")
    for tab, sc, pre in (("ta", "sa", "u"), ("tb", "sb", "v")):
        B.line(f"pilot {pre}at = ((({sc}[n >> 1] >> shift) & 15) * 40)")
        pt = [[f"{pre}{part}{i}" for i in range(10)] for part in GE_PARTS]
        for c, part in enumerate(GE_PARTS):
            for i in range(10):
                B.line(f"pilot {pre}{part}{i} = {tab}[{pre}at + {10 * c + i}]")
        acc = ge_add(B, acc, pt, d2_consts(), "a")
    B.line("n -= 1")
    B.close()
    ge_store(B, acc, "r", "ro")
    return task("kk_ge_double_scalarmult_vartime(r: List<int>, ro: int, ta: List<int>, sa: List<int>, tb: List<int>, sb: List<int>) -> void",
                "-- r = [sa]a + [sb]b given ta = 0a .. 15a and tb = 0b .. 15b (16 points\n"
                "-- of 40 limbs each) and 32 little-endian scalar bytes sa, sb: 64 windows\n"
                "-- of 4 shared doublings and two table additions. NOT constant time: the\n"
                "-- table entries are read at the scalars' nibbles, so it is for public\n"
                "-- scalars and points only (signature verification).",
                B.lines)


def fe_lit(v):
    return ", ".join(str(x) for x in limbs(v))


def generate():
    out = [
        "-- GENERATED by tools/gen_25519.py (ref10 field arithmetic). Do not edit.",
        "-- ===================================================================",
        "-- kekkai::fe25519: arithmetic in GF(2^255 - 19)",
        "-- ===================================================================",
        "-- An element is 10 limbs of a List<int> at an offset, radix 2^25.5",
        "-- (26, 25, 26, ... bits), signed. Every operation reads its inputs into",
        "-- locals first, so the output may alias an input. Outputs are carried:",
        "-- each limb within 2^25 (even) / 2^24 (odd) of zero, + a little slack,",
        "-- which every operation accepts as input. No branch, table index or",
        "-- loop depends on a limb value; the int64 products stay below 2^63 (the",
        "-- generator's model checks the bounds, tools/gen_25519.py --self-test).",
        "-- ===================================================================",
        "",
        "-- Limbs per element.",
        "pilot KK_FE = 10",
        "",
    ]
    out.append(gen_binary("kk_fe_mul", fe_mul, "-- r = a * b."))
    out.append(gen_unary("kk_fe_sq", fe_sq, "-- r = a^2."))
    out.append(gen_binary("kk_fe_add", fe_add, "-- r = a + b."))
    out.append(gen_binary("kk_fe_sub", fe_sub, "-- r = a - b."))
    out.append(gen_unary("kk_fe_neg", fe_neg, "-- r = -a."))
    out.append(gen_unary("kk_fe_mul_small", lambda B, f: fe_mul_small(B, f, "k"),
                         "-- r = a * k for a public constant 0 <= k < 2^17.", ", k: int"))

    # frombytes
    B = Emit()
    B.lines.append("    pilot d = buf")
    s = []
    for k in range(32):
        B.lines.append(f"    pilot s{k} = d.byte_at(from + {k})")
        s.append(f"s{k}")
    h = fe_frombytes(B, s)
    store(B, h, "r", "ro")
    out.append(task("kk_fe_frombytes(r: List<int>, ro: int, buf: ByteBuffer, from: int) -> void",
                    "-- r = the little-endian number in buf[from .. from + 32) with its top\n"
                    "-- bit cleared, mod p. The caller checks the range is inside buf.",
                    B.lines))

    # tobytes into a list of 32 byte values
    B = Emit()
    f = load(B, "a", "ao", "f")
    h = [B.let(f"h{i}", f[i]) for i in range(10)]
    bs = fe_tobytes(B, h)
    for k, v in enumerate(bs):
        B.lines.append(f"    r[ro + {k}] = {v}")
    out.append(task("kk_fe_tolist(r: List<int>, ro: int, a: List<int>, ao: int) -> void",
                    "-- r[ro .. ro + 32) = the bytes of a (0 <= a < p), little-endian.",
                    B.lines))

    # constant-time swap / move
    B = Emit()
    for i in range(10):
        B.lines.append(f"    pilot x{i} = (a[ao + {i}] ^ b[bo + {i}]) & mask")
        B.lines.append(f"    a[ao + {i}] = a[ao + {i}] ^ x{i}")
        B.lines.append(f"    b[bo + {i}] = b[bo + {i}] ^ x{i}")
    out.append(task("kk_fe_cswap(a: List<int>, ao: int, b: List<int>, bo: int, mask: int) -> void",
                    "-- Swap a and b when mask is all ones; leave both when it is 0.", B.lines))
    B = Emit()
    for i in range(10):
        B.lines.append(f"    r[ro + {i}] = r[ro + {i}] ^ ((r[ro + {i}] ^ a[ao + {i}]) & mask)")
    out.append(task("kk_fe_cmov(r: List<int>, ro: int, a: List<int>, ao: int, mask: int) -> void",
                    "-- r = a when mask is all ones; r unchanged when it is 0.", B.lines))
    B = Emit()
    for i in range(10):
        B.lines.append(f"    r[ro + {i}] = a[ao + {i}]")
    out.append(task("kk_fe_copy(r: List<int>, ro: int, a: List<int>, ao: int) -> void",
                    "-- r = a.", B.lines))
    B = Emit()
    for i in range(10):
        B.lines.append(f"    r[ro + {i}] = {'v' if i == 0 else 0}")
    out.append(task("kk_fe_set(r: List<int>, ro: int, v: int) -> void",
                    "-- r = v for a small 0 <= v < 2^25.", B.lines))

    out.append(gen_sq_n())
    out.append(gen_ladder())
    out.append(gen_ge_add())
    out.append(gen_ge_double())
    out.append(gen_scalarmult())
    out.append(gen_double_scalarmult())

    consts = [
        ("kk_fe_d", D, "d = -121665/121666 (RFC 8032 §5.1)"),
        ("kk_fe_d2", 2 * D % P, "2d"),
        ("kk_fe_sqrtm1", SQRTM1, "sqrt(-1) = 2^((p-1)/4) (RFC 8032 §5.1.3)"),
        ("kk_fe_base_x", BX, "x of the Ed25519 base point B (RFC 8032 §5.1)"),
        ("kk_fe_base_y", BY, "y = 4/5 of B"),
    ]
    for name, v, doc in consts:
        B = Emit()
        for i, x in enumerate(limbs(v)):
            B.lines.append(f"    r[ro + {i}] = {x}")
        out.append(task(f"{name}(r: List<int>, ro: int) -> void", f"-- r = {doc}.", B.lines))
    return "\n".join(out)


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        print(self_test())
        return
    text = generate()
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        with open(sys.argv[2], encoding="utf-8") as f:
            if f.read() != text:
                sys.exit(f"{sys.argv[2]} is out of date: run tools/gen_25519.py")
        return
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
