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

    def let(self, name, v):
        if name in self.declared:
            self.lines.append(f"    {name} = {v}")
        else:
            self.declared.add(name)
            self.lines.append(f"    pilot mut {name} = {v}")
        return name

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
