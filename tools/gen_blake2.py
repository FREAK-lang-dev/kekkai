#!/usr/bin/env python3
"""Generate src/blake2block.fk: the BLAKE2b compression function (RFC 7693
§3.2) and Argon2's permutation P (RFC 9106 §3.6) for FREAK V3.5.

Both are additions mod 2^64, xors and rotations. V3.5 `+` traps on signed
overflow (docs/audit I2), so every add is `wrapping_add` and every rotation
`rotate_right` (Freak-lang #469, inline operations, no runtime call).
Argon2's fBlaMka needs 2 * lo32(x) * lo32(y) mod 2^64: the 32 x 32-bit
product can pass 2^63, so it is a `wrapping_mul`. Argon2's G (RFC 9106
§3.5) is generated whole: the 1024-byte block lives in 256 locals (R and
the working copy), so the permutation never goes through the list.

Every circuit is written once against a backend and runs twice: on Python
integers that model V3.5 exactly (an add or multiply that would trap
raises), checked against hashlib.blake2b and a whole Argon2id built on the
model against RFC 9106 §5.3 and pyca/cryptography; and to print FREAK.

    python3 -I tools/gen_blake2.py > src/blake2block.fk
    python3 -I tools/gen_blake2.py --check src/blake2block.fk
    python3 -I tools/gen_blake2.py --self-test
"""
import hashlib
import random
import sys

import re

M64 = (1 << 64) - 1
M32 = 0xFFFFFFFF

IV = [  # RFC 7693 §2.6 (the SHA-512 IV)
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
    0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
]
SIGMA = [  # RFC 7693 §2.7
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]
# The column / diagonal quadruples of one BLAKE2b round and of Argon2's P.
QUADS = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
         (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]


def lit(c):
    c &= M64
    if c < 1 << 63:
        return f"0x{c:X}" if c > 9 else str(c)
    neg = (1 << 64) - c
    if neg == 1 << 63:
        return "(-9223372036854775807 - 1)"
    return f"(0 - {neg})"


def signed(v):
    v &= M64
    return v - (1 << 64) if v >> 63 else v


class Eval:
    """V3.5 semantics on Python ints in [0, 2^64): + and * raise where V3.5
    would trap, >> is arithmetic, << wraps."""

    def let(self, name, v):
        return v & M64

    def add(self, a, b):
        s = signed(a) + signed(b)
        if not -(1 << 63) <= s < 1 << 63:
            raise OverflowError("V3.5 + would trap")
        return s & M64

    def mul(self, a, b):
        s = signed(a) * signed(b)
        if not -(1 << 63) <= s < 1 << 63:
            raise OverflowError("V3.5 * would trap")
        return s & M64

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

    def shl(self, a, n):
        return (a << n) & M64

    def sar(self, a, n):
        return (signed(a) >> n) & M64

    def const(self, c):
        return c & M64

    def wadd(self, a, b):
        return (a + b) & M64

    def wmul(self, a, b):
        return (a * b) & M64

    def rotr(self, x, n):
        return ((x >> n) | (x << (64 - n))) & M64


def recv(a):
    """a as the receiver of a method call: a name, or parenthesized."""
    if re.fullmatch(r"[A-Za-z_]\w*", a):
        return a
    if a.startswith("("):
        depth = 0
        for i, ch in enumerate(a):
            depth += {"(": 1, ")": -1}.get(ch, 0)
            if depth == 0:
                if i == len(a) - 1:
                    return a
                break
    return f"({a})"


class Emit:
    def __init__(self, indent):
        self.lines = []
        self.indent = indent
        self.names = []

    def let(self, name, v):
        if name not in self.names:
            self.names.append(name)
        self.lines.append(f"{self.indent}{name} = {v}")
        return name

    def add(self, a, b):
        return f"({a} + {b})"

    def mul(self, a, b):
        return f"({a} * {b})"

    def xor(self, *a):
        return "(" + " ^ ".join(a) + ")"

    def band(self, a, b):
        return f"({a} & {b})"

    def bor(self, *a):
        return "(" + " | ".join(a) + ")"

    def shl(self, a, n):
        return f"({a} << {n})"

    def sar(self, a, n):
        return f"({a} >> {n})"

    def const(self, c):
        return lit(c)

    def wadd(self, a, b):
        return f"{recv(a)}.wrapping_add({b})"

    def wmul(self, a, b):
        return f"{recv(a)}.wrapping_mul({b})"

    def rotr(self, x, n):
        return f"{recv(x)}.rotate_right({n})"


def add64(B, a, b, name):
    """name = (a + b) mod 2^64."""
    return B.let(name, B.wadd(a, b))


def rotr(B, x, n):
    return B.rotr(x, n)


def fblamka(B, x, y, name):
    """name = x + y + 2 * lo32(x) * lo32(y) mod 2^64 (RFC 9106 §3.6). x and
    y are names (each is read twice)."""
    m = B.shl(B.wmul(B.band(x, B.const(M32)), B.band(y, B.const(M32))), 1)
    return B.let(name, B.wadd(B.wadd(x, y), m))


def blake2_g(B, v, a, b, c, d, x, y):
    """RFC 7693 §3.1 G on v[a], v[b], v[c], v[d] with message words x, y."""
    v[a] = B.let(v[a], B.wadd(B.wadd(v[a], v[b]), x))
    v[d] = B.let(v[d], rotr(B, B.xor(v[d], v[a]), 32))
    v[c] = add64(B, v[c], v[d], v[c])
    v[b] = B.let(v[b], rotr(B, B.xor(v[b], v[c]), 24))
    v[a] = B.let(v[a], B.wadd(B.wadd(v[a], v[b]), y))
    v[d] = B.let(v[d], rotr(B, B.xor(v[d], v[a]), 16))
    v[c] = add64(B, v[c], v[d], v[c])
    v[b] = B.let(v[b], rotr(B, B.xor(v[b], v[c]), 63))


def blake2_compress(B, h, m, t0, last):
    """RFC 7693 §3.2 F: h (8 names/values) updated in place. t0 is the byte
    counter (Kekkai's inputs stay below 2^63, so t1 = 0); last is an
    all-ones or zero mask."""
    v = [B.let(f"v{i}", h[i]) for i in range(8)]
    v += [B.let(f"v{8 + i}", B.const(IV[i])) for i in range(8)]
    v[12] = B.let("v12", B.xor(v[12], t0))
    v[14] = B.let("v14", B.xor(v[14], last))
    for r in range(12):
        s = SIGMA[r % 10]
        for i, (a, b, c, d) in enumerate(QUADS):
            blake2_g(B, v, a, b, c, d, m[s[2 * i]], m[s[2 * i + 1]])
    for i in range(8):
        h[i] = B.let(f"h{i}", B.xor(h[i], v[i], v[i + 8]))


def argon2_gb(B, v, a, b, c, d):
    """RFC 9106 §3.6 GB."""
    v[a] = fblamka(B, v[a], v[b], v[a])
    v[d] = B.let(v[d], rotr(B, B.xor(v[d], v[a]), 32))
    v[c] = fblamka(B, v[c], v[d], v[c])
    v[b] = B.let(v[b], rotr(B, B.xor(v[b], v[c]), 24))
    v[a] = fblamka(B, v[a], v[b], v[a])
    v[d] = B.let(v[d], rotr(B, B.xor(v[d], v[a]), 16))
    v[c] = fblamka(B, v[c], v[d], v[c])
    v[b] = B.let(v[b], rotr(B, B.xor(v[b], v[c]), 63))


def argon2_p(B, v):
    """RFC 9106 §3.6 P on sixteen 64-bit words (eight 16-byte registers)."""
    for (a, b, c, d) in QUADS:
        argon2_gb(B, v, a, b, c, d)


# ---- Python model -----------------------------------------------------------

def py_blake2b(data, n, key=b""):
    """BLAKE2b-n (unkeyed) through the model's compression."""
    assert not key
    B = Eval()
    h = list(IV)
    h[0] ^= 0x01010000 ^ n
    blocks = max(1, (len(data) + 127) // 128)
    for i in range(blocks):
        chunk = data[128 * i:128 * i + 128]
        last = i == blocks - 1
        m = [int.from_bytes(chunk.ljust(128, b"\0")[8 * k:8 * k + 8], "little") for k in range(16)]
        t = len(data) if last else 128 * (i + 1)
        blake2_compress(B, h, m, t, M64 if last else 0)
    return b"".join(x.to_bytes(8, "little") for x in h)[:n]


def le32(x):
    return x.to_bytes(4, "little")


def py_hprime(n, x):
    """RFC 9106 §3.3 H'."""
    if n <= 64:
        return py_blake2b(le32(n) + x, n)
    r = (n + 31) // 32 - 2
    v = py_blake2b(le32(n) + x, 64)
    out = v[:32]
    for _ in range(2, r + 1):
        v = py_blake2b(v, 64)
        out += v[:32]
    return out + py_blake2b(v, n - 32 * r)


def py_g(x, y):
    """RFC 9106 §3.5 G on two 128-word blocks: P on rows, then on columns."""
    B = Eval()
    r = [a ^ b for a, b in zip(x, y)]
    q = list(r)
    for i in range(8):
        idx = [16 * i + k for k in range(16)]
        v = [q[k] for k in idx]
        argon2_p(B, v)
        for k, j in enumerate(idx):
            q[j] = v[k]
    for i in range(8):
        idx = [2 * i + 16 * t + e for t in range(8) for e in (0, 1)]
        v = [q[k] for k in idx]
        argon2_p(B, v)
        for k, j in enumerate(idx):
            q[j] = v[k]
    return [a ^ b for a, b in zip(q, r)]


def mulhi32(a, b):
    """floor(a * b / 2^32) for a, b < 2^32, as src/argon2.fk computes it:
    a.wrapping_mul(b).shr_logical(32) (the product is below 2^64)."""
    return Eval().wmul(a, b) >> 32


def py_argon2id(password, salt, secret, ad, t, m, p, n):
    """RFC 9106 Argon2id (y = 2, v = 0x13), structured like src/argon2.fk."""
    h0 = py_blake2b(le32(p) + le32(n) + le32(m) + le32(t) + le32(0x13) + le32(2)
                    + le32(len(password)) + password + le32(len(salt)) + salt
                    + le32(len(secret)) + secret + le32(len(ad)) + ad, 64)
    mp = 4 * p * (m // (4 * p))
    q = mp // p
    sl = q // 4
    mem = [None] * mp

    def words(b):
        return [int.from_bytes(b[8 * k:8 * k + 8], "little") for k in range(128)]

    for lane in range(p):
        mem[lane * q] = words(py_hprime(1024, h0 + le32(0) + le32(lane)))
        mem[lane * q + 1] = words(py_hprime(1024, h0 + le32(1) + le32(lane)))
    zero = [0] * 128
    for r in range(t):
        for s in range(4):
            for lane in range(p):
                independent = r == 0 and s < 2
                addresses = None
                counter = 0
                start = 2 if r == 0 and s == 0 else 0
                for i in range(start, sl):
                    col = s * sl + i
                    prev = col - 1 if col > 0 else q - 1
                    if independent:
                        if addresses is None or i % 128 == 0:
                            counter += 1
                            z = [r, lane, s, mp, t, 2, counter] + [0] * 121
                            addresses = py_g(zero, py_g(zero, z))
                        pr = addresses[i % 128]
                    else:
                        pr = mem[lane * q + prev][0]
                    j1, j2 = pr & M32, pr >> 32
                    ref_lane = lane if r == 0 and s == 0 else j2 % p
                    same = ref_lane == lane
                    if r == 0:
                        if s == 0:
                            area = i - 1
                        else:
                            area = s * sl + i - 1 if same else s * sl - (1 if i == 0 else 0)
                    else:
                        area = q - sl + i - 1 if same else q - sl - (1 if i == 0 else 0)
                    x = mulhi32(j1, j1)
                    rel = area - 1 - mulhi32(area, x)
                    begin = 0 if r == 0 or s == 3 else (s + 1) * sl
                    ref = (begin + rel) % q
                    new = py_g(mem[lane * q + prev], mem[ref_lane * q + ref])
                    if r > 0:
                        new = [a ^ b for a, b in zip(new, mem[lane * q + col])]
                    mem[lane * q + col] = new
    c = mem[q - 1]
    for lane in range(1, p):
        c = [a ^ b for a, b in zip(c, mem[lane * q + q - 1])]
    return py_hprime(n, b"".join(w.to_bytes(8, "little") for w in c))


def self_test():
    rng = random.Random(7693)
    B = Eval()
    for _ in range(2000):
        a, b = rng.getrandbits(64), rng.getrandbits(64)
        assert add64(B, a, b, "x") == (a + b) & M64, "add"
        assert fblamka(B, a, b, "x") == (a + b + 2 * (a & M32) * (b & M32)) & M64, "fBlaMka"
        x, y = rng.getrandbits(32), rng.getrandbits(32)
        assert mulhi32(x, y) == (x * y) >> 32, "mulhi32"
    for edge in (0, 1, M32, M64, 1 << 63, (1 << 63) - 1, (1 << 62) - 1, 1 << 62):
        for other in (0, 1, M32, M64, 1 << 63, (1 << 63) - 1):
            assert add64(B, edge, other, "x") == (edge + other) & M64, "add edge"
            assert fblamka(B, edge, other, "x") == (edge + other + 2 * (edge & M32) * (other & M32)) & M64
        assert mulhi32(edge & M32, M32) == ((edge & M32) * M32) >> 32
    # RFC 7693 Appendix A and hashlib.
    assert py_blake2b(b"abc", 64).hex().startswith("ba80a53f981c4d0d6a2797b69f12f6e9"), "RFC 7693 A"
    for n in (0, 1, 127, 128, 129, 255, 256, 300):
        data = bytes(rng.getrandbits(8) for _ in range(n))
        for size in (1, 32, 64):
            assert py_blake2b(data, size) == hashlib.blake2b(data, digest_size=size).digest(), "blake2b"
    # RFC 9106 §5.3.
    tag = py_argon2id(bytes([1] * 32), bytes([2] * 16), bytes([3] * 8), bytes([4] * 12), 3, 32, 4, 32)
    assert tag.hex() == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", "RFC 9106 5.3"
    checked = 1
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    except ImportError:
        Argon2id = None
    if Argon2id is not None:
        for (t, m, p, n, pl) in ((1, 8, 1, 4, 0), (2, 64, 2, 65, 7), (1, 300, 1, 100, 33), (3, 520, 3, 32, 16)):
            pw = bytes(rng.getrandbits(8) for _ in range(pl))
            salt = bytes(rng.getrandbits(8) for _ in range(8 + pl % 9))
            want = Argon2id(salt=salt, length=n, iterations=t, lanes=p, memory_cost=m).derive(pw)
            assert py_argon2id(pw, salt, b"", b"", t, m, p, n) == want, f"pyca Argon2id {(t, m, p, n)}"
            checked += 1
    return (f"ok: add / fBlaMka / mulhi32 (2000 random + edges), RFC 7693 A, "
            f"blake2b vs hashlib, {checked} Argon2id cases (RFC 9106 5.3 + pyca)")


# ---- FREAK emission ---------------------------------------------------------

HEADER = """\
-- GENERATED by tools/gen_blake2.py from RFC 7693 and RFC 9106. Do not edit.
-- ===================================================================
-- kekkai::blake2block: BLAKE2b compression and Argon2's permutation P
-- ===================================================================
-- Additions mod 2^64 are wrapping_add, rotations rotate_right and
-- fBlaMka's 2 * lo32(x) * lo32(y) a wrapping_mul (inline operations, no
-- trap, no runtime call). Argon2's G keeps the whole 1024-byte block in
-- locals. No branch, table or index depends on the data.
-- ==================================================================="""


def declare(names, indent):
    return [f"{indent}pilot mut {n} = 0" for n in names]


def gen_compress():
    E = Emit("    ")
    h = [f"h{i}" for i in range(8)]
    m = [f"m{i}" for i in range(16)]
    blake2_compress(E, h, m, "t0", "last")
    names = [n for n in E.names if n not in h]
    out = ["",
           "-- RFC 7693 §3.2 F on st[base .. base + 8) with the 128-byte block",
           "-- data[from .. from + 128) (little-endian words), byte counter t0",
           "-- (below 2^63, so the high counter word is 0) and last = all-ones for",
           "-- the final block, else 0.",
           "task kk_blake2b_compress(st: List<int>, base: int, data: ByteBuffer, from: int, t0: int, last: int) -> void {",
           "    pilot mut d = data",
           "    d.seek(from)"]
    out += [f"    pilot m{i} = d.read_int()" for i in range(16)]
    out += ["    d.seek(0)"]
    out += [f"    pilot mut h{i} = st[base + {i}]" for i in range(8)]
    out += declare(names, "    ") + E.lines
    out += [f"    st[base + {i}] = h{i}" for i in range(8)]
    out += [f"    {n} = 0" for n in names]
    out += ["}"]
    return out


def gen_g(xor):
    """RFC 9106 §3.5 G, whole: R = X ^ Y and its working copy in locals, P
    on the eight rows then the eight columns, the result R ^ Q stored (or
    xored into the old block, for passes after the first)."""
    E = Emit("    ")
    w = [f"w{k}" for k in range(128)]
    for i in range(8):
        argon2_p(E, [w[16 * i + k] for k in range(16)])
    for j in range(8):
        argon2_p(E, [w[2 * j + 16 * t + e] for t in range(8) for e in (0, 1)])
    name = "kk_argon2_gx" if xor else "kk_argon2_g"

    def at(base, k):
        return f"{base} + {k}" if k else base
    out = ["",
           "-- RFC 9106 §3.5 G of the blocks mem[x .. x + 128) and mem[y .. y + 128),"
           + (" xored" if xor else ""),
           ("-- into mem[dst .. dst + 128) (passes after the first, version 0x13)."
            if xor else "-- stored to mem[dst .. dst + 128)."),
           "-- dst may equal x or y: both are read before anything is stored.",
           f"task {name}(mem: List<int>, x: int, y: int, dst: int) -> void {{"]
    out += [f"    pilot mut r{k} = mem[{at('x', k)}] ^ mem[{at('y', k)}]" for k in range(128)]
    out += [f"    pilot mut w{k} = r{k}" for k in range(128)]
    out += E.lines
    if xor:
        out += [f"    mem[{at('dst', k)}] = mem[{at('dst', k)}] ^ w{k} ^ r{k}" for k in range(128)]
    else:
        out += [f"    mem[{at('dst', k)}] = w{k} ^ r{k}" for k in range(128)]
    out += [f"    r{k} = 0" for k in range(128)]
    out += [f"    w{k} = 0" for k in range(128)]
    out += ["}"]
    return out


def gen_init():
    out = ["",
           "-- Push the initial state of unkeyed BLAKE2b-n (RFC 7693 §3.3: the IV,",
           "-- word 0 xor 0x0101kknn with kk = 0) to st.",
           "task kk_blake2b_init(st: List<int>, n: int) -> void {",
           f"    st.push({lit(IV[0])} ^ 0x01010000 ^ n)"]
    out += [f"    st.push({lit(IV[i])})" for i in range(1, 8)]
    out += ["}"]
    return out


def generate():
    out = HEADER.split("\n")
    out += gen_init()
    out += gen_compress()
    out += gen_g(False)
    out += gen_g(True)
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        print(self_test())
        return
    text = generate()
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        with open(sys.argv[2], encoding="utf-8") as f:
            if f.read() != text:
                sys.exit(f"{sys.argv[2]} is out of date: run tools/gen_blake2.py")
        return
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
