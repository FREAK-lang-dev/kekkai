#!/usr/bin/env python3
"""Generate src/sha2block.fk: the SHA-256 and SHA-512 compression functions
(FIPS 180-4 §6.2.2 and §6.4.2) for FREAK V3.5.

The eight working variables and the sixteen-word message schedule window
live in locals; the 64 (SHA-256) or 80 (SHA-512) rounds are unrolled, and
the variables rotate by renaming in this generator, not by moves. Words
come from a ByteBuffer with read_int_be (8 bytes, big-endian, FIPS 180-4
§3.1 item 3).

Nothing is copied from a table. The constants are computed below from
their definitions (§4.2.2, §4.2.3, §5.3.2-§5.3.5): fractional parts of
square and cube roots of the first primes, by exact integer roots. The
generated file prints every constant in hex next to its definition so it
can be compared with the standard by eye; tests/sha2_test.fk checks the
functions against NIST vectors.

V3.5 integers are signed and + - * trap on overflow (docs/audit I2, I3):
- SHA-256 words are held in [0, 2^32): sums of at most five words stay
  below 2^35 and are masked back; rotations are shifts and masks.
- SHA-512 words are 64-bit patterns. A sum mod 2^64 is computed as two
  32-bit halves (low halves added, then high halves plus the low carry)
  and shifted back together: no + ever sees more than ~2^35. Constants
  enter as their two halves, so no literal needs bit 63.

    python3 -I tools/gen_sha2.py > src/sha2block.fk
    python3 -I tools/gen_sha2.py --check src/sha2block.fk   # up to date?
"""
import sys
from math import isqrt

M32 = 0xFFFFFFFF


def primes(n):
    out, k = [], 2
    while len(out) < n:
        if all(k % p for p in out if p * p <= k):
            out.append(k)
        k += 1
    return out


def icbrt(n):
    """floor(n ** (1/3)) for n >= 0, exactly."""
    x = int(round(n ** (1.0 / 3)))
    while x * x * x > n:
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    return x


def frac_sqrt(p, bits):
    """The first `bits` bits of the fractional part of sqrt(p)."""
    return isqrt(p << (2 * bits)) & ((1 << bits) - 1)


def frac_cbrt(p, bits):
    """The first `bits` bits of the fractional part of the cube root of p."""
    return icbrt(p << (3 * bits)) & ((1 << bits) - 1)


P = primes(80)
# §4.2.2: K256[t], first 32 bits of the fractional parts of the cube roots
# of the first 64 primes. §4.2.3: K512[t], first 64 bits, first 80 primes.
K256 = [frac_cbrt(p, 32) for p in P[:64]]
K512 = [frac_cbrt(p, 64) for p in P[:80]]
# §5.3.3 (SHA-256): first 32 bits of the fractional parts of the square
# roots of the first 8 primes. §5.3.5 (SHA-512): first 64 bits.
IV256 = [frac_sqrt(p, 32) for p in P[:8]]
IV512 = [frac_sqrt(p, 64) for p in P[:8]]
# §5.3.2 (SHA-224): the second 32 bits of the fractional parts of the
# square roots of the 9th through 16th primes. §5.3.4 (SHA-384): the first
# 64 bits for the same primes.
IV224 = [frac_sqrt(p, 64) & M32 for p in P[8:16]]
IV384 = [frac_sqrt(p, 64) for p in P[8:16]]

# Spot checks against the values printed in FIPS 180-4 (first and last of
# each list): a wrong derivation fails here, before any code is written.
assert K256[0] == 0x428A2F98 and K256[63] == 0xC67178F2
assert K512[0] == 0x428A2F98D728AE22 and K512[79] == 0x6C44198C4A475817
assert IV256[0] == 0x6A09E667 and IV256[7] == 0x5BE0CD19
assert IV224[0] == 0xC1059ED8 and IV224[7] == 0xBEFA4FA4
assert IV384[0] == 0xCBBB9D5DC1059ED8 and IV384[7] == 0x47B5481DBEFA4FA4
assert IV512[0] == 0x6A09E667F3BCC908 and IV512[7] == 0x5BE0CD19137E2179


def u64_literal(v):
    """A 64-bit pattern as FREAK V3.5 can spell it (no literal above 2^63 - 1)."""
    hi, lo = v >> 32, v & M32
    if hi == 0:
        return f"0x{lo:08X}"
    return f"((0x{hi:08X} << 32) | 0x{lo:08X})"


# ---------------------------------------------------------------- SHA-256

def r32(x, n):
    return f"((({x} >> {n}) | ({x} << {32 - n})) & 0xFFFFFFFF)"


def sha256(emit):
    emit("-- SHA-256 compression (FIPS 180-4 §6.2.2) of `blocks` 64-byte blocks")
    emit("-- read from data, into the hash value st[base .. base + 7] (each word in")
    emit("-- [0, 2^32)).")
    emit("-- `blocks` is a public length; nothing branches on data.")
    emit("task kk_sha256_blocks(st: List<int>, base: int, data: ByteBuffer, blocks: int) -> void {")
    emit("    pilot mut src = data")
    names = list("abcdefgh")
    for i, n in enumerate(names):
        emit(f"    pilot mut h{i} = st[base + {i}]")
    for i in range(16):
        emit(f"    pilot mut w{i} = 0")
    for n in names:
        emit(f"    pilot mut {n} = 0")
    emit("    pilot mut x = 0")
    emit("    pilot mut t1 = 0")
    emit("    pilot mut t2 = 0")
    emit("    pilot mut k = 0")
    emit("    repeat while k < blocks {")
    emit("        -- 1. The first 16 schedule words, two per big-endian 8-byte read.")
    for i in range(8):
        emit(f"        x = src.read_int_be()")
        emit(f"        w{2 * i} = (x >> 32) & 0xFFFFFFFF")
        emit(f"        w{2 * i + 1} = x & 0xFFFFFFFF")
    emit("        -- 2. The working variables.")
    for i, n in enumerate(names):
        emit(f"        {n} = h{i}")
    emit("        -- 3. 64 rounds; W[t] for t >= 16 is computed in the 16-word window.")
    v = names[:]
    for t in range(64):
        a, b, c, d_, e, f, g, h = v
        w = f"w{t % 16}"
        if t >= 16:
            w2, w7, w15 = f"w{(t - 2) % 16}", f"w{(t - 7) % 16}", f"w{(t - 15) % 16}"
            s1 = f"({r32(w2, 17)} ^ {r32(w2, 19)} ^ ({w2} >> 10))"
            s0 = f"({r32(w15, 7)} ^ {r32(w15, 18)} ^ ({w15} >> 3))"
            emit(f"        {w} = ({s1} + {w7} + {s0} + {w}) & 0xFFFFFFFF")
        big_s1 = f"({r32(e, 6)} ^ {r32(e, 11)} ^ {r32(e, 25)})"
        big_s0 = f"({r32(a, 2)} ^ {r32(a, 13)} ^ {r32(a, 22)})"
        ch = f"(({e} & {f}) ^ (~{e} & {g}))"
        maj = f"(({a} & {b}) ^ ({a} & {c}) ^ ({b} & {c}))"
        emit(f"        t1 = {h} + {big_s1} + {ch} + 0x{K256[t]:08X} + {w}")
        emit(f"        t2 = {big_s0} + {maj}")
        emit(f"        {h} = (t1 + t2) & 0xFFFFFFFF")
        emit(f"        {d_} = ({d_} + t1) & 0xFFFFFFFF")
        v = [h, a, b, c, d_, e, f, g]
    emit("        -- 4. The intermediate hash value.")
    for i in range(8):
        emit(f"        h{i} = (h{i} + {v[i]}) & 0xFFFFFFFF")
    emit("        k += 1")
    emit("    }")
    for i in range(8):
        emit(f"    st[base + {i}] = h{i}")
    emit("}")


# ---------------------------------------------------------------- SHA-512

def r64(x, n):
    # Logical >> by n is the arithmetic >> masked to 64 - n bits.
    return f"((({x} >> {n}) & 0x{(1 << (64 - n)) - 1:X}) | ({x} << {64 - n}))"


def shr64(x, n):
    return f"(({x} >> {n}) & 0x{(1 << (64 - n)) - 1:X})"


class Sum64:
    """Emit `target = (sum of terms) mod 2^64` without a trapping +.

    Terms are local names or (hi, lo) constant halves. The low halves are
    added (below 2^35 for up to 8 terms), then the high halves plus the
    carry out of the low sum; the two are shifted back together, so bits
    above 64 fall off the << as the modular sum requires."""

    def __init__(self, emit, ind):
        self.emit, self.ind = emit, ind

    def __call__(self, target, terms):
        lo, hi = [], []
        for t in terms:
            if isinstance(t, tuple):
                hi.append(f"0x{t[0]:08X}")
                lo.append(f"0x{t[1]:08X}")
            else:
                lo.append(f"({t} & 0xFFFFFFFF)")
                hi.append(f"(({t} >> 32) & 0xFFFFFFFF)")
        e = self.emit
        e(f"{self.ind}lo = " + " + ".join(lo))
        e(f"{self.ind}hi = " + " + ".join(hi) + " + (lo >> 32)")
        e(f"{self.ind}{target} = (hi << 32) | (lo & 0xFFFFFFFF)")


def sha512(emit):
    emit("-- SHA-512 compression (FIPS 180-4 §6.4.2) of `blocks` 128-byte blocks")
    emit("-- read from data, into the hash value st[base .. base + 7] (64-bit patterns). Sums")
    emit("-- mod 2^64 go through 32-bit halves (see the file header). `blocks`")
    emit("-- is a public length; nothing branches on data.")
    emit("task kk_sha512_blocks(st: List<int>, base: int, data: ByteBuffer, blocks: int) -> void {")
    emit("    pilot mut src = data")
    names = list("abcdefgh")
    for i in range(8):
        emit(f"    pilot mut h{i} = st[base + {i}]")
    for i in range(16):
        emit(f"    pilot mut w{i} = 0")
    for n in names:
        emit(f"    pilot mut {n} = 0")
    for n in ("t1", "t2", "s0", "s1", "lo", "hi"):
        emit(f"    pilot mut {n} = 0")
    emit("    pilot mut k = 0")
    emit("    repeat while k < blocks {")
    ind = "        "
    add = Sum64(emit, ind)
    emit(f"{ind}-- 1. The first 16 schedule words, one big-endian 8-byte read each.")
    for i in range(16):
        emit(f"{ind}w{i} = src.read_int_be()")
    emit(f"{ind}-- 2. The working variables.")
    for i, n in enumerate(names):
        emit(f"{ind}{n} = h{i}")
    emit(f"{ind}-- 3. 80 rounds; W[t] for t >= 16 is computed in the 16-word window.")
    v = names[:]
    for t in range(80):
        a, b, c, d_, e, f, g, h = v
        w = f"w{t % 16}"
        if t >= 16:
            w2, w7, w15 = f"w{(t - 2) % 16}", f"w{(t - 7) % 16}", f"w{(t - 15) % 16}"
            emit(f"{ind}s1 = {r64(w2, 19)} ^ {r64(w2, 61)} ^ {shr64(w2, 6)}")
            emit(f"{ind}s0 = {r64(w15, 1)} ^ {r64(w15, 8)} ^ {shr64(w15, 7)}")
            add(w, ["s1", w7, "s0", w])
        emit(f"{ind}s1 = {r64(e, 14)} ^ {r64(e, 18)} ^ {r64(e, 41)}")
        emit(f"{ind}s0 = ({e} & {f}) ^ (~{e} & {g})")
        add("t1", [h, "s1", "s0", (K512[t] >> 32, K512[t] & M32), w])
        emit(f"{ind}s0 = {r64(a, 28)} ^ {r64(a, 34)} ^ {r64(a, 39)}")
        emit(f"{ind}s1 = ({a} & {b}) ^ ({a} & {c}) ^ ({b} & {c})")
        add("t2", ["s0", "s1"])
        add(h, ["t1", "t2"])
        add(d_, [d_, "t1"])
        v = [h, a, b, c, d_, e, f, g]
    emit(f"{ind}-- 4. The intermediate hash value.")
    for i in range(8):
        add(f"h{i}", [f"h{i}", v[i]])
    emit(f"{ind}k += 1")
    emit("    }")
    for i in range(8):
        emit(f"    st[base + {i}] = h{i}")
    emit("}")


def generate():
    out = []
    emit = out.append
    emit("-- GENERATED by tools/gen_sha2.py from FIPS 180-4 §4.1-§6.4. Do not edit.")
    emit("-- ===================================================================")
    emit("-- kekkai::sha2block: SHA-256 and SHA-512 compression (FIPS 180-4)")
    emit("-- ===================================================================")
    emit("-- The hash value is 8 entries of a List<int> from `base` (kekkai::sha2). Only")
    emit("-- bitwise operations, shifts and sums that can't overflow: no branch,")
    emit("-- index or trap depends on data.")
    emit("--")
    emit("-- Constants, computed by the generator from their definitions:")
    emit("-- K256 (§4.2.2, cube roots of the first 64 primes):")
    for i in range(0, 64, 8):
        emit("--   " + " ".join(f"{k:08x}" for k in K256[i:i + 8]))
    emit("-- K512 (§4.2.3, cube roots of the first 80 primes):")
    for i in range(0, 80, 4):
        emit("--   " + " ".join(f"{k:016x}" for k in K512[i:i + 4]))
    emit("-- ===================================================================")
    emit("")
    emit("-- Initial hash values H(0) (§5.3.2-§5.3.5), into st[base .. base + 7].")
    for name, ivs, sec in (("224", IV224, "5.3.2"), ("256", IV256, "5.3.3"),
                           ("384", IV384, "5.3.4"), ("512", IV512, "5.3.5")):
        emit(f"task kk_sha{name}_iv(st: List<int>, base: int) -> void {{")
        emit(f"    -- §{sec}: " + " ".join(f"{v:x}" for v in ivs))
        for i, v in enumerate(ivs):
            emit(f"    st[base + {i}] = {u64_literal(v)}")
        emit("}")
        emit("")
    sha256(emit)
    emit("")
    sha512(emit)
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) not in (1, 3) or (len(sys.argv) == 3 and sys.argv[1] != "--check"):
        sys.exit("usage: tools/gen_sha2.py [--check FILE]")
    text = generate()
    if len(sys.argv) == 3:
        with open(sys.argv[2], encoding="utf-8") as f:
            if f.read() != text:
                sys.exit(f"{sys.argv[2]} is not what tools/gen_sha2.py generates")
        return
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
