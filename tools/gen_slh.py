#!/usr/bin/env python3
"""Generate src/slhchain.fk: the F function of SLH-DSA (FIPS 205 §11.1,
§11.2) and WOTS+ chains with the SHA-256 compression or Keccak-f[1600]
written out in locals.

SHA2 sets (§11.2):

F(PK.seed, ADRS, M1) = Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) ||
ADRSc || M1)). The first block (PK.seed and zeros) is the same for every
call, so its state is computed once per key (kekkai::slhdsa, kk_slh_ctx)
and passed in through st[sb .. sb + 7]. The second block is always the last:
ADRSc (22 bytes) || M1 (n bytes) || 0x80 || zeros || the 64-bit bit length
(64 + 22 + n) * 8 takes 22 + n + 9 <= 63 bytes for n <= 32 (§11.2's
padding is FIPS 180-4 §5.1.1).

A WOTS+ chain (Algorithm 5) is F applied s times with the hash address
(ADRS word 7) set to i, i + 1, ...: the generated task does the whole
chain without leaving locals. With chain = false it applies F once with
the hash address already in ADRS (PRF, FORS leaves, WOTS+ public keys
from signatures).

The message words, in big-endian 32-bit words (FIPS 180-4 §3.1):
  w0 = layer || tree[0 : 3]        tree = ADRS words 2, 3 (8 bytes)
  w1 = tree[3 : 7]
  w2 = tree[7] || type || ADRS5[0 : 2]
  w3 = ADRS5[2 : 4] || ADRS6[0 : 2]
  w4 = ADRS6[2 : 4] || ADRS7[0 : 2]
  w5 = ADRS7[2 : 4] || M1[0 : 2]
  w6 .. = M1 shifted by two bytes, then 0x80, zeros, the length.

The SHA-256 rounds, constants and sums come from tools/gen_sha2.py (words
held in [0, 2^32), wrapping_add on sums that can't overflow).

SHAKE sets (§11.1): F(PK.seed, ADRS, M1) = SHAKE256(PK.seed || ADRS || M1,
8n). The input, 2n + 32 <= 96 bytes, and its padding (0x1F at byte 2n + 32,
0x80 at byte 135, FIPS 202 §6.2 and B.2) fit one 136-byte block, so F is
one Keccak-f[1600] on a state built from lanes: PK.seed (n / 8 lanes),
ADRS (4 lanes, its big-endian words byte-swapped into little-endian lanes,
FIPS 202 §B.1), M1 (n / 8 lanes). The rounds come from tools/gen_keccak.py.

    python3 -I tools/gen_slh.py > src/slhchain.fk
    python3 -I tools/gen_slh.py --check src/slhchain.fk   # up to date?
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_sha2 import K256, K512, r32, r64, shr64, u64_literal, wsum  # noqa: E402
from gen_keccak import emit_rounds, iota_words, lane, rho_offsets  # noqa: E402


def sha256_rounds(emit, ind, state, first=0, last=64):
    """Rounds first .. last - 1 on w0..w15 starting from the names in
    `state` (a..h); returns the names holding a..h at the end (renamed, not
    moved)."""
    names = list("abcdefgh")
    for n, s in zip(names, state):
        emit(f"{ind}{n} = {s}")
    v = names[:]
    for t in range(first, last):
        a, b, c, d_, e, f, g, h = v
        w = f"w{t % 16}"
        if t >= 16:
            w2, w7, w15 = f"w{(t - 2) % 16}", f"w{(t - 7) % 16}", f"w{(t - 15) % 16}"
            s1 = f"({r32(w2, 17)} ^ {r32(w2, 19)} ^ ({w2} >> 10))"
            s0 = f"({r32(w15, 7)} ^ {r32(w15, 18)} ^ ({w15} >> 3))"
            emit(f"{ind}{w} = {wsum([s1, w7, s0, w])} & 0xFFFFFFFF")
        big_s1 = f"({r32(e, 6)} ^ {r32(e, 11)} ^ {r32(e, 25)})"
        big_s0 = f"({r32(a, 2)} ^ {r32(a, 13)} ^ {r32(a, 22)})"
        ch = f"(({e} & {f}) ^ (~{e} & {g}))"
        maj = f"(({a} & {b}) ^ ({a} & {c}) ^ ({b} & {c}))"
        emit(f"{ind}t1 = {wsum([h, big_s1, ch, f'0x{K256[t]:08X}', w])}")
        emit(f"{ind}t2 = {wsum([big_s0, maj])}")
        emit(f"{ind}{h} = t1.wrapping_add(t2) & 0xFFFFFFFF")
        emit(f"{ind}{d_} = {d_}.wrapping_add(t1) & 0xFFFFFFFF")
        v = [h, a, b, c, d_, e, f, g]
    return v


def f256(emit, n):
    nw = n // 4
    emit(f"-- F for n = {n} (SLH-DSA-SHA2-{n * 8}s/f): s chain steps from hash address i")
    emit("-- (chain = true) or one F under ADRS as given (chain = false, s = 1), on")
    emit(f"-- inp[io .. io + {n}) into out[oo .. oo + {n}) (the same range is fine).")
    emit("-- st[sb .. sb + 7] is the SHA-256 state after the PK.seed block. i and s are")
    emit("-- public; nothing branches on data.")
    emit(f"task kk_slh_f256_{n}(st: List<int>, sb: int, adrs: List<int>, inp: List<int>, io: int, out: List<int>, oo: int, i: int, s: int, chain: bool) -> void {{")
    for k in range(8):
        emit(f"    pilot s{k} = st[sb + {k}]")
    emit("    pilot layer = adrs[0] & 255")
    emit("    pilot tr2 = adrs[2]")
    emit("    pilot tr3 = adrs[3]")
    emit("    pilot ty = adrs[4] & 255")
    emit("    pilot ad5 = adrs[5]")
    emit("    pilot ad6 = adrs[6]")
    emit("    pilot mut hv = adrs[7]")
    emit("    pilot c0 = (layer << 24) | (tr2 >> 8)")
    emit("    pilot c1 = ((tr2 & 255) << 24) | (tr3 >> 8)")
    emit("    pilot c2 = ((tr3 & 255) << 24) | (ty << 16) | (ad5 >> 16)")
    emit("    pilot c3 = ((ad5 & 0xFFFF) << 16) | (ad6 >> 16)")
    emit("    pilot c4 = (ad6 & 0xFFFF) << 16")
    emit(f"    -- M1 as {nw} big-endian words.")
    for t in range(nw):
        b = [f"inp[io + {4 * t + q}]" for q in range(4)]
        emit(f"    pilot mut m{t} = ({b[0]} << 24) | ({b[1]} << 16) | ({b[2]} << 8) | {b[3]}")
    for k in range(16):
        emit(f"    pilot mut w{k} = 0")
    for x in list("abcdefgh") + ["t1", "t2"]:
        emit(f"    pilot mut {x} = 0")
    emit("    -- Rounds 0-3 read only w0..w3 (ADRS words 0-5 and 6's top half), the")
    emit("    -- same for every step: done once, the state kept in z0..z7.")
    emit("    w0 = c0")
    emit("    w1 = c1")
    emit("    w2 = c2")
    emit("    w3 = c3")
    v4 = sha256_rounds(emit, "    ", [f"s{k}" for k in range(8)], 0, 4)
    for k in range(8):
        emit(f"    pilot z{k} = {v4[k]}")
    emit("    pilot mut j = i")
    emit("    repeat while j < i + s {")
    ind = "        "
    emit(f"{ind}if chain {{ hv = j }}")
    emit(f"{ind}w0 = c0")
    emit(f"{ind}w1 = c1")
    emit(f"{ind}w2 = c2")
    emit(f"{ind}w3 = c3")
    emit(f"{ind}w4 = c4 | (hv >> 16)")
    emit(f"{ind}w5 = ((hv & 0xFFFF) << 16) | (m0 >> 16)")
    for t in range(1, nw):
        emit(f"{ind}w{5 + t} = ((m{t - 1} & 0xFFFF) << 16) | (m{t} >> 16)")
    emit(f"{ind}w{5 + nw} = ((m{nw - 1} & 0xFFFF) << 16) | 0x8000")
    for k in range(6 + nw, 15):
        emit(f"{ind}w{k} = 0")
    emit(f"{ind}w15 = {(64 + 22 + n) * 8}")
    v = sha256_rounds(emit, ind, [f"z{k}" for k in range(8)], 4, 64)
    emit(f"{ind}-- The first {nw} words of the hash value are the next M1.")
    for t in range(nw):
        emit(f"{ind}m{t} = s{t}.wrapping_add({v[t]}) & 0xFFFFFFFF")
    emit(f"{ind}j += 1")
    emit("    }")
    emit("    if chain and s > 0 { adrs[7] = i + s - 1 }")
    for t in range(nw):
        for q in range(4):
            sh = 24 - 8 * q
            emit(f"    out[oo + {4 * t + q}] = (m{t} >> {sh}) & 255" if sh else f"    out[oo + {4 * t + q}] = m{t} & 255")
    emit("}")


def adrs_locals(emit):
    emit("    pilot layer = adrs[0] & 255")
    emit("    pilot tr2 = adrs[2]")
    emit("    pilot tr3 = adrs[3]")
    emit("    pilot ty = adrs[4] & 255")
    emit("    pilot ad5 = adrs[5]")
    emit("    pilot ad6 = adrs[6]")
    emit("    pilot ad7 = adrs[7]")


def be_word(src, base, nbytes):
    """Big-endian word of nbytes bytes from src[base ..]."""
    terms = []
    for q in range(nbytes):
        sh = 8 * (nbytes - 1 - q)
        terms.append(f"({src}[{base} + {q}] << {sh})" if sh else f"{src}[{base} + {q}]")
    return " | ".join(terms)


def h256(emit, n):
    """H for n = 16: SHA-256 over the saved state, one block of ADRSc (22) ||
    M1 || M2 (32) || 0x80 || zeros || length (64 + 54) * 8."""
    mw = 2 * n // 4
    nw = n // 4
    emit(f"-- H for n = {n} (SLH-DSA-SHA2-{n * 8}s/f): one SHA-256 block on")
    emit(f"-- inp[io .. io + {2 * n}) under ADRS, into out[oo .. oo + {n}). st[sb .. sb + 7]")
    emit("-- is the SHA-256 state after the PK.seed block.")
    emit(f"task kk_slh_h256_{n}(st: List<int>, sb: int, adrs: List<int>, inp: List<int>, io: int, out: List<int>, oo: int) -> void {{")
    for k in range(8):
        emit(f"    pilot s{k} = st[sb + {k}]")
    adrs_locals(emit)
    for t in range(mw):
        emit(f"    pilot m{t} = {be_word('inp', f'io + {4 * t}', 4)}")
    emit("    pilot mut w0 = (layer << 24) | (tr2 >> 8)")
    emit("    pilot mut w1 = ((tr2 & 255) << 24) | (tr3 >> 8)")
    emit("    pilot mut w2 = ((tr3 & 255) << 24) | (ty << 16) | (ad5 >> 16)")
    emit("    pilot mut w3 = ((ad5 & 0xFFFF) << 16) | (ad6 >> 16)")
    emit("    pilot mut w4 = ((ad6 & 0xFFFF) << 16) | (ad7 >> 16)")
    emit("    pilot mut w5 = ((ad7 & 0xFFFF) << 16) | (m0 >> 16)")
    for t in range(1, mw):
        emit(f"    pilot mut w{5 + t} = ((m{t - 1} & 0xFFFF) << 16) | (m{t} >> 16)")
    emit(f"    pilot mut w{5 + mw} = ((m{mw - 1} & 0xFFFF) << 16) | 0x8000")
    for k in range(6 + mw, 15):
        emit(f"    pilot mut w{k} = 0")
    emit(f"    pilot mut w15 = {(64 + 22 + 2 * n) * 8}")
    for x in list("abcdefgh") + ["t1", "t2"]:
        emit(f"    pilot mut {x} = 0")
    v = sha256_rounds(emit, "    ", [f"s{k}" for k in range(8)])
    for t in range(nw):
        emit(f"    pilot r{t} = s{t}.wrapping_add({v[t]}) & 0xFFFFFFFF")
        for q in range(4):
            sh = 24 - 8 * q
            emit(f"    out[oo + {4 * t + q}] = (r{t} >> {sh}) & 255" if sh else f"    out[oo + {4 * t + q}] = r{t} & 255")
    emit("}")


def h512(emit, n):
    """H for n = 24, 32: SHA-512 over the saved state (PK.seed || zeros to
    128 bytes), one block of ADRSc (22) || M1 || M2 (2n) || 0x80 || zeros ||
    128-bit length (128 + 22 + 2n) * 8. 22 + 2n + 17 <= 103 bytes."""
    mw = 2 * n // 8
    nw = n // 8
    emit(f"-- H for n = {n} (SLH-DSA-SHA2-{n * 8}s/f): one SHA-512 block on")
    emit(f"-- inp[io .. io + {2 * n}) under ADRS, into out[oo .. oo + {n}). st[sb .. sb + 7]")
    emit("-- is the SHA-512 state after the PK.seed block (64-bit patterns).")
    emit(f"task kk_slh_h512_{n}(st: List<int>, sb: int, adrs: List<int>, inp: List<int>, io: int, out: List<int>, oo: int) -> void {{")
    for k in range(8):
        emit(f"    pilot s{k} = st[sb + {k}]")
    adrs_locals(emit)
    for t in range(mw):
        emit(f"    pilot m{t} = {be_word('inp', f'io + {8 * t}', 8)}")
    emit("    pilot mut w0 = (layer << 56) | (tr2 << 24) | (tr3 >> 8)")
    emit("    pilot mut w1 = ((tr3 & 255) << 56) | (ty << 48) | (ad5 << 16) | (ad6 >> 16)")
    emit(f"    pilot mut w2 = ((ad6 & 0xFFFF) << 48) | (ad7 << 16) | {shr64('m0', 48)}")
    for t in range(1, mw):
        emit(f"    pilot mut w{2 + t} = (m{t - 1} << 16) | {shr64(f'm{t}', 48)}")
    emit(f"    pilot mut w{2 + mw} = (m{mw - 1} << 16) | 0x8000")
    for k in range(3 + mw, 15):
        emit(f"    pilot mut w{k} = 0")
    emit(f"    pilot mut w15 = {(128 + 22 + 2 * n) * 8}")
    names = list("abcdefgh")
    for x in names + ["t1", "t2", "x0", "x1"]:
        emit(f"    pilot mut {x} = 0")
    for nm, sv in zip(names, [f"s{k}" for k in range(8)]):
        emit(f"    {nm} = {sv}")
    ind = "    "
    v = names[:]
    for t in range(80):
        a, b, c, d_, e, f, g, h = v
        w = f"w{t % 16}"
        if t >= 16:
            w2, w7, w15 = f"w{(t - 2) % 16}", f"w{(t - 7) % 16}", f"w{(t - 15) % 16}"
            emit(f"{ind}x1 = {r64(w2, 19)} ^ {r64(w2, 61)} ^ {shr64(w2, 6)}")
            emit(f"{ind}x0 = {r64(w15, 1)} ^ {r64(w15, 8)} ^ {shr64(w15, 7)}")
            emit(f"{ind}{w} = {wsum(['x1', w7, 'x0', w])}")
        emit(f"{ind}x1 = {r64(e, 14)} ^ {r64(e, 18)} ^ {r64(e, 41)}")
        emit(f"{ind}x0 = ({e} & {f}) ^ (~{e} & {g})")
        emit(f"{ind}t1 = {wsum([h, 'x1', 'x0', u64_literal(K512[t]), w])}")
        emit(f"{ind}x0 = {r64(a, 28)} ^ {r64(a, 34)} ^ {r64(a, 39)}")
        emit(f"{ind}x1 = ({a} & {b}) ^ ({a} & {c}) ^ ({b} & {c})")
        emit(f"{ind}t2 = {wsum(['x0', 'x1'])}")
        emit(f"{ind}{h} = {wsum(['t1', 't2'])}")
        emit(f"{ind}{d_} = {wsum([d_, 't1'])}")
        v = [h, a, b, c, d_, e, f, g]
    for t in range(nw):
        emit(f"    pilot r{t} = s{t}.wrapping_add({v[t]})")
        for q in range(8):
            sh = 56 - 8 * q
            emit(f"    out[oo + {8 * t + q}] = {shr64(f'r{t}', sh)} & 255" if sh else f"    out[oo + {8 * t + q}] = r{t} & 255")
    emit("}")


def hshake(emit, n):
    """H for SHAKE sets: SHAKE256(PK.seed || ADRS || M1 || M2, 8n), input
    3n + 32 <= 128 bytes, one permutation."""
    nl = n // 8
    emit(f"-- H for n = {n} (SLH-DSA-SHAKE-{n * 8}s/f): one Keccak-f[1600] on")
    emit(f"-- inp[io .. io + {2 * n}) under ADRS, into out[oo .. oo + {n}). PK.seed is")
    emit("-- st[pb .. pb + n).")
    emit(f"task kk_slh_hshake_{n}(st: List<int>, pb: int, adrs: List<int>, inp: List<int>, io: int, out: List<int>, oo: int) -> void {{")
    def lane_from(src, base):
        return " | ".join(f"({src}[{base} + {q}] << {8 * q})" if q else f"{src}[{base}]" for q in range(8))
    feed = {}
    for t in range(nl):
        feed[t] = lane_from('st', f'pb + {8 * t}')
    for t in range(4):
        feed[nl + t] = f"{bswap32(f'adrs[{2 * t}]')} | ({bswap32(f'adrs[{2 * t + 1}]')} << 32)"
    for t in range(2 * nl):
        feed[nl + 4 + t] = lane_from('inp', f'io + {8 * t}')
    pad = (3 * n + 32) // 8
    assert pad <= 16
    feed[pad] = "31"
    feed[16] = "31 | (128 << 56)" if pad == 16 else "(128 << 56)"
    for k in range(25):
        x, y = k % 5, k // 5
        emit(f"    pilot mut {lane(x, y)} = {feed.get(k, '0')}")
    emit_rounds(emit, rho_offsets(), "    ")
    for t in range(nl):
        ln = lane(t % 5, t // 5)
        for q in range(8):
            emit(f"    out[oo + {8 * t + q}] = ({ln} >> {8 * q}) & 255" if q else f"    out[oo + {8 * t}] = {ln} & 255")
    emit("}")


def bswap32(x):
    return (f"((({x} & 255) << 24) | ((({x} >> 8) & 255) << 16) | "
            f"((({x} >> 16) & 255) << 8) | (({x} >> 24) & 255))")


def fshake(emit, n):
    nl = n // 8
    emit(f"-- F for n = {n} (SLH-DSA-SHAKE-{n * 8}s/f): s chain steps from hash address i")
    emit("-- (chain = true) or one F under ADRS as given (chain = false, s = 1), on")
    emit(f"-- inp[io .. io + {n}) into out[oo .. oo + {n}) (the same range is fine).")
    emit("-- PK.seed is st[pb .. pb + n). i and s are public; nothing branches on data.")
    emit(f"task kk_slh_fshake_{n}(st: List<int>, pb: int, adrs: List<int>, inp: List<int>, io: int, out: List<int>, oo: int, i: int, s: int, chain: bool) -> void {{")
    def lane_from(src, base):
        return " | ".join(f"({src}[{base} + {q}] << {8 * q})" if q else f"{src}[{base}]" for q in range(8))
    for t in range(nl):
        emit(f"    pilot p{t} = {lane_from('st', f'pb + {8 * t}')}")
    for t in range(3):
        emit(f"    pilot q{t} = {bswap32(f'adrs[{2 * t}]')} | ({bswap32(f'adrs[{2 * t + 1}]')} << 32)")
    emit(f"    pilot q3lo = {bswap32('adrs[6]')}")
    emit("    pilot mut hv = adrs[7]")
    for t in range(nl):
        emit(f"    pilot mut m{t} = {lane_from('inp', f'io + {8 * t}')}")
    # Lane assignment of the input block.
    feed = {}
    for t in range(nl):
        feed[t] = f"p{t}"
    for t in range(3):
        feed[nl + t] = f"q{t}"
    feed[nl + 3] = f"q3lo | ({bswap32('hv')} << 32)"
    for t in range(nl):
        feed[nl + 4 + t] = f"m{t}"
    pad = (2 * n + 32) // 8
    feed[pad] = "31"
    assert pad < 16
    feed[16] = "(128 << 56)"
    for y in range(5):
        for x in range(5):
            emit(f"    pilot mut {lane(x, y)} = 0")
    emit("    pilot mut j = i")
    emit("    repeat while j < i + s {")
    ind = "        "
    emit(f"{ind}if chain {{ hv = j }}")
    for k in range(25):
        x, y = k % 5, k // 5
        emit(f"{ind}{lane(x, y)} = {feed.get(k, '0')}")
    emit_rounds(emit, rho_offsets(), ind)
    emit(f"{ind}-- The first {nl} lanes are the next M1.")
    for t in range(nl):
        emit(f"{ind}m{t} = {lane(t % 5, t // 5)}")
    emit(f"{ind}j += 1")
    emit("    }")
    emit("    if chain and s > 0 { adrs[7] = i + s - 1 }")
    for t in range(nl):
        for q in range(8):
            emit(f"    out[oo + {8 * t + q}] = (m{t} >> {8 * q}) & 255" if q else f"    out[oo + {8 * t}] = m{t} & 255")
    emit("}")


def generate():
    out = []
    emit = out.append
    emit("-- GENERATED by tools/gen_slh.py from FIPS 205 §11.2 and FIPS 180-4. Do not edit.")
    emit("-- ===================================================================")
    emit("-- kekkai::slhchain: SLH-DSA F and WOTS+ chains in locals")
    emit("-- ===================================================================")
    emit("-- See tools/gen_slh.py for the block layouts. Only bitwise operations,")
    emit("-- shifts and sums that can't overflow: no branch, index or trap depends")
    emit("-- on data.")
    emit("-- ===================================================================")
    emit("")
    emit("-- Keccak round constants as 7-bit codes (tools/gen_keccak.py, iota).")
    for g, w in enumerate(iota_words()):
        emit(f"pilot KK_IOTA_{8 * g} = 0x{w:014X}")
    for n in (16, 24, 32):
        emit("")
        f256(emit, n)
    for n in (16, 24, 32):
        emit("")
        fshake(emit, n)
    emit("")
    h256(emit, 16)
    for n in (24, 32):
        emit("")
        h512(emit, n)
    for n in (16, 24, 32):
        emit("")
        hshake(emit, n)
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) not in (1, 3) or (len(sys.argv) == 3 and sys.argv[1] != "--check"):
        sys.exit("usage: tools/gen_slh.py [--check FILE]")
    text = generate()
    if len(sys.argv) == 3:
        with open(sys.argv[2], encoding="utf-8") as f:
            if f.read() != text:
                sys.exit(f"{sys.argv[2]} is not what tools/gen_slh.py generates")
        return
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
