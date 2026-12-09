# Audit: V3.5 integer and ByteBuffer semantics for cryptography

Slice 0 audit (implementation plan §3 and §11). What the FREAK V3.5 compiler
and runtime actually do with the operations Kekkai depends on, how each fact
was established, and what Kekkai does about it.

- **Audited:** Freak-lang `main` at `040a22e` (`freak 0.16.0-dev`, the code
  that becomes 0.16.1), plus Freak-lang PR #468 (`crypto_wipe`).
- **Backends:** V3.5 LLVM (default, in-process IRBuilder) and V3.5 C.
- **Host:** Linux x86-64, clang 18.1.3.
- **Method:** reading `src/compiler/v3/{checker,emit_c,emit_llvm}.fk` and
  `freakc/runtime/freak_runtime.c`, then pinning each fact in an executable
  check: `tests/capability_test.fk` (in-process), `qual/traps/*.fk` (must
  stop the program), `qual/entropy/*.c` (entropy failure) and the ct-shape
  disassembly check, all run by `qual/run_qual.py` on every backend and
  optimization level (see [qualification.md](../qualification.md)).

V4 is not covered here; it gets its own audit when Kekkai qualifies on it.

## Integers

| # | Fact | Evidence | Consequence for Kekkai |
|---|---|---|---|
| I1 | `int` is a 64-bit two's-complement value on both backends. | capability: `~0 == -1`, `1 << 63 == INT_MIN` | Lanes and bit patterns are held in `int`. |
| I2 | `+`, `-`, `*` (and `+=` etc.) are checked: overflow stops the program with `FREAK: integer overflow in …`. Unary minus is `0 - x`, so `-INT_MIN` stops too. | traps `add/sub/mul/neg_overflow` | **No wraparound arithmetic.** Code is written so no secret computation can reach the limits: ML-KEM coefficients stay below 2^34 before reduction; Keccak uses only bitwise operations. Wrapping operations are requested in Freak-lang #464 (needed for SHA-512). |
| I3 | Overflow checks are branches. LLVM: `jo` to a call of `__freak_int_fail`; C at `-O0`: `seto`/`test`/`jne` to the same call. | ct-shape report | A checked operation on secret data has a value-dependent branch whose direction never changes for in-range values (it is only taken on a bug, which ends the program). The ct-shape check accepts these "trap edges" and nothing else in the branch-free helpers. |
| I4 | `&`, `\|`, `^`, `~`, `<<` act on the full 64-bit pattern. `<<` shifts the unsigned pattern, so `1 << 63` is `INT_MIN` without a trap. | capability | Used freely. |
| I5 | Shift counts are taken mod 64 (`x << 64 == x`, `x << -1 == x << 63`). | capability | Kekkai only shifts by constants or public values in 1..63. |
| I6 | `>>` is **arithmetic** (copies the sign bit). There is no logical shift and no rotate. | capability: `-8 >> 1 == -4` | `kk_lsr(x, n) = (x >> n) & ~(-1 << (64 - n))` and `kk_rotl` built on it; pinned against literal expectations. Freak-lang #465. |
| I7 | Precedence follows Rust: `* /` > `+ -` > `<< >>` > `&` > `^` > `\|` > comparisons. | capability | Matches how the standards' pseudocode is usually transliterated; still, Kekkai parenthesizes every mixed expression. |
| I8 | No integer literal above `0x7FFF_FFFF_FFFF_FFFF`. | compiler diagnostic | Constants with bit 63 set are written as two 32-bit halves, `kk_u64(0x80000000, 0x0000808A)`, which keeps the spec's hex visible. Freak-lang #466. |
| I9 | `uint` is not a usable value type in V3.5 (declared Copy, but the checker refuses bindings and operators). `tiny` likewise has no arithmetic. | compiler diagnostics | Bytes are `int` values 0..255. Freak-lang #465. |
| I10 | `/` truncates toward zero, `%` takes the sign of the dividend. Division by zero and `INT_MIN / -1` stop the program. The C backend emits a bare C `/` for literal non-zero divisors, which clang lowers to `idiv` at `-O0` (a multiply only when optimizing). | capability, traps `div_zero/rem_zero/div_min`, `emit_c.fk` `v35_integer_divisor_is_safe` | **Never divide a secret.** `idiv` time depends on its operands (the KyberSlash class of bugs). ML-KEM's Compress uses multiply-and-shift (Barrett) instead of `/ q`. |
| I11 | Conversions: `"3329".to_int()`, `n.to_word()`, `w.byte_at(i)` (byte, not char). | capability | Only used on public data (vector files, hex). |

## Lists

| # | Fact | Evidence | Consequence |
|---|---|---|---|
| L1 | `List<int>` arguments are shared with the callee: writes are visible to the caller. | capability `poke` | Working state (Keccak lanes, polynomials) lives in lists passed by handle. |
| L2 | Out-of-range reads and writes, including negative indexes, stop the program (`Runtime error: array index out of bounds`). | traps `list_*` | Bounds-checked memory access holds. Index checks compare the index (public in all Kekkai code) with the length. |
| L3 | V3.5 shapes can't hold `List` fields. | compiler diagnostic | Incremental hash state is a `List<int>` with documented slots instead of a shape. |
| L4 | There is no guaranteed wipe for list storage. | runtime reading | `kk_wipe_list` overwrites every entry through the runtime's list store, which the compiler can't see into; this is best effort, not a guarantee (Freak-lang #463). Long-lived secrets are kept in ByteBuffers, which can be wiped. |
| L5 | Each `xs[i]` read or write on a named list costs three runtime calls (retain, bounds-checked get/set, release); `for each` costs one call per element. | `objdump` of `xs[i]` in a loop, LLVM `-O3`; callgrind | Element accesses dominate ML-KEM time. Hot code moves whole lanes or packs several values per entry instead of touching one value per access. |

## ByteBuffer

| # | Fact | Evidence | Consequence |
|---|---|---|---|
| B1 | Writes only append (`write_byte` ignores the read position); there is no indexed read or write. | capability | Encoders write sequentially; random access goes through a `List<int>` copy. Freak-lang #467. |
| B2 | Status is sticky: after an error (1 = out of bounds, 2 = invalid argument) later writes and reads do nothing until `clear_status`. `write_byte(256)` is refused. | capability | Every Kekkai entry point checks `status()` on the buffers it is given and refuses a failed one. |
| B3 | `with_capacity(n)` reserves exactly n bytes; the buffer does not grow (no `realloc`) while it holds at most n. | capability | Secret buffers come from `kk_secret_buffer(n)` at their final size. |
| B4 | `clear`, `truncate` and `release` never zero memory; growth by `realloc` frees the old block unzeroed. | runtime reading | Secrets are wiped explicitly (B5) and never grown (B3). Freak-lang #463. |
| B5 | `std::crypto::crypto_wipe(b)` (Freak-lang PR #468) zeroes the whole capacity through a volatile `memset` pointer plus a compiler barrier (`SecureZeroMemory` on Windows) and empties the buffer; it also wipes a buffer in a failed state. | capability; `objdump` of the runtime at `-O3` still shows the indirect call | Kekkai's `kk_wipe_bytes`. Kekkai requires a FREAK whose `std::crypto` has `crypto_wipe` and fails to build on one that doesn't (fails closed). |
| B6 | Using a released buffer stops the program (`invalid or stale ByteBuffer handle`). | trap `released_buffer` | Use-after-release can't leak another buffer's bytes. |
| B7 | `write_int(v)` appends v as 8 bytes, little-endian; `read_int()` reads 8 bytes little-endian at the read position and advances it, and with fewer than 8 bytes left answers 0 and sets status 1. | capability | Keccak lanes (byte order of FIPS 202 §B.1) move with one call each: `kk_sponge_absorb`, `kk_sponge_squeeze_into`, `kk_keccak_absorb_blocks`. |

## Entropy

| # | Fact | Evidence | Consequence |
|---|---|---|---|
| E1 | `std::random` reads `getrandom` (Linux), `arc4random_buf` (Apple), `BCryptGenRandom` (Windows). On Linux it falls back to `/dev/urandom` only when `getrandom` is missing (`ENOSYS`). Any other failure ends the program. | entropy shims `getrandom_eio`, `no_source` | Fail-closed holds on Linux. macOS and Windows aren't injectable with these shims; their paths were reviewed in source only. |
| E2 | The runtime's random fill used a plain `memset` on its stack chunk, which dead-store elimination may remove. | runtime reading | Fixed in Freak-lang PR #468 (same secure wipe). |

## Constant-time shape

The branch-free helpers in `kekkai::core` (`kk_lsr`, `kk_rotl`, `kk_u64`,
`kk_ct_nonzero_mask`, `kk_ct_eq_mask`, `kk_ct_lt_mask`, `kk_ct_select`)
and the mod-q arithmetic in `kekkai::mlkem` (`kk_q_reduce`, `kk_q_add`,
`kk_q_sub`, `kk_q_mul`, `kk_q_div`, `kk_compress`, `kk_decompress`) compile
to straight-line code on LLVM and C at `-O0`, `-O2` and `-O3`, apart from
the trap edges of I3. A trap edge is a conditional jump whose target block
(read to its first control transfer, following up to three unconditional
jumps) calls `__freak_int_fail`, or a `jno` whose fall-through does. The
check is itself checked: `qual/ct/canary.fk` holds a loop over a secret
count, and the gate fails if the classifier ever calls it clean. That is evidence about these binaries on this
compiler, not a proof: a different compiler revision, flag or target must be
re-qualified (plan §6 layer E), and statistical timing tests (layer D) come
later.

## Not covered yet

- Stack and register copies of secrets (any language without compiler
  support has this gap; noted for RAILGUN CHAFF, parked).
- `word` storage of secrets (Kekkai never puts secrets in words).
- V4, Windows and macOS runs of the qualification matrix.
