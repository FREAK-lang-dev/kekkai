# Qualification

Kekkai trusts nothing about the compiler it hasn't checked on the build in
front of it. `qual/run_qual.py` is the gate: it runs every check below for
each backend and optimization level (default LLVM and C at `-O0`, `-O2` and
`-O3`) and writes `qual/out/<stamp>/report.json` and `summary.md`.

```sh
python3 -I qual/run_qual.py --freak /path/to/freak --freak-src /path/to/Freak-lang
python3 -I qual/run_qual.py --freak ... --backends llvm --opts 3 --only mlkem
```

A run passes only when every check passes. "not testable" (a missing tool,
a non-x86-64 machine for the shape check) fails the gate too, unless
`--allow-untestable` is given, and the report says which checks were not
run.

## Identity

Every report starts with what was qualified, so a result is never quoted
for a build it didn't test: Kekkai revision, `freak version`, the compiler
revision (from `--freak-src` or `--compiler-rev`), the runtime API marker,
clang version and target, OS, CPU model and crypto-relevant CPU features
(with a hash of the full flag list), and every `FREAK_*` variable in the
environment. A different compiler revision, runtime API, flag or target
needs a new run.

C builds on Linux pass `--no-clang-debug` (recorded as `c_build_flags`).
FREAK 0.16.1 gives clang a fixed 120 s per program, and debug info about
doubles clang's time on the generated whole-formula code: the
`sigfmt` test, which links every algorithm, needs about 66 s at C -O2
and 72 s at -O3 without it, and more than 120 s with it, on a 4-vCPU
container. Debug info doesn't change the machine code that the checks
look at.

## Checks

| Check | What it shows | Source |
|---|---|---|
| `test:capability` | the integer, list, ByteBuffer and wipe semantics Kekkai relies on, as literal expectations | `tests/capability_test.fk`, [audit](audit/v35-integers-and-bytebuffers.md) |
| `test:sha3` | all 828 byte-oriented NIST ACVP SHA-3/SHAKE cases, boundary literals, incremental = one-shot, refusals | `tests/sha3_test.fk` |
| `test:mlkem` | FIPS 203 Appendix A tables, mod-q reduce/divide on every input below 2^20 and sampled above, all 240 ACVP ML-KEM cases, round trips, implicit rejection, refusals | `tests/mlkem_test.fk` |
| `test:sha2` | all 1747 byte-oriented NIST ACVP SHA-2 cases, padding/block boundary literals, incremental = one-shot for every chunk size around the block, damaged-state and limit refusals | `tests/sha2_test.fk` |
| `test:hmac` | all 3900 NIST ACVP HMAC-SHA2 cases (truncated tags by prefix), RFC 4231, Wycheproof (valid tags verify, all 430 modified tags refused), every single-bit flip of tag, message and key refused, truncation bounds, refusals | `tests/hmac_test.fk` |
| `test:hkdf` | RFC 5869 A.1-A.3 (PRK and OKM), Wycheproof (243 derive, 9 oversize requests refused), shorter outputs are prefixes of the longest, aliasing and no-room refusals | `tests/hkdf_test.fk` |
| `test:pbkdf2` | all 50 ACVP PBKDF and 234 Wycheproof PBKDF2 cases, shorter outputs are prefixes, iteration/length/aliasing/no-room refusals | `tests/pbkdf2_test.fk` |
| `test:aead` | RFC 8439 §2.4.2 and §2.5.2, keystream prefixes for every length 0..80, all 325 Wycheproof ChaCha20-Poly1305 cases (invalid ones refused with no plaintext written), every single-bit change of ciphertext, tag, aad, nonce and key refused, sealer nonces unique/counting/used-up/refused-seal-doesn't-spend, aliasing and no-room refusals | `tests/aead_test.fk` |
| `test:gcm` | FIPS 197 C.1-C.3 and all 2138 ACVP AES-ECB cases through the CTR core, GCM test cases 1-2 and PyCryptodome known answers for AES-192/256, all 30 ACVP and 197 Wycheproof AES-GCM cases with 96-bit nonces (invalid ones refused with no plaintext written), every single-bit change of ciphertext, tag, aad, nonce and key refused, sealer nonces for every key size, key/nonce size, aliasing and no-room refusals | `tests/gcm_test.fk` |
| `test:argon2` | RFC 7693 Appendix A and hashlib BLAKE2b answers (empty, one block, multi-block, 1- to 64-byte digests), RFC 9106 §5.3, pyca Argon2id known answers (smallest parameters, a 100-byte tag over two lanes with secret and ad, 1 MiB), each input and parameter changes the tag, refusals for every bound, short salts, aliasing, failed buffers and no room | `tests/argon2_test.fk` |
| `test:x25519` | RFC 7748 §5.2 vectors, 1 and 1000 iterations, §6.1 Diffie-Hellman, all 518 Wycheproof X25519 cases (the 31 all-zero results refused, every other shared secret equal), short inputs, aliasing, no-room and failed-buffer refusals, key pairs that agree | `tests/x25519_test.fk` |
| `test:ed25519` | RFC 8032 §7.1 TEST 1-3 (keys, signatures, verify), all 210 Wycheproof Ed25519 cases (valid verify, invalid refused, small-order public keys refused, mixed-order keys counted), every one of 512 signature bit flips and 16 message bit flips refused, S + L refused, key pairs sign and verify | `tests/ed25519_test.fk` |
| `test:ecdh` | P-256 1G, 2G, (n - 1)G and P-384 1G public keys, all 1145 Wycheproof ECDH cases on P-256/P-384 (invalid, off-curve and wrong-curve peer keys refused, compressed keys decoded, every other shared secret equal), private keys 0 and n refused, bad sizes, aliasing, no-room and failed-buffer refusals, key pairs that agree | `tests/ecdh_test.fk` |
| `test:ecdsa` | RFC 6979 A.2.5 and A.2.6 (P-256 and P-384 with SHA-256/384/512, 12 signatures equal byte for byte), the RFC's public keys, all 3748 Wycheproof ECDSA cases over SHA-256/384/512 in DER and P1363 (valid verify, every BER, extra-zero, negative, out-of-range and trailing-byte encoding refused), signatures Kekkai makes for the differential keys equal byte for byte, refusals | `tests/ecdsa_test.fk` |
| `test:rsa` | all 1119 Wycheproof RSASSA-PSS cases with SHA-256/384/512 (2048, 3072 and 4096 bits, salts of 0 to 64 bytes, MGF1 hashes; valid verify, invalid refused), a changed byte in every 64th valid signature refused, key-size and exponent refusals | `tests/rsa_test.fk` |
| `test:mldsa` | all 615 NIST ACVP ML-DSA cases (75 keyGen; 360 sigGen through the pure, HashML-DSA with all twelve pre-hashes, internal and external-mu interfaces, deterministic and hedged; 180 sigVer, invalid refused), all 1138 Wycheproof ML-DSA cases (deterministic signatures equal byte for byte; bad contexts, private and public keys, lengths, hints and z refused), the Appendix B zetas recomputed, Decompose and LowBits against their definitions on every input below q for both gamma2, Montgomery and freeze bounds, round trips for every parameter set and interface, refusals | `tests/mldsa_test.fk` |
| `test:slhdsa` | all 120 NIST ACVP SLH-DSA keyGen cases; 72 of the 624 sigGen cases stored (six per set: the first case of each interface, pure, HashSLH-DSA and internal, deterministic and hedged; the stored HashSLH-DSA cases use pre-hashes 2-12, SHA2-384 to SHAKE-256, SHA2-256 only in the round trips). By default 42 are signed: all six on each fast set, only the first on each of the six small sets, which keeps the O0 run under a minute; `KEKKAI_SLHDSA_ALL=1` signs all 72; 84 of the 504 sigVer cases (per set the first valid case and one each of a changed message, R, SIGFORS and SIGHT, a short and a long signature); round trips on the six fast sets (random keys; pure hedged and deterministic, HashSLH-DSA with SHA2-256; the small sets are covered by sigGen), refusals; `KEKKAI_SLHDSA_SIGGEN` / `KEKKAI_SLHDSA_SIGVER` run the full ACVP files instead | `tests/slhdsa_test.fk` |
| `test:sigfmt` | the signature format (docs/signature-format.md): identifier table (names, OIDs, sizes from the standards), unknown identifiers refused; `vectors/sigfmt-kat.txt` (built by `qual/ref/sigfmt_kat.py` from the specification with pyca/cryptography, dilithium-py and slh-dsa, no Kekkai) verified and re-signed byte for byte (the small SLH-DSA sets only with `KEKKAI_SIGFMT_ALL=1`); fresh key pairs for all 18 algorithms; every known answer and fresh signature refused when malformed (magic, version, reserved byte, identifier, length, bare signature, changed bits, message and context) or relabelled to an algorithm of the same size | `tests/sigfmt_test.fk` |
| `test:readme` | the README's ML-KEM and HMAC/HKDF examples compile and give the printed answers | `tests/readme_example.fk` |
| `test:entropy` | the OS randomness path fills and refuses bad sizes | `tests/entropy_test.fk` |
| `trap:*` (11) | overflow on `+ - *` and negation, division and remainder by zero, `INT_MIN / -1`, list index out of bounds (get, set, negative) and use of a released buffer each stop the program before it goes on | `qual/traps/*.fk` |
| `entropy:*` (2) | with the OS generator failing (getrandom EIO; no source at all), the program stops between BEFORE and AFTER: nothing random is handed out | `qual/entropy/*.c` (LD_PRELOAD) |
| `ct-shape:canary` | the shape check still sees a secret-dependent loop (if it doesn't, every shape result is void) | `qual/ct/canary.fk` |
| `ct-shape:kekkai::core`, `::mlkem`, `::aesblock`, `::blake2block`, `::fe25519`, `::p256`, `::p384`, `::mldsa`, `::slhchain` | the listed helpers secrets pass through (incl. the packed-polynomial slot helpers, the AES S-box circuit in `kk_aes_sub_word`, round-key bitslicing, the unrolled GHASH multiply, BLAKE2b and Argon2's G, the GF(2^255 - 19) operations, the Ed25519 point add / double, for P-256/P-384 the GF(p) and GF(n) operations, the inversion chains and the complete point add / double, the ML-DSA reductions mod q, Decompose, LowBits and MakeHint, and SLH-DSA's H for SHA-256 (n = 16) and SHA-512 (n = 24, 32)) compile to code whose only conditional jumps are overflow-trap edges and the C backend's list-handle releases (a null test of the handle itself, a public value: at exit followed only by its release, the epilogue, a bool result or the next handle's exit; mid-function a jump over exactly one release of a call argument); a listed helper with no out-of-line body (inlined everywhere) makes the group "not testable", not a pass | `BRANCH_FREE` in `qual/run_qual.py` |

## Differential runs

`qual/ref/differential.py` draws random cases (seed printed; `--seed`
replays a run, except `rsa`, whose keys and PSS salts come from the OS
generator), gets the expected answers from two independent
implementations that must agree with each other first, and has Kekkai check
every case:

- `fips202`: CPython hashlib (OpenSSL) and PyCryptodome. Message lengths
  cluster around every rate; SHAKE output lengths vary.
- `mlkem`: kyber-py (pure Python, from FIPS 203) and pyca/cryptography
  (OpenSSL / AWS-LC). Per case: keygen from random d, z; encaps with random
  m; decaps of that ciphertext and of a changed one (implicit rejection).
  pyca/cryptography has no ML-KEM-512 and no derandomized encaps, so for
  ML-KEM-512, and for the bytes of `dk`, kyber-py is the only reference; the
  report counts those cases. (The dk bytes are also fixed by the ACVP
  keyGen vectors.)

- `sha2`: SHA-2 and HMAC from CPython hashlib/hmac (OpenSSL) and
  PyCryptodome; HKDF from pyca/cryptography and PyCryptodome (zero-length
  outputs, which pyca refuses, are the empty string by RFC 5869). Message
  lengths cluster around the 64- and 128-byte blocks; keys run past the
  block (hashed first); HKDF lengths include 1, HashLen ± 1 and
  255 × HashLen. PBKDF2 from hashlib.pbkdf2_hmac and PyCryptodome, up
  to 1000 iterations.

- `aead`: ChaCha20-Poly1305 sealed by pyca/cryptography and PyCryptodome;
  Kekkai opens and re-seals each case, and refuses the same case with one
  tag bit changed.

- `gcm`: the same for AES-GCM with random 16-, 24- and 32-byte keys
  (pyca/cryptography and PyCryptodome).

- `ecdh`: P-256 and P-384 key agreement by pyca/cryptography and
  PyCryptodome (both must give the same secret); a fifth of the cases use
  a broken peer key (a changed coordinate, so off the curve), which Kekkai
  must refuse.

- `ecdsa`: each case signs a random message with pyca/cryptography's
  deterministic ECDSA (RFC 6979) and PyCryptodome's `deterministic-rfc6979`
  mode, which must agree byte for byte; Kekkai verifies the DER and P1363
  forms, refuses a changed signature, and makes the same signature itself.

- `rsa`: RSASSA-PSS signatures from pyca/cryptography for 2048-bit keys
  (e = 65537 and e = 3), 3072, 4096 and a 2056-bit modulus,
  checked by PyCryptodome; Kekkai verifies them and refuses changed ones.
  Each case picks one of the five keys, so a run covers many cases over
  a five-key pool. The keys and salts can't be rebuilt from the seed.

- `mldsa`: per case a random seed and level; pyca/cryptography and
  dilithium-py must derive the same keys, which Kekkai must derive too.
  dilithium-py signs deterministically (Kekkai must match byte for byte)
  and pyca signs hedged; each verifies the other's signature, and both
  refuse a one-bit change, as Kekkai must. HashML-DSA signatures
  (SHA-256, SHA-512, SHAKE128) come from dilithium-py and are checked by
  pyca's external-mu verification on a mu built in Python; external-mu
  signatures come from dilithium-py and are verified by pyca.

- `slhdsa`: per case a random parameter set (the six small `s` sets one
  case in six, pure only, as they sign in about a second) and random
  seeds; the pure-Python slh-dsa package must give the same keys as
  Kekkai. The reference signs deterministically through its low-level
  interface on an M' that the runner builds from FIPS 205 Algorithms
  22-23 (pure with a random context; on the fast sets also HashSLH-DSA
  with one of the twelve pre-hashes, and the internal interface), after
  checking that its own pure interface gives the same bytes. Kekkai must
  make the same signatures byte for byte, verify them, and refuse a
  one-bit change of signature or message that the reference refuses.
  Hedged signing is covered by the round trips in `test:slhdsa`. No
  second SLH-DSA implementation is used: pyca/cryptography has none, and
  the ACVP files are the other check.

When Kekkai disagrees in any of the modes that run a test program
(x25519, ed25519, ecdh, ecdsa, rsa), the runner keeps the exact rows in
`qual/out/differential-failures/` and prints the environment variable that
replays them through the test. When the two RSA references disagree with
each other, the run stops before Kekkai and keeps those cases (key, salt
length, message and both signatures) there as JSON. Each kept file gets a
unique name, created exclusively, so runs that fail in the same second
don't overwrite each other.

- `argon2`: random Argon2id parameters against pyca/cryptography; the
  cases without secret or associated data also against argon2-cffi (the
  reference C implementation), whose API can't take them. The report
  counts the pyca-only cases.

A disagreement between the references stops the run: it is investigated
against the standard, never settled by majority vote.

## Performance

`qual/bench.py` builds `bench/bench.fk` per configuration, keeps each
operation's best of several runs, and times hashlib, kyber-py and
pyca/cryptography on the same machine for context. The numbers are
evidence of where Kekkai stands, not targets.

## Side-channel assessment: SHA-2, HMAC, HKDF, PBKDF2, ChaCha20-Poly1305, AES-GCM, Argon2id

What the code does with secret data, read from the source (the plan's
Slice 3 exit item; not a measurement):

- **Compression** (`sha2block`, generated): every round is the same
  sequence of additions, `&`, `|`, `^`, shifts and rotations on locals. The
  round constants are literals in the code, never a table indexed by data;
  there is no data-dependent branch, index or trap (sums are bounded so the
  overflow checks never fire). The only branch is the loop over a public
  block count.
- **Absorbing and padding** branch on lengths and the pending count only;
  the message bytes are moved, never inspected.
- **HMAC** key handling branches on the key's length (public by
  assumption, as in every HMAC implementation); `kk_hmac_verify` compares
  with `kk_ct_bytes_equal`, which reads every byte and has no early exit,
  and checks the tag length (public) first.
- **HKDF** branches on the requested length only; **PBKDF2** on the
  length and the iteration count (both public).
- **Copies:** key pads go straight into the state lanes (no padded-key
  buffer); scratch buffers are `crypto_wipe`d; states are zeroed by
  `kk_sha2_final`, `kk_hmac_final` and the `*_wipe` calls. List storage has
  no wipe guarantee in V3.5 (Freak-lang #463), so zeroing a state is best
  effort.

- **ChaCha20** (`chachablock`, generated) is additions, xors and
  rotations on locals; the keystream position depends on lengths only.
  **Poly1305** uses 26-bit limbs whose products and sums can't overflow,
  and the final `h mod p` is a masked select, not a branch.
  **`kk_chacha20_poly1305_open`** computes the tag over the ciphertext,
  compares with `kk_ct_bytes_equal`, and only then decrypts: a forged
  message costs the same up to the comparison and releases nothing.

- **AES** (`aesblock`, generated from BearSSL's `aes_ct64` layout) keeps
  four blocks bitsliced in eight words; SubBytes is the Boyar-Peralta
  circuit, so there is no S-box table and no data-dependent index, branch
  or arithmetic (only `&`, `|`, `^`, shifts). The key schedule's SubWord
  runs through the same circuit; its branches depend on the word index
  only. The generator runs every circuit on a Python model of V3.5
  integers against a textbook AES before it writes any source. The
  ct-shape gate checks `kk_aes_sub_word` (transposition + S-box) and
  `kk_aes_round_key`; the CTR loop around the same generated rounds
  branches on public lengths only.
- **GHASH** has no table and no data-dependent branch: `kk_ghash_mul` is
  BearSSL's `ghash_ctmul64`, carry-less products built from integer
  `wrapping_mul`s of operands with holes (every fourth bit), so the
  carries land in the holes and are masked off. This is constant-time
  where the 64 x 64-bit multiply is (x86-64, ARMv8; not some older 32-bit
  cores). The ct-shape gate checks it. Round keys and H live in a list
  (no wipe guarantee, Freak-lang #463); during CTR the round keys are
  loaded into locals and zeroed at the end.
  **`kk_aes_gcm_open`** checks the tag in constant time before it decrypts.

- **Argon2id** (`blake2block` generated, `argon2`): BLAKE2b and Argon2's
  G are `wrapping_add`, one `wrapping_mul` (fBlaMka's 32 x 32-bit
  product), xors and `rotate_right` on locals, with no data-dependent
  branch or index; G holds the whole 1024-byte block in locals. The
  ct-shape gate checks `kk_blake2b_compress`, `kk_argon2_g` and
  `kk_argon2_gx`.
  By design (RFC 9106 §3.4.1.3), only the first half of the first pass
  chooses reference blocks independently of the password; after that the
  memory index depends on memory contents, which a cache-timing observer
  can learn from. This is Argon2id's documented trade-off, not a Kekkai
  choice. Memory is a list (no wipe guarantee, Freak-lang #463), zeroed
  at the end.

- **X25519 / Ed25519** (`fe25519` generated, `x25519`, `ed25519`): field
  elements are ref10's ten signed limbs; every operation is straight-line
  multiplies, adds and arithmetic shifts, and the generator's model checks
  that no int64 intermediate can pass 2^63 (largest 2^59), so the V3.5
  overflow trap can't fire on any input. The X25519 ladder runs all 255
  steps with a masked swap; Ed25519 signing uses fixed 4-bit windows (64
  windows, 4 doublings each, every one of the 16 table entries read and
  masked in). Ladder state, table and accumulator live in locals. The
  ct-shape gate checks the field operations and point add / double; the
  ladder and window loops branch on public counters only. Verification
  handles public data and reads table entries at the nibbles (variable
  time on purpose). Secret scalars and intermediates in locals and on the
  stack can't be wiped (the same as ref10); lists that held them are
  zeroed.

- **ML-DSA** (`mldsa`): the reference's arithmetic (Montgomery reduction
  with the signed 32-bit t, reduce32, caddq, multiply-shift Decompose,
  MakeHint in its branch-free form), so secret coefficients meet only
  + - * & | ^ and shifts. The norm checks and the hint count fold masks
  over whole vectors; signing branches once per attempt on the result,
  as FIPS 204 §3.6.3 allows for rejected candidates. Variable time on
  purpose, as in FIPS 204: ExpandA (public rho), the number of SHAKE
  blocks ExpandS draws, SampleInBall's positions (public with the
  signature) and the number of attempts. The NTT passes loop on public
  counters around the gated arithmetic. Lists that held s1, s2, t0, K,
  rho', rho'', y and each candidate's intermediates are zeroed.

- **SLH-DSA** (`slhdsa`, `slhchain` generated): secrets (SK.seed,
  SK.prf, WOTS+ and FORS secret values, chain intermediates) only pass
  through the hash functions, whose compressions and permutations are
  straight-line code on locals. The chain loops run on public counters
  (start and step count come from the message digest, which the
  signature reveals), and FORS and hypertree indices are public in the
  same way. The ct-shape gate checks H, the largest generated
  compressions; F and the chains loop around the same kind of code.
  The context holding SK.seed and SK.prf, and the lists that held
  secret values, are zeroed; values in locals and on the stack can't be.

- **P-256 / P-384** (`p256`, `p384` generated, `ecp`, `ecdh`, `ecdsa`):
  field elements are 28-bit limbs in Montgomery form, always canonical
  (reduction and the final subtract are masked). The generator's model
  checks the tested values, and an interval pass proves that no limb
  + - * of any printed circuit leaves int64 for any input with limbs in
  [0, 2^28) (largest bound 2^61; each result's top limb is masked so every
  operation starts from those ranges): the limb math is `wrapping_*`, with
  no overflow branch to compile or take. Inversion
  and square roots are fixed square-and-multiply chains for the public
  exponents p - 2, n - 2 and (p + 1) / 4. The point formulas are
  Renes-Costello-Batina's complete ones (a = -3), so no input (infinity,
  P = Q, P = -Q) takes another path; the four doublings of each window
  run in Jacobian coordinates (dbl-2001-b, no exception on these curves:
  no point of order 2, Z = 0 stays the identity and comes back as
  (0 : 1 : 0) through a mask). Scalar multiplication runs every 4-bit
  window of the full scalar (4 doublings and one addition each) and
  reads all 16 table entries with masks (`kk_ec_select`, generated
  straight-line); verification runs [u1]G + [u2]Q as one joint loop.
  Private keys
  are range-checked with the generated constant-time reduction; only the
  verdict (refused or not) is branched on. ECDSA nonces come from RFC
  6979's HMAC-DRBG, its candidate check is the same reduction, and s is
  computed with the generated GF(n) operations and inversion. The
  rejection loop in the nonce reveals only how many candidates were
  discarded, which says nothing about the one kept. ECDSA verification,
  ECDH peer-key validation and RSA-PSS work on public data and may take
  data-dependent time. Scratch lists that held secrets are zeroed.

Not covered: the shape check doesn't inspect the SHA-2, ChaCha20, AES-CTR, X25519 ladder or NIST scalar multiplication loop functions (their
loop branch is public, but the check can't tell public branches from
secret ones), and no statistical timing test has run (plan §6 layer D).

## What the gate does not show

- **Timing.** The shape check is about branches in the compiled helpers.
  It says nothing about data-dependent instruction timing, caches, or code
  that inlines a helper into a context with branches. Statistical timing
  tests (plan §6 layer D) come later.
- **Other targets.** Runs so far are Linux x86-64. Windows, macOS, ARM64
  and V4 builds need their own runs.
- **Secret copies the language makes.** Stack spills and register copies
  are out of reach of `crypto_wipe` in any language without compiler help.
- **Review.** Passing the gate is not a review and not a validation.
