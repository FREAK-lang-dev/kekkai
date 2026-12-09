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

## Checks

| Check | What it shows | Source |
|---|---|---|
| `test:capability` | the integer, list, ByteBuffer and wipe semantics Kekkai relies on, as literal expectations | `tests/capability_test.fk`, [audit](audit/v35-integers-and-bytebuffers.md) |
| `test:sha3` | all 828 byte-oriented NIST ACVP SHA-3/SHAKE cases, boundary literals, incremental = one-shot, refusals | `tests/sha3_test.fk` |
| `test:mlkem` | FIPS 203 Appendix A tables, mod-q reduce/divide on every input below 2^20 and sampled above, all 240 ACVP ML-KEM cases, round trips, implicit rejection, refusals | `tests/mlkem_test.fk` |
| `test:readme` | the README's ML-KEM example compiles and both sides agree | `tests/readme_example.fk` |
| `test:entropy` | the OS randomness path fills and refuses bad sizes | `tests/entropy_test.fk` |
| `trap:*` (11) | overflow on `+ - *` and negation, division and remainder by zero, `INT_MIN / -1`, list index out of bounds (get, set, negative) and use of a released buffer each stop the program before it goes on | `qual/traps/*.fk` |
| `entropy:*` (2) | with the OS generator failing (getrandom EIO; no source at all), the program stops between BEFORE and AFTER: nothing random is handed out | `qual/entropy/*.c` (LD_PRELOAD) |
| `ct-shape:canary` | the shape check still sees a secret-dependent loop (if it doesn't, every shape result is void) | `qual/ct/canary.fk` |
| `ct-shape:kekkai::core`, `::mlkem` | the listed helpers secrets pass through (incl. the packed-polynomial slot helpers) compile to code whose only conditional jumps are overflow-trap edges; a listed helper with no out-of-line body (inlined everywhere) makes the group "not testable", not a pass | `BRANCH_FREE` in `qual/run_qual.py` |

## Differential runs

`qual/ref/differential.py` draws random cases (seed printed; `--seed`
replays a run), gets the expected answers from two independent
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

A disagreement between the references stops the run: it is investigated
against the standard, never settled by majority vote.

## Performance

`qual/bench.py` builds `bench/bench.fk` per configuration, keeps each
operation's best of several runs, and times hashlib, kyber-py and
pyca/cryptography on the same machine for context. The numbers are
evidence of where Kekkai stands, not targets.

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
