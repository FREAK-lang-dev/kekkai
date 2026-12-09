# Changelog

## 0.0.1

First cut. Experimental: not reviewed, not validated, not for real secrets.

- `core`: 64-bit helpers for V3.5's signed, trapping integers (`kk_lsr`,
  `kk_rotl`, `kk_u64`), constant-time masks, select and compare, wiping
  through `std::crypto::crypto_wipe`, hex.
- `random`: `kk_random_fill`, OS randomness that fails closed.
- `keccak` / `hash`: SHA3-224/256/384/512 and SHAKE128/256 (FIPS 202),
  one-shot and incremental; `kk_sponge_absorb_range` absorbs part of a
  ByteBuffer.
- `mlkem`: ML-KEM-512/768/1024 (FIPS 203) keygen, encaps, decaps with
  implicit rejection, and the §7 input checks.
- Qualification gate (`qual/run_qual.py`): capability, overflow and bounds
  traps, entropy fail-closed, and no conditional branches (overflow-trap
  edges aside) in a fixed list of `core` and ML-KEM arithmetic helpers,
  with a canary, on LLVM and C at `-O0/-O2/-O3`. A helper inlined
  everywhere can't be inspected and makes the check "not testable"; see
  docs/qualification.md for what the check doesn't cover.
- Pinned NIST ACVP vectors and differential runs against hashlib,
  PyCryptodome, kyber-py and pyca/cryptography.
- Performance pass (docs/evidence/2026-12-09-perf.md): SHA3-256 about
  2.9 ms/MiB, ML-KEM-768 keygen/encaps/decaps about 240/250/350 µs on the
  reference machine (LLVM O3), from 36 ms/MiB and 780/880/1,240 µs.
- Needs a FREAK compiler with runtime API 10 (`crypto_wipe`).
