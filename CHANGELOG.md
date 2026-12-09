# Changelog

## 0.0.1

First cut. Experimental: not reviewed, not validated, not for real secrets.

- `core`: 64-bit helpers for V3.5's signed, trapping integers (`kk_lsr`,
  `kk_rotl`, `kk_u64`), constant-time masks, select and compare, wiping
  through `std::crypto::crypto_wipe`, hex.
- `random`: `kk_random_fill`, OS randomness that fails closed.
- `keccak` / `hash`: SHA3-224/256/384/512 and SHAKE128/256 (FIPS 202),
  one-shot and incremental.
- `mlkem`: ML-KEM-512/768/1024 (FIPS 203) keygen, encaps, decaps with
  implicit rejection, and the §7 input checks.
- Qualification gate (`qual/run_qual.py`): capability, overflow and bounds
  traps, entropy fail-closed, branch-free shape of the secret-handling
  helpers with a canary, on LLVM and C at `-O0/-O2/-O3`.
- Pinned NIST ACVP vectors and differential runs against hashlib,
  PyCryptodome, kyber-py and pyca/cryptography.
- Needs a FREAK compiler with runtime API 10 (`crypto_wipe`).
