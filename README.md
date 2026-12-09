# 結界 Kekkai

FREAK-native cryptography: SHA-3/SHAKE (FIPS 202) and ML-KEM-512/768/1024
(FIPS 203), written in FREAK with no C crypto underneath, on the LLVM and C
backends of FREAK V3.5.

> **Experimental.** Kekkai is conformance-tested against NIST's vectors and
> two independent implementations, and selected `core` and ML-KEM
> arithmetic helpers that secrets pass through are checked for conditional
> branches in their machine code (overflow-trap edges aside; whole hash and
> KEM operations are not), but it is not independently reviewed, not
> side-channel qualified beyond those checks, and not validated (no CMVP).
> Do not protect anything real with it yet. See [SECURITY.md](SECURITY.md).

## What is in it

| Module | What | Standard |
|---|---|---|
| `core` | 64-bit helpers (`kk_lsr`, `kk_rotl`, `kk_u64`), constant-time masks and select, constant-time compare, wiping, hex | |
| `random` | `kk_random_fill`: OS randomness, fails closed | |
| `keccak` | Keccak-f[1600], generated from the spec by `tools/gen_keccak.py` | FIPS 202 §3 |
| `hash` | SHA3-224/256/384/512, SHAKE128/256, one-shot and incremental | FIPS 202 |
| `mlkem` | ML-KEM-512/768/1024 keygen, encaps, decaps, key checks | FIPS 203 |

## Using it

Kekkai needs a FREAK compiler with `std::crypto::crypto_wipe` (Freak-lang
[#468](https://github.com/FREAK-lang-dev/Freak-lang/pull/468), runtime API 10).
It is not on Hangar yet.

```fk
use kekkai::{kk_mlkem_keygen, kk_mlkem_encaps, kk_mlkem_decaps, kk_secret_buffer, kk_wipe_bytes, kk_ct_bytes_equal}

task main() {
    -- Alice: a key pair. dk is secret.
    pilot ek = ByteBuffer::new()
    pilot dk = kk_secret_buffer(2400)
    if not kk_mlkem_keygen(768, ek, dk) {
        say "keygen refused its buffers"
        give back
    }

    -- Bob: a shared key and a ciphertext for Alice.
    pilot bob_key = kk_secret_buffer(32)
    pilot c = ByteBuffer::new()
    if not kk_mlkem_encaps(768, ek, bob_key, c) {
        say "bad key"
        give back
    }

    -- Alice: the same shared key from the ciphertext.
    pilot alice_key = kk_secret_buffer(32)
    kk_mlkem_decaps(768, dk, c, alice_key)
    say kk_ct_bytes_equal(alice_key, bob_key).to_word()

    kk_wipe_bytes(dk)
    kk_wipe_bytes(bob_key)
    kk_wipe_bytes(alice_key)
}
```

Every call answers `false` and appends nothing when an input is malformed
(wrong length, an `ek` failing the FIPS 203 modulus check, a `dk` failing its
hash check), an output buffer has failed, the public and the secret output
are the same buffer, or a secret output that already holds bytes has no room
for the new ones (secret outputs are never grown). OS randomness is
different: if the OS refuses it, `kk_mlkem_keygen` and `kk_mlkem_encaps`
stop the process instead of returning (`kk_random_fill` fails closed).
Decapsulating a well-formed but wrong ciphertext succeeds with the
implicit-rejection key, as FIPS 203 requires.

```fk
use kekkai::{kk_sha3_256, kk_hex}

task main() {
    pilot msg = ByteBuffer::new()
    msg.write_word("abc")
    pilot digest = ByteBuffer::new()
    kk_sha3_256(msg, digest)
    say kk_hex(digest)   -- 3a985da7...
}
```

## Evidence

| Check | Where | Result on the last run |
|---|---|---|
| NIST ACVP SHA-3/SHAKE (828 byte-oriented cases) | `tests/sha3_test.fk` | all pass, LLVM + C, `-O0/-O2/-O3` |
| NIST ACVP ML-KEM keyGen/encap/decap/key checks (240 cases) | `tests/mlkem_test.fk` | all pass, LLVM + C, `-O0/-O2/-O3` |
| FIPS 203 Appendix A tables; mod-q reduce and divide on every input below 2^20, sampled (stride 65537) above | `tests/mlkem_test.fk` | pass |
| Differential vs hashlib + PyCryptodome (3000 cases/run) | `qual/ref/differential.py fips202` | pass |
| Differential vs kyber-py + pyca/cryptography (1200 checks/run) | `qual/ref/differential.py mlkem` | pass |
| Compiler qualification (overflow traps, bounds, entropy fail-closed, conditional branches in selected `core` and ML-KEM arithmetic helpers; overflow-trap edges allowed) | `qual/run_qual.py` | pass |

How the gate works, what each check proves and what it doesn't:
[docs/qualification.md](docs/qualification.md). The FREAK semantics Kekkai
relies on: [docs/audit/v35-integers-and-bytebuffers.md](docs/audit/v35-integers-and-bytebuffers.md).
Pinned standards, errata and vector sources: [docs/standards.md](docs/standards.md).
The latest full record (identity, gate, seeds, timings): [docs/evidence/2026-12-09-perf.md](docs/evidence/2026-12-09-perf.md).

## Running the checks

```sh
freak test                                                 # every [tests] entry, LLVM
python3 -I qual/run_qual.py --freak $(which freak)         # full gate matrix
python3 -I qual/ref/differential.py mlkem --freak $(which freak)
python3 -I qual/bench.py --freak $(which freak)            # performance numbers
```

The differential and bench runners need `pip install pycryptodome kyber-py cryptography`.

## License

MIT. See [LICENSE](LICENSE).
