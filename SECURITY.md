# Kekkai security policy

Kekkai (結界, "protective barrier") is a FREAK-native cryptography library.
It is **experimental**. No part of it is a production cryptographic provider
yet, and nothing here has had an independent audit. Use Mbed TLS (`std::tls`)
and the runtime's `std::crypto` for anything that matters until a Kekkai
capability is promoted (see "Promotion" below).

## Reporting a vulnerability

Please don't open a public issue for a security bug.

- Use GitHub's private vulnerability reporting on this repository
  (Security tab, "Report a vulnerability"), or
- mail the maintainer listed on the FREAK-lang-dev organization profile.

Include the Kekkai commit, the FREAK compiler version (`freak version`), the
backend (`--llvm` or `--c`), the optimization level and the target, plus a
reproducer if you have one. We aim to acknowledge within 72 hours and to agree
a disclosure date with you; 90 days is the default ceiling.

A wrong answer from a known-answer test, a crash on malformed input, a
secret-dependent branch or memory access, a secret left in memory after its
owner said it was destroyed, and a silent fallback to a weaker mode are all
security bugs here.

## Supported versions

Only the latest commit on `main` gets fixes while Kekkai is below 1.0.

## Doctrine

These hold for every change, whatever the deadline:

1. Correctness before performance.
2. Security before dependency elimination.
3. No silent weakening of a security guarantee.
4. No experimental implementation enabled by default in production.
5. Every supported compiler backend qualifies on its own
   ([docs/qualification.md](docs/qualification.md)).
6. No claim of certification (FIPS 140-3, CAVP, anything else) without the
   formal validation behind it. Passing NIST's published vectors is evidence
   of conformance, not validation.
7. No release deadline overrides a security acceptance gate.

## How Kekkai handles secrets

- **Randomness fails closed.** Kekkai takes entropy only from the operating
  system through `std::random`; if the OS refuses, the program stops. There is
  no fallback generator. Deterministic randomness exists only behind
  explicitly named test entry points (`*_derand` / `*_from_seed`), which take
  the seed as an argument and are never called by the randomized API.
- **Secrets are destroyed explicitly.** Secret `ByteBuffer`s are created at
  full size up front and wiped with `std::crypto::crypto_wipe` (stores the
  compiler can't remove). Secret `List<int>` scratch is overwritten through
  `kk_wipe_list` before it is dropped; that is best effort, see
  [docs/audit/v35-integers-and-bytebuffers.md](docs/audit/v35-integers-and-bytebuffers.md).
- **No secret-dependent branches, indexes or divisions** in code marked
  constant-time. Comparisons and selections on secrets go through
  `kekkai::core`'s `kk_ct_*` helpers. Division and `%` are never applied to
  secret values (KyberSlash-class timing).
- **Inputs are validated** before use, with the checks the governing standard
  requires (for ML-KEM: FIPS 203 §7.2 and §7.3), and malformed input fails
  closed.

## Promotion

A Kekkai capability becomes a production provider only when it meets every
requirement in §10 of the implementation plan: complete standardized profile,
conformance and interoperability evidence, side-channel assessment, an
independent audit with no open critical/high findings, a qualified
compiler/hardware matrix, and tested rollback. Until then each capability is
marked experimental in the README and the provider interface refuses to select
it implicitly.
