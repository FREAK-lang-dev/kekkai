# Kekkai signature format, version 1

Slice 5 of the implementation plan asks for "algorithm identifiers and
versioned signature formats", and for classical signatures never to be
silently reinterpreted as post-quantum ones. `kekkai::sigfmt` is that
format. Its users are the plan's consumers of signatures: Hangar package
signing, release signatures, artifact authentication.

The raw interfaces (`kk_ed25519_*`, `kk_ecdsa_*`, `kk_mldsa_*`,
`kk_slhdsa_*`) stay as they are, for protocols that define their own
encodings (TLS, X.509). New uses that store or send keys and signatures
should use this format.

## Rules

1. Every public key, secret key and signature carries its algorithm
   identifier and the format version.
2. A signature verifies only under a public key of the same identifier.
   Nothing is converted: a signature is never checked as another
   algorithm's, even when the sizes match.
3. The identifier and version are also inside what is signed, so a
   relabelled envelope fails the signature check, not only the label check.
4. Anything not exactly right is refused: unknown version or identifier,
   wrong magic, a non-zero reserved byte, a length other than the
   algorithm's. Readers don't guess.
5. Identifiers are never reused. A retired algorithm keeps its number.
6. Which algorithms to accept is the caller's policy:
   `kk_sig_verify_as(alg, ...)` pins one, `kk_sig_post_quantum(alg)` says
   whether an identifier is ML-DSA or SLH-DSA.

## Envelopes

All three kinds have the same 8-byte header, then the algorithm's raw
bytes:

| offset | size | value |
|---|---|---|
| 0 | 4 | magic: `KKPK` public key, `KKSK` secret key, `KKSG` signature (ASCII) |
| 4 | 1 | format version: 1 |
| 5 | 1 | reserved: 0 (anything else is refused in version 1) |
| 6 | 2 | algorithm identifier, big endian |
| 8 | fixed per algorithm | raw key or signature |

Raw contents:

| algorithm | public key | secret key | signature |
|---|---|---|---|
| Ed25519 | 32 bytes, RFC 8032 §5.1.5 | 32-byte seed | 64 bytes, R \|\| S |
| ECDSA | SEC 1 uncompressed point 04 X Y (65 / 97 bytes), validated when wrapped | big-endian scalar (32 / 48) | r \|\| s, each 32 / 48 bytes big endian |
| ML-DSA | FIPS 204 pkEncode | FIPS 204 skEncode | FIPS 204 sigEncode |
| SLH-DSA | FIPS 205 PK.seed \|\| PK.root | FIPS 205 SK.seed \|\| SK.prf \|\| PK.seed \|\| PK.root | FIPS 205 signature |

ECDSA keys and signatures are fixed-length on purpose: no DER, no
compressed points, so every algorithm has exactly one length per field.

## Algorithm identifiers

| id | name | OID (X.509) | public | secret | signature | post-quantum |
|---|---|---|---|---|---|---|
| 0x0101 | Ed25519 | 1.3.101.112 | 32 | 32 | 64 | no |
| 0x0201 | ECDSA-P256-SHA256 | 1.2.840.10045.4.3.2 | 65 | 32 | 64 | no |
| 0x0202 | ECDSA-P384-SHA384 | 1.2.840.10045.4.3.3 | 97 | 48 | 96 | no |
| 0x0301 | ML-DSA-44 | 2.16.840.1.101.3.4.3.17 | 1312 | 2560 | 2420 | yes |
| 0x0302 | ML-DSA-65 | 2.16.840.1.101.3.4.3.18 | 1952 | 4032 | 3309 | yes |
| 0x0303 | ML-DSA-87 | 2.16.840.1.101.3.4.3.19 | 2592 | 4896 | 4627 | yes |
| 0x0401 | SLH-DSA-SHA2-128s | 2.16.840.1.101.3.4.3.20 | 32 | 64 | 7856 | yes |
| 0x0402 | SLH-DSA-SHAKE-128s | 2.16.840.1.101.3.4.3.26 | 32 | 64 | 7856 | yes |
| 0x0403 | SLH-DSA-SHA2-128f | 2.16.840.1.101.3.4.3.21 | 32 | 64 | 17088 | yes |
| 0x0404 | SLH-DSA-SHAKE-128f | 2.16.840.1.101.3.4.3.27 | 32 | 64 | 17088 | yes |
| 0x0405 | SLH-DSA-SHA2-192s | 2.16.840.1.101.3.4.3.22 | 48 | 96 | 16224 | yes |
| 0x0406 | SLH-DSA-SHAKE-192s | 2.16.840.1.101.3.4.3.28 | 48 | 96 | 16224 | yes |
| 0x0407 | SLH-DSA-SHA2-192f | 2.16.840.1.101.3.4.3.23 | 48 | 96 | 35664 | yes |
| 0x0408 | SLH-DSA-SHAKE-192f | 2.16.840.1.101.3.4.3.29 | 48 | 96 | 35664 | yes |
| 0x0409 | SLH-DSA-SHA2-256s | 2.16.840.1.101.3.4.3.24 | 64 | 128 | 29792 | yes |
| 0x040A | SLH-DSA-SHAKE-256s | 2.16.840.1.101.3.4.3.30 | 64 | 128 | 29792 | yes |
| 0x040B | SLH-DSA-SHA2-256f | 2.16.840.1.101.3.4.3.25 | 64 | 128 | 49856 | yes |
| 0x040C | SLH-DSA-SHAKE-256f | 2.16.840.1.101.3.4.3.31 | 64 | 128 | 49856 | yes |

Sizes are the raw sizes; an envelope is 8 bytes more. The high byte is the
family (1 EdDSA, 2 ECDSA, 3 ML-DSA, 4 SLH-DSA); the SLH-DSA low byte is
Kekkai's parameter-set number. The OIDs are those X.509 uses (RFC 8410
§3, RFC 5758 §3.2, NIST's sigAlgs arc as reproduced in RFC 9881 and
RFC 9909); for ECDSA it is the signature algorithm, not the key's. They
are there for Slice 6 (certificates), not part of the envelope.
HashML-DSA and HashSLH-DSA have no identifier in version 1: the format
signs the message itself.

## What is signed

The algorithm never signs the caller's message alone, but

```
M* = "kekkai/sig" | 0x00 | version (1 byte) | identifier (2 bytes, big endian)
     | len(ctx) (1 byte) | ctx | msg
```

where `ctx` is a caller's context of 0 to 255 bytes (say
`"hangar package v1"`) that keeps one use of a key apart from another.
Ed25519 signs M* as RFC 8032 Ed25519 (pure); ECDSA with SHA-256 (P-256)
or SHA-384 (P-384) and RFC 6979 nonces; ML-DSA and SLH-DSA sign M* with
their pure interface and an empty context of their own.

Because M* starts with the domain string, version and identifier:

- a signature made under one identifier can't verify under another, even
  where the key and signature sizes are equal (Ed25519 and ECDSA-P256
  signatures are both 64 bytes; SHA2 and SHAKE SLH-DSA sets of a size
  are equal everywhere);
- a raw signature over the message itself, made outside this format,
  doesn't verify inside it;
- a later version can change the layout without any version-1 signature
  being read as one of its own.

A key used through this format must not also sign raw, caller-chosen
messages directly: someone who can get a raw signature on a message that
starts with `kekkai/sig` has a version-1 signature.

## Signing randomness

Ed25519 and ECDSA (RFC 6979) are deterministic. ML-DSA and SLH-DSA sign
hedged by default (fresh OS randomness mixed in, FIPS 204 §3.4, FIPS 205
§10.2.1); `kk_sig_sign_deterministic` gives their deterministic variants,
which the known-answer test uses.

## Interface

```
kk_sig_alg_ok(alg) -> bool          kk_sig_post_quantum(alg) -> bool
kk_sig_name(alg) -> word            kk_sig_alg(name) -> int (0: unknown)
kk_sig_oid(alg) -> word
kk_sig_pk_bytes(alg), kk_sig_sk_bytes(alg), kk_sig_sig_bytes(alg)    envelope sizes
kk_sig_public_alg(env), kk_sig_secret_alg(env), kk_sig_signature_alg(env)
                                    the identifier of a well-formed envelope, else 0
kk_sig_keygen(alg, pk_out, sk_out) -> bool
kk_sig_wrap_public(alg, raw, out), kk_sig_wrap_secret(alg, raw, out) -> bool
kk_sig_sign(sk, ctx, msg, sig_out), kk_sig_sign_deterministic(...) -> bool
kk_sig_verify(pk, ctx, msg, sig) -> bool
kk_sig_verify_as(alg, pk, ctx, msg, sig) -> bool
```

Calls answer false and append nothing for a bad argument; outputs may not
alias inputs; a secret-key output must be empty or have room (it never
grows, so no unwiped copy is left behind).

## Building

A program that uses `sigfmt` links every algorithm. With the C backend
at -O2 or -O3, clang needs about 70 s for it on a 4-vCPU machine without
debug info and more than FREAK 0.16.1's fixed 120 s limit with it. Use
the LLVM backend (the default; about 45 s) or, on Linux, add
`--no-clang-debug` to a C build.

## What version 1 does not do

- **No seal on secret keys.** The label of a secret-key envelope is not
  authenticated: an Ed25519 seed relabelled as a P-256 scalar (both 32
  bytes) signs as P-256. Its signatures carry the P-256 identifier and no
  Ed25519 key accepts them. Protect secret-key files as files.
- **No hybrid (composite) signatures.** Two envelopes over the same
  message and context, checked by the caller's policy, are the version-1
  way to require both a classical and a post-quantum signature. A
  composite identifier is a candidate for a later version.
- No key identifiers, timestamps or certificates; those belong to the
  protocol on top (Slice 6 for X.509).
- No pre-hash variants (HashML-DSA, HashSLH-DSA).

## Checks

`tests/sigfmt_test.fk` (in the gate on both backends at -O0/-O2/-O3):

- The identifier table (names, OIDs, sizes) written out from the
  standards, and unknown identifiers refused.
- `vectors/sigfmt-kat.txt`: one key pair, context, message and signature
  per algorithm, built by `qual/ref/sigfmt_kat.py` from this document
  with pyca/cryptography (Ed25519, deterministic ECDSA), dilithium-py
  (ML-DSA, also verified by pyca) and slh-dsa (SLH-DSA), without
  Kekkai. Kekkai verifies each, makes the same signature (the small
  SLH-DSA sets only with `KEKKAI_SIGFMT_ALL=1`) and refuses every
  malformed variant below. `sigfmt_kat.py --check` rebuilds the file
  and compares.
- Malformed envelopes, for every known answer and a fresh key pair per
  algorithm: wrong magic, a public key given as a signature and back,
  versions 0, 2 and 255, a non-zero reserved byte, an unknown identifier,
  one byte short or long, header only, empty, the bare signature, a
  changed bit at either end of the signature, a changed or longer
  message, a changed, missing, added or 256-byte context, broken buffers.
- Relabelling: an Ed25519 signature labelled ECDSA-P256, an SLH-DSA
  SHA2-128f key and signature relabelled together as SHAKE-128f, and a
  raw Ed25519 signature over the message wrapped in an envelope: all
  refused.
