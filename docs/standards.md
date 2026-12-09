# Governing standards (frozen)

Every algorithm in Kekkai is implemented from the exact document revision
below. The hashes pin the bytes we read; a new revision, errata sheet or
vector set is a deliberate change: update this file, re-run the vectors, and
say so in the changelog.

Frozen on 2026-12-09.

## Implemented or in progress

| Algorithm | Document | Revision | PDF SHA-256 |
|---|---|---|---|
| Keccak-f[1600], SHA3-224/256/384/512, SHAKE128/256 | [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202) | August 2015 (final, published 2015-08-04) | `1592607831ff0908cc590632ce371c6c95e94025bb1a0c8ae90a4d0ec1ed025e` |
| ML-KEM-512/768/1024 | [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) | August 13, 2024 (final) | `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac` |

PDFs as served by `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.20{2,3}.pdf`
on 2026-12-09.

### FIPS 202 errata and status

- **Errata (CSRC page):** Appendix B, Algorithm 10 step 1 (non-normative):
  the loop bound should read `0 ≤ i < 2m`, not `0 ≤ i < 2m − 1`. Kekkai does
  not implement Appendix B's bit/hex conversion; it works on bytes as §B.1's
  byte convention describes, so this has no effect.
- **Planned update (2025-03-13):** NIST decided to update FIPS 202 (editorial,
  removes SHA-1/TDEA text) and revise SP 800-185 (adds streaming SHAKE
  specifications).
- **SP 800-185 Rev. 1, initial public draft (2026-10-08, comments closed
  2026-12-07):** describes a streaming mode for the Keccak-derived
  functions through three calls, INIT, ABSORB and SQUEEZE, whose results are
  defined by the single-call interface; ABSORB(X1) then ABSORB(X2) equals
  ABSORB(X1 || X2). Kekkai's incremental API has the same shape
  (`kk_shake_init`, `kk_sponge_absorb*`, `kk_shake_squeeze*`), and
  `tests/sha3_test.fk` checks both properties against the one-shot call:
  absorbing in chunks of every size around the rate, and squeezing in
  pieces that continue one stream. Kekkai has no cSHAKE, KMAC, TupleHash or
  ParallelHash yet; when they come, they follow the final revision. Source:
  <https://csrc.nist.gov/pubs/sp/800/185/r1/ipd>.

### FIPS 203 errata ("potential updates" sheet)

Sheet `fips-203-potential-updates.xlsx` from the CSRC page, SHA-256
`edf899c89762449f43d7713883caeefc2e4ae9ae98d5a76b339547db22cb3ac7`. Both
entries are editorial; neither changes a computation:

| Identified | Location | Issue | Effect on Kekkai |
|---|---|---|---|
| 2025-03-31 | Appendix A | The zeta table includes 1 (i = 0) though Algorithms 9/10 use i = 1..127 | None. Kekkai derives the table as `17^BitRev7(i) mod q` for i = 0..127 and checks it against Appendix A, entry 0 included |
| 2025-10-17 | §5.3, Algorithm 15 line 7 | Comment says "from polynomial v", should be "w" | None (comment only) |

The CSRC page also carries a planning note (2025-11-17) that an identified
issue "will be corrected in a future update/revision"; the sheet above is the
detail it points to.

**Legacy Kyber is not ML-KEM.** CRYSTALS-Kyber round-3 test vectors and
implementations differ from FIPS 203 (matrix index order in the draft, the
`H(ek)` input, implicit-rejection derivation, input checks). Kekkai is tested
only against FIPS 203 vectors.

## Conformance vectors

NIST ACVP-Server, `gen-val/json-files`, pinned at commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`
(`https://github.com/usnistgov/ACVP-Server`). `internalProjection.json` of each
set (prompts plus expected answers):

| Set | SHA-256 of internalProjection.json |
|---|---|
| SHA3-224-2.0 | `9ae4b1480d15526b29498d442125dfcfe80d74fe74c1b56fa840b1fae702ae34` |
| SHA3-256-2.0 | `dba4689436c7e440e61dc517210def3e8e09e50c0e9eff29ea66d89bdd0f2c63` |
| SHA3-384-2.0 | `e9eae46bd676dc82e911dcc3af92ef0093e0118615b62ab431086fce47574396` |
| SHA3-512-2.0 | `b0521468a178f7fd362d63319aa69b708885d08f0c71cee99ac70729f5bdf64b` |
| SHAKE-128-FIPS202 | `1cbebb33db1f7e86ca265f89705dfac95cf90e8e0807b378e088af42cd0ae5db` |
| SHAKE-256-FIPS202 | `a9348d17e009cad62a2baa70160353f5bca936a27116f60dd5811f39b91c6991` |
| ML-KEM-keyGen-FIPS203 | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| ML-KEM-encapDecap-FIPS203 | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |

`qual/ref/fetch_vectors.py` downloads exactly these files, refuses any whose
hash differs, and converts them to the line format in `vectors/`. Passing them
is conformance evidence. It is **not** CAVP validation, which only NIST's
program can grant.

The converted SHA-3/SHAKE vectors hold only the byte-oriented AFT
(algorithm functional test) cases. The converter skips, counts and reports
two kinds of case: bit-oriented inputs (SHA-3 messages and SHAKE outputs
whose length isn't a whole number of bytes), which are outside Kekkai's
byte API, and every MCT (Monte Carlo) and LDT (large data) group, byte
oriented or not, which need ACVP's iterated procedures. The 828 cases are
therefore AFT coverage only.

## Referenced, not yet implemented

Named as the authorities for later slices (as listed in the implementation
plan). Their exact revisions, errata and vector sets get pinned, with hashes,
when work on the slice starts; nothing below has been checked yet.

| Slice | Algorithm / protocol | Authority |
|---|---|---|
| 3 | SHA-256, SHA-512 | FIPS 180-4 (August 2015) |
| 3 | HMAC | FIPS 198-1, RFC 2104 |
| 3 | HKDF | RFC 5869 |
| 3 | PBKDF2 | RFC 8018 |
| 3 | Argon2id | RFC 9106 |
| 3 | AES-GCM | FIPS 197 (2023 update), SP 800-38D |
| 3 | ChaCha20-Poly1305 | RFC 8439 |
| 4 | X25519 | RFC 7748 |
| 4 | Ed25519 | RFC 8032 |
| 4 | P-256, P-384, ECDSA | FIPS 186-5, SP 800-186 |
| 4 | RSA-PSS verification | RFC 8017 |
| 5 | ML-DSA | FIPS 204 |
| 5 | SLH-DSA | FIPS 205 |
| 6 | X.509 | RFC 5280, RFC 9525 |
| 7 | TLS 1.3 | RFC 9846 |
| 8 | X25519MLKEM768 | RFC 10024 |
| — | BLAKE3 | BLAKE3 specification (ecosystem hashing only; never a substitute where TLS or PQC standards name another hash) |
