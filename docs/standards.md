# Governing standards (frozen)

Every algorithm in Kekkai is implemented from the exact document revision
below. The hashes pin the bytes we read; a new revision, errata sheet or
vector set is a deliberate change: update this file, re-run the vectors, and
say so in the changelog.

Frozen on 2026-12-09; Slice 3 rows added 2026-12-12; Slice 4 rows (X25519,
Ed25519) added 2026-12-13; Slice 5 rows (ML-DSA) added 2026-12-19, SLH-DSA
2026-12-20.

## Implemented or in progress

| Algorithm | Document | Revision | PDF SHA-256 |
|---|---|---|---|
| Keccak-f[1600], SHA3-224/256/384/512, SHAKE128/256 | [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202) | August 2015 (final, published 2015-08-04) | `1592607831ff0908cc590632ce371c6c95e94025bb1a0c8ae90a4d0ec1ed025e` |
| ML-DSA-44/65/87, HashML-DSA | [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) | August 13, 2024 (final) | `57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b` |
| SLH-DSA (all 12 parameter sets), HashSLH-DSA | [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) | August 13, 2024 (final) | `8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d` |
| ML-KEM-512/768/1024 | [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) | August 13, 2024 (final) | `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac` |
| SHA-224/256/384/512 | [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4) | August 2015 | `0455b406d89648d20cbde375561e19c245b9815e894164c2670772e3d54deb82` |
| HMAC | [FIPS 198-1](https://doi.org/10.6028/NIST.FIPS.198-1) | July 2008 | `67661ba1407b391c799ff407471de18f36697af51d78a777e817c067ac30da23` |
| PBKDF2 (guidance) | [SP 800-132](https://doi.org/10.6028/NIST.SP.800-132) | December 2010 | `ddeb9007f37f952744f3ce177f1c8cd09f6ad7600786c1713d2bbfc0f2ed6a89` |
| AES-128/192/256 | [FIPS 197](https://doi.org/10.6028/NIST.FIPS.197-upd1) | November 2001, updated May 9, 2023 (editorial) | `62c86eb567f13edb8f71826e985da870b04ef6381634f303cdb16e84d47becd1` |
| GCM | [SP 800-38D](https://doi.org/10.6028/NIST.SP.800-38D) | November 2007 | `d99f3921ccebca049e7522426553aba071dae14ec3d5b6041e8c111a6cb57bba` |
| ECDSA, key pair generation (A.2.2), deterministic ECDSA (A.3.3) | [FIPS 186-5](https://doi.org/10.6028/NIST.FIPS.186-5) | February 3, 2023 (final) | `fbb9c7c2ba442f03c57b63b43c888311903c9d0f29f89b06efdebd9b619140c5` |
| P-256, P-384 domain parameters | [SP 800-186](https://doi.org/10.6028/NIST.SP.800-186) | February 2023 | `53c7cf3340528aaa0a7bbeaef947f2099568192367d4341a7d4abceb55f78432` |
| ECC CDH primitive, public-key validation | [SP 800-56A Rev. 3](https://doi.org/10.6028/NIST.SP.800-56Ar3) | April 2018 | `6b315e3a91012981f9a88ad62c97ea7d4b170a7746e713f34dd29538ee46f403` |
| SEC1 point encoding, ECDSA signature encoding | [SEC 1 v2.0](https://www.secg.org/sec1-v2.pdf) (SECG) | May 21, 2009 | `54687189af3de645756a30a801b596fd14c6566992c13bfd58eede399f324a89` |

PDFs as served by `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.<n>.pdf`
on 2026-12-09 (202, 203) and 2026-12-12 (180-4, 198-1); SP 800-132 from
`https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-132.pdf`
on 2026-12-12. FIPS 186-5, SP 800-186 and SP 800-56A Rev. 3 from
`https://nvlpubs.nist.gov/nistpubs/` and SEC 1 from secg.org on
2026-12-14. FIPS 204 from the same place on 2026-12-19, FIPS 205 on
2026-12-19.

| Algorithm | Document | Text SHA-256 (rfc-editor.org .txt) |
|---|---|---|
| HMAC (original) | [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) | `64d5245a9101929025336e470e3737f118704001249d503c85a86e19fe9fbb01` |
| HMAC-SHA-2 test cases | [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) | `72178527ce93500e730bc8eb182b857e583096d652b64ece0879c52ba1df973b` |
| HKDF | [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) | `7a40eb3835b35fc947eb12a2ed614db079d43b26e50dbc537c31fba16397089c` |
| PBKDF2 | [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) §5.2 | `cf96b02e68216f618ea33b20b49d476edba9d70f2333597ec516629d22971cda` |
| ChaCha20, Poly1305, ChaCha20-Poly1305 | [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) | `25bef70fbf7a07ff45c2fe4cb7c6ce954eac687413d8610603268b4e4415324c` |
| PBKDF2-HMAC-SHA256 vector | [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914) §11 | `df55932f8b6a5d271f36a634d91a25903724e189ba6c120bf7257cd47f10b197` |
| Argon2id | [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) | `855c06f060379e34285e83a217e9069b5c72e161a1e54df9af5cd88dbb231f31` |
| BLAKE2b (inside Argon2) | [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693) | `c943754888364fe29bbd0bb3c71c6658ef392371497eaa4a9d9dde015b0721e5` |
| X25519 | [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) | `279ca0ecc5e92e2962e27b846986aeb74729d9dd34bd4a04a362f80dcb596ad3` |
| Ed25519 | [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) §5.1 | `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3` |
| Deterministic ECDSA nonces, A.2.5/A.2.6 test vectors | [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979) | `456e8f17558fdbd206f968b96fc6f1b4a71ea331ab30ad17f711ab3adaa7d701` |
| RSASSA-PSS, EMSA-PSS, MGF1 | [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017) §8.1.2, §9.1.2, B.2.1 | `1e72dc473d18df3fc5598cdc12795a9f18f36f1aef15abc23a55eb0d58151d11` |

### FIPS 180-4, FIPS 197, FIPS 198-1, SP 800-38D and the RFCs: errata and status (checked 2026-12-12)

- **FIPS 180-4:** NIST decided (2023) to revise it as FIPS 180-5, removing
  SHA-1; the CSRC page (updated 2025-02-03) says drafting hasn't begun.
  Kekkai has no SHA-1. SHA-512/224 and SHA-512/256 are implemented
  (Slice 5, for HashML-DSA).
- **FIPS 198-1:** NIST proposed withdrawing it (Federal Register 2025-11497,
  comments closed 2025-07-23) and moving HMAC into SP 800-224, whose initial
  public draft (2024-06-28) adds truncation guidance. Neither is final; the
  computation doesn't change. Kekkai's verify refuses tags under 112 bits
  (`KK_HMAC_MIN_TAG`), the smallest security strength SP 800-131A Rev. 2
  allows.
- **RFC 5869:** erratum 5161 (editorial, reported, not verified): §2.3
  should say the counter octet is `n mod 256`. No effect: n never passes
  255 (outputs beyond 255 × HashLen are refused).
- **RFC 4231:** erratum 3853 (editorial, held): a missing `=` in §4.4.
  No effect.
- **RFC 2104:** no errata that change HMAC.
- **RFC 8018:** four verified errata, all in the ASN.1 modules or naming
  (5808, 5809, 6156, 8318). None touch §5.2's computation. Kekkai has no
  ASN.1 parameter encoding.
- **RFC 8439** (obsoletes RFC 7539), errata checked 2026-12-12. Verified
  5689 and 7880 fix the pseudocode's final partial block (Poly1305 §2.5.1,
  ChaCha20 §2.4.1): Kekkai processes exactly the message's bytes, and the
  "every length 0..80" prefix test and Wycheproof pin that. 5989, 6025 and
  6257 are clarity or wording fixes. Held 6569 (§2.3: the counter as a
  word, not little-endian bytes) is how Kekkai already treats it: the
  counter is state word 12 (§2.3.2's vector agrees). Rejected 5675 and
  6989 change nothing. Kekkai implements the 96-bit nonce, 32-bit counter
  variant (§2.3) only; no XChaCha20.
- **FIPS 197** (2023 update): editorial and formatting changes; the
  algorithm is unchanged. Kekkai's model is checked
  against Appendix C.1-C.3.
- **SP 800-38D:** NIST decided (2024) to revise it: drop tags shorter than
  96 bits, approve TLS 1.3's IV construction, clarify the IV rules. Two
  pre-draft calls followed (2025-01-06; 2026-06-01, which proposes wGCM for
  256-bit-block Rijndael). No draft yet on 2026-12-12. Kekkai already
  matches the planned direction: 16-byte tags only, 96-bit IVs only, and
  sealers that use the §8.2.1 deterministic construction.
- **RFC 9106:** one verified erratum, 7721 (editorial, §3.2: "raging" for
  "ranging"). No effect.
- **RFC 7693:** no errata found on 2026-12-12.
- **SP 800-132:** NIST decided (2023-05-11) to revise it: add a memory-hard
  password KDF and more PBKDF2 guidance. No draft found on 2026-12-12.
  Kekkai doesn't enforce its parameter floors (16-byte salt, 1000
  iterations) so published vectors still run; the API doc says so.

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
| PBKDF-1.0 | `09d0742e01e1ddfa484eeb1cbae3d2061620ebd6dc85fdabdbb2679713a6269f` |
| SHA2-224-1.0 | `288d0a4dbec49759c63462ca9e4bd82b794e27f50605c8fca7fad0a415649ca9` |
| SHA2-256-1.0 | `a7e0bf4f5c661f1787b343bf3ae1a809b1e62f8fb2c8a627791510d03a570a6c` |
| SHA2-384-1.0 | `b22d80da99444af78feecaaae49493ee6189f1e6675e49db8764fb77bf16e847` |
| SHA2-512-1.0 | `2b514c517a2ef150d240efc52fdb2c4127925f0b4291b5a5b9153515e0ec7478` |
| HMAC-SHA2-224-1.0 | `71e85e571da7d30e8125c719799012991167b04b29d04ffe3a956b69b377ae0a` |
| HMAC-SHA2-256-1.0 | `6823ea87534e3d1317acaebb29110a0535fcc3a6d2621ca5ec6e14563bbbdbd4` |
| HMAC-SHA2-384-1.0 | `47a2937d640dd0bc06770c6f42ccf34b5c66d3ee14de788166e5858992c2ff11` |
| HMAC-SHA2-512-1.0 | `7ec25d51a11b12531c92e8b8e21bc5317546e1ce931e2a670db2573bd5664fbf` |
| ACVP-AES-ECB-1.0 | `a804bbe1b4efbb775ec5a365245739ffaedad50f43d91b07ede26733e0f3b256` |
| ACVP-AES-GCM-1.0 | `0703118c1f751f32cdb8d32b8e54d5f80eb9bbe7bb99b83a6b0221cb40b34f0e` |
| ML-DSA-keyGen-FIPS204 | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` |
| ML-DSA-sigGen-FIPS204 | `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6` |
| ML-DSA-sigVer-FIPS204 | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |
| SLH-DSA-keyGen-FIPS205 | `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592` |
| SLH-DSA-sigGen-FIPS205 | `88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347` |
| SLH-DSA-sigVer-FIPS205 | `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0` |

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
therefore AFT coverage only. The same holds for SHA-2: 1747 byte-oriented
AFT cases (SHA-224 and SHA-384 sets are mostly bit-oriented), MCT and LDT
groups counted and left out. All 3900 HMAC-SHA2 AFT cases are byte
oriented; their tags are often truncated (`macLen`), and the test compares
the prefix.

NIST's KDA-HKDF sets (SP 800-56C) need the fixed-info builder of SP
800-56C, which Kekkai doesn't have, so HKDF uses Project Wycheproof
(`https://github.com/C2SP/wycheproof`, `testvectors_v1`) pinned at commit
`c0cfeee0654850a5f407628a00381e6e685227cd`. Wycheproof also adds HMAC tags
that must be refused:

| File | SHA-256 |
|---|---|
| hkdf_sha256_test.json | `bb2b462a38b251cb52a2aede706d6d4b62b26864f4e80c95497507ddb07c5f1e` |
| hkdf_sha384_test.json | `69ff6ea3657bb9c1b8cdffbbb4e7832353d08fd15c0d9997b03f7a6b180e3678` |
| hkdf_sha512_test.json | `bb9a21f4e86041caf5d7792b030349f8ff289087f195b2fbc0fc0afc39deca6f` |
| hmac_sha224_test.json | `9b3a2470fe5bc8aa2d3e55f19772dc1f88fda897863ed4eaa4d8536c244c320b` |
| hmac_sha256_test.json | `2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f` |
| hmac_sha384_test.json | `28b9776e979dd755d852ca471043ea6cedce8b15f7a28abdf6ea9efd982b43c0` |
| hmac_sha512_test.json | `b6c90477bdb4a6fc8ee3d1f7b2c0b69a8dfffab34718abaa6cabd71cc2ba1207` |
| pbkdf2_hmacsha224_test.json | `e6c835600fe798c5da9ee33cf4f17ca9ceff520d492529b2e190a2c774f2fe9b` |
| pbkdf2_hmacsha256_test.json | `1bf37af2cefe40c829ee9ecebb3505bb6424be8824bc97aa3e1c2076e860d192` |
| pbkdf2_hmacsha384_test.json | `892613e78d38f1b81df77f1321a59a9fbf6d5c5d1c702126b9f709d7fd242483` |
| pbkdf2_hmacsha512_test.json | `6a764a448b7a283478340d58f5dc20455524e8589a935fb0d66fb851e997b1c8` |
| chacha20_poly1305_test.json | `fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d` |
| aes_gcm_test.json | `985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7` |

252 HKDF cases (243 valid, 9 asking for more than 255 × HashLen bytes,
which must be refused), 694 HMAC cases (264 valid, 430 modified tags) and
234 PBKDF2 cases (all valid; RFC 7914 §11 among them) and 325
ChaCha20-Poly1305 cases (256 valid, RFC 7539/8439 §2.8.2 first; 69
invalid: changed tags and ciphertexts, and 11 nonces that aren't 96 bits,
which Kekkai refuses by size). NIST has no ChaCha20-Poly1305 ACVP set. The 50 ACVP PBKDF
cases (one group, HMAC-SHA2-224, up to 10000 iterations) give their
passwords as text; the converter writes their UTF-8 bytes.

AES: all 2138 ACVP AES-ECB AFT cases (both directions; a decrypt case is
also an encryption check); the 6 MCT cases are counted and left out. AES-GCM keeps
the cases Kekkai's API takes, 96-bit IVs and 128-bit tags: 30 ACVP cases
(27 valid, 3 failing decrypts) and 197 Wycheproof cases (116 valid, 81
invalid: changed tags and ciphertexts). The other 30 ACVP
cases (120-bit IVs, 32-bit tags) and 119 Wycheproof cases (other IV sizes)
are counted and reported by the converter.

X25519 and Ed25519 have no NIST ACVP sets Kekkai's API can use (ACVP's
EDDSA sets exist, but the pinned ACVP-Server commit is a Slice 0-3
freeze). Their vectors are the RFCs' own (RFC 7748 §5.2 including the
1,000-iteration test, §6.1; RFC 8032 §7.1 TEST 1-3) and Wycheproof at the
same commit:

| File | SHA-256 |
|---|---|
| x25519_test.json | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` |
| ed25519_test.json | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` |

518 X25519 cases (264 valid, 254 acceptable: twist points, non-canonical
and low-order u; the 31 whose shared secret is all zero must be refused,
the rest must match) and 210 Ed25519 cases (117 valid, 64 invalid, 29
acceptable small- and mixed-order public keys).

Argon2id has no NIST ACVP set, and the pinned Wycheproof commit has no
Argon2 vectors. Its evidence is RFC 9106 §5.3, RFC 7693 Appendix A for
BLAKE2b, known answers from pyca/cryptography, and the `argon2`
differential (pyca and argon2-cffi, the reference C implementation).

ML-DSA: every case of the three ACVP sets at the same ACVP-Server commit.
75 keyGen cases (25 per parameter set, seed to keys), 360 sigGen cases
(90 each through the pure, HashML-DSA, internal and external-mu
interfaces; deterministic and hedged, contexts up to 255 bytes, all twelve
pre-hash functions) and 180 sigVer cases (36 valid, 144 changed
36 each: changed message, z, hint or commitment c-tilde). Wycheproof at the same commit as
above adds 1138 cases:

| File | SHA-256 |
|---|---|
| mldsa_44_sign_seed_test.json | `cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd` |
| mldsa_44_sign_noseed_test.json | `82191a3caf22c00a2c0686ca7e29dbf45b91b6d1c361bdd5687fb228d423d442` |
| mldsa_44_verify_test.json | `f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e` |
| mldsa_65_sign_seed_test.json | `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0` |
| mldsa_65_sign_noseed_test.json | `a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223` |
| mldsa_65_verify_test.json | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` |
| mldsa_87_sign_seed_test.json | `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e` |
| mldsa_87_sign_noseed_test.json | `911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad` |
| mldsa_87_verify_test.json | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` |

507 signing cases (480 valid, deterministic signatures from a seed or an
expanded key, contexts and external mu; 27 invalid: contexts over 255
bytes, private keys of the wrong length or with out-of-range
coefficients, which must be refused) and 631 verification cases (227
valid, 404 invalid: wrong key and signature lengths, z over the norm
bound, malformed hint encodings, changed signatures, contexts over 255
bytes).

SLH-DSA: the three ACVP sets at the same ACVP-Server commit. keyGen whole
(120 cases, 10 per parameter set, seeds to keys). sigGen and sigVer
signatures are 8 to 50 KB each, so `vectors/` keeps a cut:

- sigGen: the first case of each of the 72 groups (every parameter set
  through the pure, HashSLH-DSA and internal interfaces, deterministic
  and hedged), of 624 cases.
- sigVer: per parameter set the first valid case and the first case of
  each of the six rejection reasons (changed message, R, SIG_FORS or
  SIG_HT; signature too short or too long), 84 of 504 cases.

`qual/ref/fetch_vectors.py --slh-full DIR` writes the uncut sets, which
`tests/slhdsa_test.fk` reads with `KEKKAI_SLHDSA_SIGGEN` and
`KEKKAI_SLHDSA_SIGVER`. No Wycheproof SLH-DSA set is used.

SHA-512/224 and SHA-512/256 (FIPS 180-4 §5.3.6, §6.7) have no set at the
pinned ACVP commit that the converter reads; tests/sha2_test.fk checks
them against Python's hashlib (OpenSSL) for empty, short, block-boundary
and multi-block messages.

### FIPS 204 errata ("potential updates" sheet, checked 2026-12-19)

Sheet `fips-204-potential-updates.xlsx` from the CSRC page (last updated
2026-07-31), SHA-256
`5bc93ce63bc647e6d1d456cb2d3a171426c15aca4a7a0e0edd40d08b7a34c793`. NIST
says the entries add no technical requirements:

| Location | Issue | Effect on Kekkai |
|---|---|---|
| §2.5, §7.5 | NTT zeta written as w(zeta^...) | None (text) |
| §6.2, §6.3 | M where M' is meant | None. Kekkai hashes M' (the formatted message) into mu |
| §3.3, footnotes, links | c-tilde order written w1 \|\| mu, Algorithm 7 has mu \|\| w1; bold and links | None. Kekkai follows Algorithm 7 |
| §5 Algorithms 1, 2, 4 | NULL for an RNG failure | None. An OS randomness failure stops the process (`kk_random_fill` never returns), so no output is written |
| §5.3 Algorithm 3 | Return false, not bottom | Kekkai's verify already returns false |
| §6, §7.4 | Wording; UseHint's bound is (q-1)/2gamma2 - 1 | None. w1Encode packs with the real bound |
| Appendix A | Montgomery reduction: input bound exclusive, t is the signed representative mod 2^32 | Kekkai's `kk_dl_mont` is the reference's (signed t, sign-extended) |
| §4 Table 1, App. C Table 3 | Repetitions 4.36/5.14/3.91; minimum signing loop limit 821 | Kekkai stops after kappa passes 2^16, more than 9000 attempts for every parameter set |

### FIPS 205: errata (checked 2026-12-20)

The CSRC page for FIPS 205 lists no errata and no "potential updates"
sheet (the address FIPS 204's sheet uses answers 404 for 205). It names
SP 800-230 (draft) as related, not as a revision.

### RFC 7748 and RFC 8032: errata (checked 2026-12-13, rfc-editor.org errata.json)

- **RFC 7748:** verified 4730 (the v of the base point in §4.1; Kekkai
  uses only u), 5028 and 7095 (editorial), 7625 (the ladder's `swap ^=`
  means XOR; Kekkai's ladder XORs). Held 7096 (Sage code). None change
  X25519's computation.
- **RFC 8032:** verified 5519 and 5968 (S must satisfy 0 <= S < L;
  Kekkai refuses S >= L), 5930 (the reference code's missing `raise` on a
  bad signature length; Kekkai refuses any length but 64), 6348, 6851 and
  8197 (notation and references). Held 5758 (an equivalent square-root
  formula; Kekkai uses the original), 6306 (naming R vs R' in §5.1.7) and
  7031 (adds the "Taming the many EdDSAs" vectors; Wycheproof covers the
  same edge cases). None change Ed25519's computation.
- **Verification policy** (RFC 8032 allows a choice, §5.1.7 step 3):
  Kekkai checks the cofactorless equation [S]B = R + [k]A, refuses
  S >= L, non-canonical A, any R that isn't the canonical encoding of
  [S]B - [k]A, and public keys of small order (8A = identity). Wycheproof
  marks small- and mixed-order keys "acceptable"; the test pins the
  small-order refusals and reports the mixed-order results.

P-256/P-384 and RSA-PSS have NIST ACVP sets, but the pinned ACVP-Server
commit is the Slice 0-3 freeze; their vectors are RFC 6979's own (A.2.5
P-256 and A.2.6 P-384, the SHA-256/384/512 signatures over "sample" and
"test") and Wycheproof at the same commit as above:

| File | SHA-256 |
|---|---|
| ecdh_secp256r1_ecpoint_test.json | `648f16d077caf2400d02331ca51f44744c72c799830c8d0595d0b18b6dd9f886` |
| ecdh_secp384r1_ecpoint_test.json | `ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3` |
| ecdsa_secp256r1_sha256_test.json | `182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332` |
| ecdsa_secp256r1_sha256_p1363_test.json | `c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986` |
| ecdsa_secp256r1_sha512_test.json | `8e940baad7c6172c58c8f354b10366d307be43a3cb82a5880cb46686c3e8f858` |
| ecdsa_secp256r1_sha512_p1363_test.json | `95c41daca2101540641cc13ccab128d67ad665eaf8349896434e1e6a0c5c68fc` |
| ecdsa_secp384r1_sha256_test.json | `660c948e5433279ecdf966e8a1386b69ecec618efc1ff00269e85aa9dc84f0a6` |
| ecdsa_secp384r1_sha384_test.json | `8a5b3ae1760975143414811f13588c24d951d9d8c904195087ba327591dfe9cc` |
| ecdsa_secp384r1_sha384_p1363_test.json | `e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be` |
| ecdsa_secp384r1_sha512_test.json | `f44bae32e419fc75c5b5af751cff4e35145cfbcc24944e378d5f30889d310513` |
| ecdsa_secp384r1_sha512_p1363_test.json | `d994c43b997760ce51c4bbae4a974bf9f9c61db2c4b0e454c3999179de7aae46` |
| rsa_pss_2048_sha256_mgf1_0_test.json | `b22a8d9a2e7e47f681d0ff1d1a55455daaf325d989c64ad005f848bd50b9b4c0` |
| rsa_pss_2048_sha256_mgf1_32_test.json | `7f6efafc160f4816b96cbf1c12188a31051d7e3f001e27505d9edb5f2a0e325c` |
| rsa_pss_2048_sha384_mgf1_48_test.json | `66d464778b0b2f683a1d1a20e94f77e9472b8cc393b45f423fa08a48e677063c` |
| rsa_pss_3072_sha256_mgf1_32_test.json | `cca48433e6d1accb57f65b3396c4f4dd93c776467101c3f0948e74c283fd4749` |
| rsa_pss_4096_sha256_mgf1_32_test.json | `e627cbf5139a01e0a446c4fe15911f6268224fdd3ef4a1eb714b3942b5686410` |
| rsa_pss_4096_sha384_mgf1_48_test.json | `d632649a7630f7c267eda576714ca11cf0ff068d6622f576b8701f923c112577` |
| rsa_pss_4096_sha512_mgf1_32_test.json | `af1e1c1c593edf91be3e9880927231d57f9df082f2d8caec2a61d9874ade101f` |
| rsa_pss_4096_sha512_mgf1_64_test.json | `c93ceaa56a190c9fd4707441c5c6a75839f108202d88aec891697f9623042547` |
| rsa_pss_misc_test.json | `1fac515f67fea8ccbf44ea08fde2de00cd76169f774a54ce2994c9963c31e84f` |

1145 ECDH cases (1101 valid, 2 acceptable compressed keys, 42 invalid:
off-curve, wrong-curve and badly encoded keys), 3748 ECDSA cases over
SHA-256/384/512 in DER and P1363 form, and 1119 RSA-PSS cases (the 96
cases of the misc file that use SHA-1 or SHA-224, as the hash or the MGF1
hash, are counted and left out:
Kekkai's RSA-PSS takes SHA-256/384/512 only).

### FIPS 186-5, SP 800-186, SP 800-56A, RFC 6979 and RFC 8017: errata (checked 2026-12-14)

- **FIPS 186-5** potential-updates sheet
  (`fips186-5-potential-updates.xlsx`, SHA-256
  `306e356009813225152609c6b1361202268f2df834f7f2ec55a8898eb1ddd679`):
  two A.3.3 items (2025-03-19) fix the octet length used for the private
  key and the hash in deterministic ECDSA to 8 * ceil(len(n) / 8) bits.
  For P-256 and P-384, len(n) is a multiple of 8, so nothing changes;
  Kekkai follows RFC 6979, which already uses that length. Two B.10 items
  (RSA provable primes) don't touch verification.
- **SP 800-186** potential-updates sheet (SHA-256
  `2c039523b43b972ac9ba074804a595aff0590df160dfc6ee9ee1b67e3563fb42`):
  one item, the v coordinate of Curve25519's base point (§3.2.2.1).
  Kekkai's X25519 uses only u; the P-256/P-384 parameters are unchanged.
- **SP 800-56A Rev. 3**: NIST's planning note of 2026-01-06 says the
  publication will be updated; no draft yet. Kekkai implements the ECC
  CDH primitive (§5.7.1.2) and full public-key validation (§5.6.2.3.3),
  which no announced change touches so far. Recheck when the draft
  appears.
- **RFC 6979:** verified 3812 (if s comes out 0, pick a new k, as for r).
  Kekkai's signing returns false instead of continuing the loop when r or
  s is 0 (probability about 2^-256 for P-256, never seen in practice), so
  it never outputs a zero component. Held 5963 (editorial, §3.2 step b).
- **RFC 8017:** verified 5111 and 5154 (ASN.1 object identifiers in A.2),
  5235, 5577 and 7405 (editorial); held 5576 (editorial). None change
  EMSA-PSS or RSASSA-PSS verification; Kekkai parses no ASN.1 for RSA (the
  key comes as n and e bytes).

## Referenced, not yet implemented

Named as the authorities for later slices (as listed in the implementation
plan). Their exact revisions, errata and vector sets get pinned, with hashes,
when work on the slice starts; nothing below has been checked yet.

| Slice | Algorithm / protocol | Authority |
|---|---|---|
| 6 | X.509 | RFC 5280, RFC 9525 |
| 7 | TLS 1.3 | RFC 9846 |
| 8 | X25519MLKEM768 | RFC 10024 |
| — | BLAKE3 | BLAKE3 specification (ecosystem hashing only; never a substitute where TLS or PQC standards name another hash) |
