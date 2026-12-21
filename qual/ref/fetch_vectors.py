#!/usr/bin/env python3
"""Fetch the pinned NIST ACVP vector sets and convert them for Kekkai's tests.

Downloads gen-val/json-files/<set>/internalProjection.json from
usnistgov/ACVP-Server at the commit frozen in docs/standards.md, refuses any
file whose SHA-256 differs from the pin, and writes the line formats the
FREAK tests read (FREAK V3.5 has no JSON-to-bytes path that's worth
trusting for this):

  vectors/fips202-acvp.txt   <alg> <out_bytes> <msg_hex or -> <digest_hex>
  vectors/fips180-acvp.txt   <alg> <msg_hex or -> <digest_hex>
  vectors/fips198-acvp.txt   <alg> <key_hex> <msg_hex or -> <mac_hex (may be truncated)>
  vectors/hkdf-wycheproof.txt  <alg> <ikm> <salt> <info> <size> <okm> <1 valid / 0 invalid>
  vectors/hmac-wycheproof.txt  <alg> <key> <msg> <tag> <1 valid / 0 invalid>
  vectors/pbkdf2.txt         <alg> <password> <salt> <iterations> <dk_len> <dk>
                             (ACVP PBKDF and Wycheproof PBKDF2 cases)
  vectors/chacha20poly1305-wycheproof.txt
                             <key> <nonce> <aad> <msg> <ct> <tag> <1 valid / 0 invalid>
                             (empty fields are -)
  vectors/aes-ecb-acvp.txt   <key> <pt> <ct>  (AFT cases of both directions)
  vectors/aes-gcm-acvp.txt, vectors/aes-gcm-wycheproof.txt
                             <key> <nonce> <aad> <pt> <ct> <tag> <1 valid / 0 invalid>
                             (96-bit nonces and 128-bit tags only)
  vectors/fips203-keygen.txt <set> <d> <z> <ek> <dk>
  vectors/fips203-encap.txt  <set> <ek> <m> <c> <k>
  vectors/fips203-decap.txt  <set> <dk> <c> <k>
  vectors/fips203-check.txt  <set> <ek|dk> <key_hex> <1 valid / 0 invalid>
  vectors/x25519-wycheproof.txt
                             <private> <public> <shared> <valid|acceptable|invalid> <flags,>
  vectors/fips204-keygen.txt <44|65|87> <seed> <pk> <sk>
  vectors/fips204-siggen.txt <level> <pure|hash|internal|mu> <ph> <rnd> <sk> <msg|M'|mu> <ctx> <sig>
  vectors/fips204-sigver.txt <level> <pure|hash|internal|mu> <ph> <pk> <msg|M'|mu> <ctx> <sig> <1|0>
                             (ph = HashML-DSA hash OID's last byte, 0 otherwise;
                             deterministic sigGen cases carry rnd = 32 zero bytes)
  vectors/mldsa-wycheproof.txt  see mldsa_wycheproof() below
  vectors/ed25519-wycheproof.txt
                             <public> <msg> <sig> <valid|acceptable|invalid> <flags,>
  vectors/ecdh-wycheproof.txt
                             <curve bits> <private, curve bits / 8 bytes> <public SEC1>
                             <shared> <valid|acceptable|invalid> <flags,>
  vectors/ecdsa-wycheproof.txt
                             <curve bits> <hash bits> <der|p1363> <public 04 X Y> <msg>
                             <sig> <valid|invalid> <flags,>
  vectors/rsa-pss-wycheproof.txt
                             <hash bits> <MGF1 hash bits> <salt bytes> <modulus> <exponent>
                             <msg> <sig> <valid|invalid> <flags,>
                             (empty fields are -)

Bit-oriented cases (message or output not a whole number of bytes) are
outside Kekkai's byte API; they are counted and reported, never silently
dropped. Usage:

    python3 -I qual/ref/fetch_vectors.py            # download + convert
    python3 -I qual/ref/fetch_vectors.py --from DIR # use a local checkout
"""
import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{COMMIT}/gen-val/json-files"
# docs/standards.md: SHA-256 of each set's internalProjection.json.
PINS = {
    "SHA3-224-2.0": "9ae4b1480d15526b29498d442125dfcfe80d74fe74c1b56fa840b1fae702ae34",
    "SHA3-256-2.0": "dba4689436c7e440e61dc517210def3e8e09e50c0e9eff29ea66d89bdd0f2c63",
    "SHA3-384-2.0": "e9eae46bd676dc82e911dcc3af92ef0093e0118615b62ab431086fce47574396",
    "SHA3-512-2.0": "b0521468a178f7fd362d63319aa69b708885d08f0c71cee99ac70729f5bdf64b",
    "SHAKE-128-FIPS202": "1cbebb33db1f7e86ca265f89705dfac95cf90e8e0807b378e088af42cd0ae5db",
    "SHAKE-256-FIPS202": "a9348d17e009cad62a2baa70160353f5bca936a27116f60dd5811f39b91c6991",
    "SHA2-224-1.0": "288d0a4dbec49759c63462ca9e4bd82b794e27f50605c8fca7fad0a415649ca9",
    "SHA2-256-1.0": "a7e0bf4f5c661f1787b343bf3ae1a809b1e62f8fb2c8a627791510d03a570a6c",
    "SHA2-384-1.0": "b22d80da99444af78feecaaae49493ee6189f1e6675e49db8764fb77bf16e847",
    "SHA2-512-1.0": "2b514c517a2ef150d240efc52fdb2c4127925f0b4291b5a5b9153515e0ec7478",
    "HMAC-SHA2-224-1.0": "71e85e571da7d30e8125c719799012991167b04b29d04ffe3a956b69b377ae0a",
    "HMAC-SHA2-256-1.0": "6823ea87534e3d1317acaebb29110a0535fcc3a6d2621ca5ec6e14563bbbdbd4",
    "HMAC-SHA2-384-1.0": "47a2937d640dd0bc06770c6f42ccf34b5c66d3ee14de788166e5858992c2ff11",
    "HMAC-SHA2-512-1.0": "7ec25d51a11b12531c92e8b8e21bc5317546e1ce931e2a670db2573bd5664fbf",
    "ACVP-AES-ECB-1.0": "a804bbe1b4efbb775ec5a365245739ffaedad50f43d91b07ede26733e0f3b256",
    "ACVP-AES-GCM-1.0": "0703118c1f751f32cdb8d32b8e54d5f80eb9bbe7bb99b83a6b0221cb40b34f0e",
    "PBKDF-1.0": "09d0742e01e1ddfa484eeb1cbae3d2061620ebd6dc85fdabdbb2679713a6269f",
    "ML-KEM-keyGen-FIPS203": "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713",
    "ML-KEM-encapDecap-FIPS203": "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055",
    "ML-DSA-keyGen-FIPS204": "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c",
    "ML-DSA-sigGen-FIPS204": "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6",
    "ML-DSA-sigVer-FIPS204": "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a",
    "SLH-DSA-keyGen-FIPS205": "37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592",
    "SLH-DSA-sigGen-FIPS205": "88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347",
    "SLH-DSA-sigVer-FIPS205": "fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0",
}
# SLH-DSA parameter sets by Kekkai's number (src/slhdsa.fk).
SLH_SETS = {f"SLH-DSA-{fam}-{lvl}{sz}": 1 + 4 * i + 2 * j + (fam == "SHAKE")
            for i, lvl in enumerate(("128", "192", "256"))
            for j, sz in enumerate(("s", "f")) for fam in ("SHA2", "SHAKE")}
# Wycheproof (C2SP/wycheproof) for HKDF, whose NIST KDA sets need the SP
# 800-56C fixed-info builder, and for HMAC verification (invalid tags).
WYCHEPROOF_COMMIT = "c0cfeee0654850a5f407628a00381e6e685227cd"
WYCHEPROOF_BASE = f"https://raw.githubusercontent.com/C2SP/wycheproof/{WYCHEPROOF_COMMIT}/testvectors_v1"
WYCHEPROOF_PINS = {
    "hkdf_sha256_test": "bb2b462a38b251cb52a2aede706d6d4b62b26864f4e80c95497507ddb07c5f1e",
    "hkdf_sha384_test": "69ff6ea3657bb9c1b8cdffbbb4e7832353d08fd15c0d9997b03f7a6b180e3678",
    "hkdf_sha512_test": "bb9a21f4e86041caf5d7792b030349f8ff289087f195b2fbc0fc0afc39deca6f",
    "hmac_sha224_test": "9b3a2470fe5bc8aa2d3e55f19772dc1f88fda897863ed4eaa4d8536c244c320b",
    "hmac_sha256_test": "2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f",
    "hmac_sha384_test": "28b9776e979dd755d852ca471043ea6cedce8b15f7a28abdf6ea9efd982b43c0",
    "hmac_sha512_test": "b6c90477bdb4a6fc8ee3d1f7b2c0b69a8dfffab34718abaa6cabd71cc2ba1207",
    "pbkdf2_hmacsha224_test": "e6c835600fe798c5da9ee33cf4f17ca9ceff520d492529b2e190a2c774f2fe9b",
    "pbkdf2_hmacsha256_test": "1bf37af2cefe40c829ee9ecebb3505bb6424be8824bc97aa3e1c2076e860d192",
    "pbkdf2_hmacsha384_test": "892613e78d38f1b81df77f1321a59a9fbf6d5c5d1c702126b9f709d7fd242483",
    "pbkdf2_hmacsha512_test": "6a764a448b7a283478340d58f5dc20455524e8589a935fb0d66fb851e997b1c8",
    "chacha20_poly1305_test": "fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d",
    "aes_gcm_test": "985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7",
}
# Slice 4 curves: kept apart from WYCHEPROOF_PINS because their results
# include "acceptable", which the Slice 3 converter refuses.
WYCHEPROOF_CURVE_PINS = {
    "x25519_test": "35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d",
    "ed25519_test": "ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3",
    "ecdh_secp256r1_ecpoint_test": "648f16d077caf2400d02331ca51f44744c72c799830c8d0595d0b18b6dd9f886",
    "ecdh_secp384r1_ecpoint_test": "ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3",
    "ecdsa_secp256r1_sha256_test": "182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332",
    "ecdsa_secp256r1_sha256_p1363_test": "c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986",
    "ecdsa_secp256r1_sha512_test": "8e940baad7c6172c58c8f354b10366d307be43a3cb82a5880cb46686c3e8f858",
    "ecdsa_secp256r1_sha512_p1363_test": "95c41daca2101540641cc13ccab128d67ad665eaf8349896434e1e6a0c5c68fc",
    "ecdsa_secp384r1_sha256_test": "660c948e5433279ecdf966e8a1386b69ecec618efc1ff00269e85aa9dc84f0a6",
    "ecdsa_secp384r1_sha384_test": "8a5b3ae1760975143414811f13588c24d951d9d8c904195087ba327591dfe9cc",
    "ecdsa_secp384r1_sha384_p1363_test": "e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be",
    "ecdsa_secp384r1_sha512_test": "f44bae32e419fc75c5b5af751cff4e35145cfbcc24944e378d5f30889d310513",
    "ecdsa_secp384r1_sha512_p1363_test": "d994c43b997760ce51c4bbae4a974bf9f9c61db2c4b0e454c3999179de7aae46",
    "rsa_pss_2048_sha256_mgf1_0_test": "b22a8d9a2e7e47f681d0ff1d1a55455daaf325d989c64ad005f848bd50b9b4c0",
    "rsa_pss_2048_sha256_mgf1_32_test": "7f6efafc160f4816b96cbf1c12188a31051d7e3f001e27505d9edb5f2a0e325c",
    "rsa_pss_2048_sha384_mgf1_48_test": "66d464778b0b2f683a1d1a20e94f77e9472b8cc393b45f423fa08a48e677063c",
    "rsa_pss_3072_sha256_mgf1_32_test": "cca48433e6d1accb57f65b3396c4f4dd93c776467101c3f0948e74c283fd4749",
    "rsa_pss_4096_sha256_mgf1_32_test": "e627cbf5139a01e0a446c4fe15911f6268224fdd3ef4a1eb714b3942b5686410",
    "rsa_pss_4096_sha384_mgf1_48_test": "d632649a7630f7c267eda576714ca11cf0ff068d6622f576b8701f923c112577",
    "rsa_pss_4096_sha512_mgf1_32_test": "af1e1c1c593edf91be3e9880927231d57f9df082f2d8caec2a61d9874ade101f",
    "rsa_pss_4096_sha512_mgf1_64_test": "c93ceaa56a190c9fd4707441c5c6a75839f108202d88aec891697f9623042547",
    "rsa_pss_misc_test": "1fac515f67fea8ccbf44ea08fde2de00cd76169f774a54ce2994c9963c31e84f",
}
# Slice 5: ML-DSA. Sign tests without a seed carry the expanded private
# key; the seed sets expand it with keyGen first.
WYCHEPROOF_MLDSA_PINS = {
    "mldsa_44_sign_seed_test": "cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd",
    "mldsa_44_sign_noseed_test": "82191a3caf22c00a2c0686ca7e29dbf45b91b6d1c361bdd5687fb228d423d442",
    "mldsa_44_verify_test": "f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e",
    "mldsa_65_sign_seed_test": "e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0",
    "mldsa_65_sign_noseed_test": "a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223",
    "mldsa_65_verify_test": "1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034",
    "mldsa_87_sign_seed_test": "6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e",
    "mldsa_87_sign_noseed_test": "911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad",
    "mldsa_87_verify_test": "54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14",
}
# HashML-DSA pre-hash functions by the last byte of their OID
# 2.16.840.1.101.3.4.2.x (FIPS 204 §5.4.1), as ACVP names them.
MLDSA_PH = {"SHA2-256": 1, "SHA2-384": 2, "SHA2-512": 3, "SHA2-224": 4, "SHA2-512/224": 5,
            "SHA2-512/256": 6, "SHA3-224": 7, "SHA3-256": 8, "SHA3-384": 9, "SHA3-512": 10,
            "SHAKE-128": 11, "SHAKE-256": 12}
NIST_CURVES = {"secp256r1": 256, "secp384r1": 384}
SHA_BITS = {"SHA-256": 256, "SHA-384": 384, "SHA-512": 512}
HASH_NAMES = {"SHA3-224": "sha3-224", "SHA3-256": "sha3-256", "SHA3-384": "sha3-384",
              "SHA3-512": "sha3-512", "SHAKE-128": "shake128", "SHAKE-256": "shake256"}


def load(name, local):
    if local:
        data = (Path(local) / name / "internalProjection.json").read_bytes()
    else:
        with urllib.request.urlopen(f"{BASE}/{name}/internalProjection.json", timeout=120) as r:
            data = r.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != PINS[name]:
        sys.exit(f"{name}: SHA-256 {digest} does not match the pin {PINS[name]}; refusing it")
    return json.loads(data)


def fips202(local, report):
    lines = []
    for name in [n for n in PINS if n.startswith("SHA3") or n.startswith("SHAKE")]:
        doc = load(name, local)
        alg = HASH_NAMES[doc["algorithm"]]
        kept = skipped = other = 0
        for group in doc["testGroups"]:
            if group["testType"] != "AFT":
                # MCT / LDT need the iterated procedures; see qual/ref/differential.py.
                other += len(group["tests"])
                continue
            for t in group["tests"]:
                bits = int(t["len"])
                out_bits = int(t.get("outLen", 0)) or len(t["md"]) * 4
                if bits % 8 or out_bits % 8:
                    skipped += 1
                    continue
                msg = t["msg"][: bits // 4].lower() or "-"
                md = t["md"][: out_bits // 4].lower()
                lines.append(f"{alg} {out_bits // 8} {msg} {md}")
                kept += 1
        report.append(f"{name}: {kept} AFT byte cases kept, {skipped} bit-oriented skipped, "
                      f"{other} MCT/LDT cases not in this file")
    (ROOT / "vectors" / "fips202-acvp.txt").write_text("\n".join(lines) + "\n", encoding="ascii")


def fips180(local, report):
    lines = []
    for name in [n for n in PINS if n.startswith("SHA2-")]:
        doc = load(name, local)
        alg = doc["algorithm"].replace("SHA2-", "sha")
        kept = skipped = other = 0
        for group in doc["testGroups"]:
            if group["testType"] != "AFT":
                # MCT / LDT need the iterated or multi-GiB procedures; see
                # qual/ref/differential.py.
                other += len(group["tests"])
                continue
            for t in group["tests"]:
                bits = int(t["len"])
                if bits % 8:
                    skipped += 1
                    continue
                msg = t["msg"][: bits // 4].lower() or "-"
                lines.append(f"{alg} {msg} {t['md'].lower()}")
                kept += 1
        report.append(f"{name}: {kept} AFT byte cases kept, {skipped} bit-oriented skipped, "
                      f"{other} MCT/LDT cases not in this file")
    (ROOT / "vectors" / "fips180-acvp.txt").write_text("\n".join(lines) + "\n", encoding="ascii")


def fips198(local, report):
    lines = []
    for name in [n for n in PINS if n.startswith("HMAC-")]:
        doc = load(name, local)
        alg = doc["algorithm"].replace("HMAC-SHA2-", "hmac-sha")
        kept = skipped = 0
        for group in doc["testGroups"]:
            key_bits, msg_bits, mac_bits = group["keyLen"], group["msgLen"], group["macLen"]
            for t in group["tests"]:
                if key_bits % 8 or msg_bits % 8 or mac_bits % 8:
                    skipped += 1
                    continue
                key = t["key"][: key_bits // 4].lower() or "-"
                msg = t["msg"][: msg_bits // 4].lower() or "-"
                lines.append(f"{alg} {key} {msg} {t['mac'][: mac_bits // 4].lower()}")
                kept += 1
        report.append(f"{name}: {kept} AFT byte cases kept, {skipped} bit-oriented skipped")
    (ROOT / "vectors" / "fips198-acvp.txt").write_text("\n".join(lines) + "\n", encoding="ascii")


def load_wycheproof(name, local, pins=None):
    pins = pins or WYCHEPROOF_PINS
    if local:
        data = (Path(local) / f"{name}.json").read_bytes()
    else:
        with urllib.request.urlopen(f"{WYCHEPROOF_BASE}/{name}.json", timeout=120) as r:
            data = r.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != pins[name]:
        sys.exit(f"{name}: SHA-256 {digest} does not match the pin {pins[name]}; refusing it")
    return json.loads(data)


def wycheproof(local, report):
    def f(h):
        return h.lower() or "-"
    hkdf, mac, pbkdf, aead, gcm = [], [], [], [], []
    gcm_other = 0
    for name in WYCHEPROOF_PINS:
        doc = load_wycheproof(name, local)
        alg = name.replace("_test", "").replace("_", "-")
        for g in doc["testGroups"]:
            for t in g["tests"]:
                ok = {"valid": 1, "invalid": 0}[t["result"]]
                if name.startswith("aes_gcm"):
                    # Kekkai's AES-GCM takes 96-bit nonces and 128-bit tags only.
                    if g["ivSize"] != 96 or g["tagSize"] != 128:
                        gcm_other += 1
                        continue
                    gcm.append(f"{f(t['key'])} {f(t['iv'])} {f(t['aad'])} {f(t['msg'])} "
                               f"{f(t['ct'])} {f(t['tag'])} {ok}")
                elif name.startswith("chacha20"):
                    if ok and len(t["iv"]) != 24:
                        sys.exit("a valid ChaCha20-Poly1305 case with a non-96-bit nonce")
                    aead.append(f"{f(t['key'])} {f(t['iv'])} {f(t['aad'])} {f(t['msg'])} "
                                f"{f(t['ct'])} {f(t['tag'])} {ok}")
                elif name.startswith("pbkdf2"):
                    assert ok == 1, name
                    alg = "pbkdf2-sha" + name[len("pbkdf2_hmacsha"):].replace("_test", "")
                    pbkdf.append(f"{alg} {f(t['password'])} {f(t['salt'])} {t['iterationCount']} "
                                 f"{t['dkLen']} {f(t['dk'])}")
                elif name.startswith("hkdf"):
                    hkdf.append(f"{alg} {f(t['ikm'])} {f(t['salt'])} {f(t['info'])} {t['size']} {f(t['okm'])} {ok}")
                else:
                    mac.append(f"{alg} {f(t['key'])} {f(t['msg'])} {f(t['tag'])} {ok}")
    (ROOT / "vectors" / "hkdf-wycheproof.txt").write_text("\n".join(hkdf) + "\n", encoding="ascii")
    (ROOT / "vectors" / "hmac-wycheproof.txt").write_text("\n".join(mac) + "\n", encoding="ascii")
    (ROOT / "vectors" / "chacha20poly1305-wycheproof.txt").write_text("\n".join(aead) + "\n", encoding="ascii")
    (ROOT / "vectors" / "aes-gcm-wycheproof.txt").write_text("\n".join(gcm) + "\n", encoding="ascii")
    report.append(f"Wycheproof: {len(hkdf)} HKDF cases, {len(mac)} HMAC cases, "
                  f"{len(pbkdf)} PBKDF2 cases, {len(aead)} ChaCha20-Poly1305 cases, "
                  f"{len(gcm)} AES-GCM cases ({gcm_other} with other nonce or tag sizes not in the file)")
    return pbkdf


def curves(local, report):
    def f(h):
        return h.lower() or "-"
    x = []
    doc = load_wycheproof("x25519_test", local, WYCHEPROOF_CURVE_PINS)
    for g in doc["testGroups"]:
        assert g["curve"] == "curve25519", g["curve"]
        for t in g["tests"]:
            x.append(f"{f(t['private'])} {f(t['public'])} {f(t['shared'])} {t['result']} "
                     f"{','.join(t['flags']) or '-'}")
    ed = []
    doc = load_wycheproof("ed25519_test", local, WYCHEPROOF_CURVE_PINS)
    for g in doc["testGroups"]:
        pk = g["publicKey"]
        assert pk["curve"] == "edwards25519", pk["curve"]
        for t in g["tests"]:
            ed.append(f"{f(pk['pk'])} {f(t['msg'])} {f(t['sig'])} {t['result']} "
                      f"{','.join(t['flags']) or '-'}")
    ecdh = []
    for name in ("ecdh_secp256r1_ecpoint_test", "ecdh_secp384r1_ecpoint_test"):
        doc = load_wycheproof(name, local, WYCHEPROOF_CURVE_PINS)
        for g in doc["testGroups"]:
            c = NIST_CURVES[g["curve"]]
            assert g["encoding"] == "ecpoint", g["encoding"]
            for t in g["tests"]:
                d = int(t["private"], 16).to_bytes(c // 8, "big").hex()
                ecdh.append(f"{c} {d} {f(t['public'])} {f(t['shared'])} {t['result']} "
                            f"{','.join(t['flags']) or '-'}")
    ecdsa = []
    for name in sorted(n for n in WYCHEPROOF_CURVE_PINS if n.startswith("ecdsa_")):
        doc = load_wycheproof(name, local, WYCHEPROOF_CURVE_PINS)
        form = "p1363" if name.endswith("_p1363_test") else "der"
        for g in doc["testGroups"]:
            pk = g["publicKey"]
            c = NIST_CURVES[pk["curve"]]
            for t in g["tests"]:
                ecdsa.append(f"{c} {SHA_BITS[g['sha']]} {form} {f(pk['uncompressed'])} {f(t['msg'])} "
                             f"{f(t['sig'])} {t['result']} {','.join(t['flags']) or '-'}")
    pss, pss_skipped = [], 0
    for name in sorted(n for n in WYCHEPROOF_CURVE_PINS if n.startswith("rsa_pss_")):
        doc = load_wycheproof(name, local, WYCHEPROOF_CURVE_PINS)
        for g in doc["testGroups"]:
            if g["sha"] not in SHA_BITS or g["mgf"] != "MGF1" or g["mgfSha"] not in SHA_BITS:
                pss_skipped += len(g["tests"])
                continue
            pk = g["publicKey"]
            for t in g["tests"]:
                pss.append(f"{SHA_BITS[g['sha']]} {SHA_BITS[g['mgfSha']]} {g['sLen']} {f(pk['modulus'])} "
                           f"{f(pk['publicExponent'])} {f(t['msg'])} {f(t['sig'])} {t['result']} "
                           f"{','.join(t['flags']) or '-'}")
    (ROOT / "vectors" / "ecdh-wycheproof.txt").write_text("\n".join(ecdh) + "\n", encoding="ascii")
    (ROOT / "vectors" / "ecdsa-wycheproof.txt").write_text("\n".join(ecdsa) + "\n", encoding="ascii")
    (ROOT / "vectors" / "rsa-pss-wycheproof.txt").write_text("\n".join(pss) + "\n", encoding="ascii")
    report.append(f"Wycheproof NIST curves / RSA-PSS: {len(ecdh)} ECDH cases, {len(ecdsa)} ECDSA "
                  f"cases, {len(pss)} RSA-PSS cases ({pss_skipped} with SHA-1/SHA-224 or other "
                  f"MGFs not in the file)")
    (ROOT / "vectors" / "x25519-wycheproof.txt").write_text("\n".join(x) + "\n", encoding="ascii")
    (ROOT / "vectors" / "ed25519-wycheproof.txt").write_text("\n".join(ed) + "\n", encoding="ascii")
    report.append(f"Wycheproof curves: {len(x)} X25519 cases, {len(ed)} Ed25519 cases")


def pbkdf(local, report, wycheproof_rows):
    rows = []
    doc = load("PBKDF-1.0", local)
    for g in doc["testGroups"]:
        alg = g["hmacAlg"].replace("SHA2-", "pbkdf2-sha")
        for t in g["tests"]:
            if t["keyLen"] % 8:
                sys.exit("PBKDF: a bit-oriented key length; teach the converter first")
            # ACVP passwords are text; Kekkai takes bytes (their UTF-8).
            pw = t["password"].encode("utf-8").hex() or "-"
            rows.append(f"{alg} {pw} {t['salt'].lower() or '-'} {t['iterationCount']} "
                        f"{t['keyLen'] // 8} {t['derivedKey'].lower()}")
    report.append(f"PBKDF-1.0: {len(rows)} AFT cases")
    (ROOT / "vectors" / "pbkdf2.txt").write_text("\n".join(rows + wycheproof_rows) + "\n", encoding="ascii")


def aes(local, report):
    """AES-ECB AFT cases (either direction is an encryption check) and
    AES-GCM cases with 96-bit IVs and 128-bit tags."""
    rows, other = [], 0
    for g in load("ACVP-AES-ECB-1.0", local)["testGroups"]:
        if g["testType"] != "AFT":
            # MCT needs the 1000-iteration chains; see qual/ref/differential.py.
            other += len(g["tests"])
            continue
        for t in g["tests"]:
            rows.append(f"{t['key']} {t['pt']} {t['ct']}".lower())
    (ROOT / "vectors" / "aes-ecb-acvp.txt").write_text("\n".join(rows) + "\n", encoding="ascii")
    report.append(f"ACVP-AES-ECB-1.0: {len(rows)} AFT cases, {other} MCT cases not in this file")

    def f(h):
        return h.lower() or "-"
    gcm, other = [], 0
    for g in load("ACVP-AES-GCM-1.0", local)["testGroups"]:
        if g["ivLen"] != 96 or g["tagLen"] != 128 or g["payloadLen"] % 8 or g["aadLen"] % 8:
            other += len(g["tests"])
            continue
        for t in g["tests"]:
            ok = 1 if t["testPassed"] is True else 0
            # Failing decrypt cases carry no plaintext.
            gcm.append(f"{f(t['key'])} {f(t['iv'])} {f(t['aad'])} {f(t.get('pt', ''))} "
                       f"{f(t['ct'])} {f(t['tag'])} {ok}")
    (ROOT / "vectors" / "aes-gcm-acvp.txt").write_text("\n".join(gcm) + "\n", encoding="ascii")
    report.append(f"ACVP-AES-GCM-1.0: {len(gcm)} cases with 96-bit IVs and 128-bit tags, "
                  f"{other} with other sizes not in this file")


def fips203(local, report):
    keygen = [f"{g['parameterSet']} {t['d']} {t['z']} {t['ek']} {t['dk']}".lower().replace("ml-kem-", "")
              for g in load("ML-KEM-keyGen-FIPS203", local)["testGroups"] for t in g["tests"]]
    doc = load("ML-KEM-encapDecap-FIPS203", local)
    encap, decap, check = [], [], []
    for g in doc["testGroups"]:
        ps = g["parameterSet"].replace("ML-KEM-", "")
        for t in g["tests"]:
            fn = g["function"]
            if fn == "encapsulation":
                encap.append(f"{ps} {t['ek']} {t['m']} {t['c']} {t['k']}".lower())
            elif fn == "decapsulation":
                decap.append(f"{ps} {t['dk']} {t['c']} {t['k']}".lower())
            elif fn == "encapsulationKeyCheck":
                check.append(f"{ps} ek {t['ek'].lower()} {1 if t['testPassed'] is True else 0}")
            elif fn == "decapsulationKeyCheck":
                check.append(f"{ps} dk {t['dk'].lower()} {1 if t['testPassed'] is True else 0}")
    for file, rows in (("fips203-keygen.txt", keygen), ("fips203-encap.txt", encap),
                       ("fips203-decap.txt", decap), ("fips203-check.txt", check)):
        (ROOT / "vectors" / file).write_text("\n".join(rows) + "\n", encoding="ascii")
    report.append(f"ML-KEM: {len(keygen)} keyGen, {len(encap)} encapsulation, "
                  f"{len(decap)} decapsulation, {len(check)} key checks")


def fips204(local, report):
    def f(h):
        return h.lower() or "-"
    keygen = [f"{g['parameterSet'][7:]} {f(t['seed'])} {f(t['pk'])} {f(t['sk'])}"
              for g in load("ML-DSA-keyGen-FIPS204", local)["testGroups"] for t in g["tests"]]

    def iface(g):
        if g["signatureInterface"] == "internal":
            return "mu" if g["externalMu"] else "internal"
        return "hash" if g["preHash"] == "preHash" else "pure"

    def ph(g, t):
        return MLDSA_PH[t["hashAlg"]] if iface(g) == "hash" else 0

    def body(g, t):
        return f(t["mu"]) if iface(g) == "mu" else f(t["message"])

    sign, verify = [], []
    for g in load("ML-DSA-sigGen-FIPS204", local)["testGroups"]:
        for t in g["tests"]:
            rnd = "0" * 64 if g["deterministic"] else f(t["rnd"])
            sign.append(f"{g['parameterSet'][7:]} {iface(g)} {ph(g, t)} {rnd} {f(t['sk'])} "
                        f"{body(g, t)} {f(t.get('context', ''))} {f(t['signature'])}")
    for g in load("ML-DSA-sigVer-FIPS204", local)["testGroups"]:
        for t in g["tests"]:
            verify.append(f"{g['parameterSet'][7:]} {iface(g)} {ph(g, t)} {f(t['pk'])} "
                          f"{body(g, t)} {f(t.get('context', ''))} {f(t['signature'])} "
                          f"{1 if t['testPassed'] else 0}")
    for file, rows in (("fips204-keygen.txt", keygen), ("fips204-siggen.txt", sign),
                       ("fips204-sigver.txt", verify)):
        (ROOT / "vectors" / file).write_text("\n".join(rows) + "\n", encoding="ascii")
    report.append(f"ML-DSA: {len(keygen)} keyGen, {len(sign)} sigGen, {len(verify)} sigVer")


def mldsa_wycheproof(local, report):
    """vectors/mldsa-wycheproof.txt, one line per test:
    <level> sign <seed|-> <sk|-> <msg|-> <mu|-> <ctx|-> <rnd|-> <sig|-> <valid|invalid> <flags,>
    <level> verify <pk> <msg|-> <ctx|-> <sig|-> <valid|invalid> <flags,>
    A sign line carries msg (sign it with ctx) or, for the "Internal" cases
    with no msg, mu (sign mu). A missing rnd means deterministic signing."""
    def f(h):
        return h.lower() or "-"
    rows, counts = [], {}
    for name in WYCHEPROOF_MLDSA_PINS:
        doc = load_wycheproof(name, local, WYCHEPROOF_MLDSA_PINS)
        level = name.split("_")[1]
        for g in doc["testGroups"]:
            for t in g["tests"]:
                flags = ",".join(t["flags"]) or "-"
                if "verify" in name:
                    rows.append(f"{level} verify {f(g['publicKey'])} {f(t.get('msg', ''))} "
                                f"{f(t.get('ctx', ''))} {f(t['sig'])} {t['result']} {flags}")
                else:
                    seed = f(g.get("privateSeed", ""))
                    sk = f(g.get("privateKey", ""))
                    msg = t.get("msg")
                    mu = "-" if msg is not None else f(t.get("mu", ""))
                    rows.append(f"{level} sign {seed} {sk} {f(msg or '')} {mu} {f(t.get('ctx', ''))} "
                                f"{f(t.get('rnd', ''))} {f(t['sig'])} {t['result']} {flags}")
                counts[t["result"]] = counts.get(t["result"], 0) + 1
    (ROOT / "vectors" / "mldsa-wycheproof.txt").write_text("\n".join(rows) + "\n", encoding="ascii")
    report.append(f"ML-DSA Wycheproof: {len(rows)} cases {counts}")


def fips205(local, report, full_dir=None):
    """vectors/fips205-*.txt. keyGen whole; sigGen and sigVer cut to keep the
    repository small (their signatures are 8-50 KB each): sigGen keeps the
    first case of every (parameter set, interface, deterministic) group
    (72 cases, six per set), sigVer the first case of every rejection reason and
    the first valid case for every parameter set (84 cases). --slh-full DIR
    writes the uncut sets there for tests/slhdsa_test.fk's
    KEKKAI_SLHDSA_SIGGEN / KEKKAI_SLHDSA_SIGVER.
    keygen: <ps> <sk_seed> <sk_prf> <pk_seed> <sk> <pk>
    siggen: <ps> <pure|hash|internal> <ph> <rnd|-> <sk> <msg|-> <ctx|-> <sig>
    sigver: <ps> <pure|hash|internal> <ph> <pk> <msg|-> <ctx|-> <sig|-> <1|0>
    (rnd "-" = deterministic: opt_rand is PK.seed.)"""
    def f(h):
        return h.lower() or "-"

    def iface(g):
        if g["signatureInterface"] == "internal":
            return "internal"
        return "hash" if g["preHash"] == "preHash" else "pure"

    def ph(g, t):
        return MLDSA_PH[t["hashAlg"]] if iface(g) == "hash" else 0

    keygen = [f"{SLH_SETS[g['parameterSet']]} {f(t['skSeed'])} {f(t['skPrf'])} {f(t['pkSeed'])} "
              f"{f(t['sk'])} {f(t['pk'])}"
              for g in load("SLH-DSA-keyGen-FIPS205", local)["testGroups"] for t in g["tests"]]
    sign_all, sign = [], []
    for g in load("SLH-DSA-sigGen-FIPS205", local)["testGroups"]:
        for n, t in enumerate(g["tests"]):
            rnd = "-" if g["deterministic"] else f(t["additionalRandomness"])
            line = (f"{SLH_SETS[g['parameterSet']]} {iface(g)} {ph(g, t)} {rnd} {f(t['sk'])} "
                    f"{f(t['message'])} {f(t.get('context', ''))} {f(t['signature'])}")
            sign_all.append(line)
            if n == 0:
                sign.append(line)
    verify_all, verify, seen = [], [], set()
    for g in load("SLH-DSA-sigVer-FIPS205", local)["testGroups"]:
        for t in g["tests"]:
            line = (f"{SLH_SETS[g['parameterSet']]} {iface(g)} {ph(g, t)} {f(t['pk'])} "
                    f"{f(t['message'])} {f(t.get('context', ''))} {f(t['signature'])} "
                    f"{1 if t['testPassed'] else 0}")
            verify_all.append(line)
            key = (g["parameterSet"], t["reason"])
            if key not in seen:
                seen.add(key)
                verify.append(line)
    for file, rows in (("fips205-keygen.txt", keygen), ("fips205-siggen.txt", sign),
                       ("fips205-sigver.txt", verify)):
        (ROOT / "vectors" / file).write_text("\n".join(rows) + "\n", encoding="ascii")
    if full_dir:
        out = Path(full_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "fips205-siggen-full.txt").write_text("\n".join(sign_all) + "\n", encoding="ascii")
        (out / "fips205-sigver-full.txt").write_text("\n".join(verify_all) + "\n", encoding="ascii")
    report.append(f"SLH-DSA: {len(keygen)} keyGen, {len(sign)} of {len(sign_all)} sigGen, "
                  f"{len(verify)} of {len(verify_all)} sigVer kept")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="local", help="local gen-val/json-files directory")
    ap.add_argument("--wycheproof", help="local wycheproof testvectors_v1 directory")
    ap.add_argument("--slh-full", help="also write the uncut SLH-DSA sigGen/sigVer sets here")
    args = ap.parse_args()
    (ROOT / "vectors").mkdir(exist_ok=True)
    report = []
    fips202(args.local, report)
    fips180(args.local, report)
    fips198(args.local, report)
    pbkdf(args.local, report, wycheproof(args.wycheproof, report))
    aes(args.local, report)
    fips203(args.local, report)
    curves(args.wycheproof, report)
    fips204(args.local, report)
    mldsa_wycheproof(args.wycheproof, report)
    fips205(args.local, report, args.slh_full)
    print("\n".join(report))


if __name__ == "__main__":
    main()
