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
  vectors/ed25519-wycheproof.txt
                             <public> <msg> <sig> <valid|acceptable|invalid> <flags,>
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
}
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
}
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="local", help="local gen-val/json-files directory")
    ap.add_argument("--wycheproof", help="local wycheproof testvectors_v1 directory")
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
    print("\n".join(report))


if __name__ == "__main__":
    main()
