#!/usr/bin/env python3
"""Fetch the pinned NIST ACVP vector sets and convert them for Kekkai's tests.

Downloads gen-val/json-files/<set>/internalProjection.json from
usnistgov/ACVP-Server at the commit frozen in docs/standards.md, refuses any
file whose SHA-256 differs from the pin, and writes the line formats the
FREAK tests read (FREAK V3.5 has no JSON-to-bytes path that's worth
trusting for this):

  vectors/fips202-acvp.txt   <alg> <out_bytes> <msg_hex or -> <digest_hex>
  vectors/fips203-keygen.txt <set> <d> <z> <ek> <dk>
  vectors/fips203-encap.txt  <set> <ek> <m> <c> <k>
  vectors/fips203-decap.txt  <set> <dk> <c> <k>
  vectors/fips203-check.txt  <set> <ek|dk> <key_hex> <1 valid / 0 invalid>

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
    "ML-KEM-keyGen-FIPS203": "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713",
    "ML-KEM-encapDecap-FIPS203": "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055",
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
    for name in [n for n in PINS if n.startswith("SHA")]:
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
                check.append(f"{ps} ek {t['ek'].lower()} {1 if t['testPassed'] == 'True' else 0}")
            elif fn == "decapsulationKeyCheck":
                check.append(f"{ps} dk {t['dk'].lower()} {1 if t['testPassed'] == 'True' else 0}")
    for file, rows in (("fips203-keygen.txt", keygen), ("fips203-encap.txt", encap),
                       ("fips203-decap.txt", decap), ("fips203-check.txt", check)):
        (ROOT / "vectors" / file).write_text("\n".join(rows) + "\n", encoding="ascii")
    report.append(f"ML-KEM: {len(keygen)} keyGen, {len(encap)} encapsulation, "
                  f"{len(decap)} decapsulation, {len(check)} key checks")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="local", help="local gen-val/json-files directory")
    args = ap.parse_args()
    (ROOT / "vectors").mkdir(exist_ok=True)
    report = []
    fips202(args.local, report)
    fips203(args.local, report)
    print("\n".join(report))


if __name__ == "__main__":
    main()
