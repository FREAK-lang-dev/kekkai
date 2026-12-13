#!/usr/bin/env python3
"""Differential verification against independent implementations (plan §6 layer B).

fips202  Random messages and output lengths, hashed by two independent
         references, CPython's hashlib (OpenSSL's Keccak) and PyCryptodome
         (its own C Keccak), then checked by Kekkai's tests/sha3_test.fk.
         The references must agree with each other first: a disagreement is
         reported as such and investigated against FIPS 202, never settled
         by majority vote.
sha2     Random messages, keys, salts, infos and lengths for SHA-224/256/
         384/512, HMAC-SHA-2, HKDF-SHA-2 and PBKDF2-HMAC-SHA-2. References: CPython hashlib /
         hmac (OpenSSL) and PyCryptodome (its own C SHA-2) for the hashes
         and MACs; pyca/cryptography (OpenSSL / AWS-LC) and PyCryptodome
         for HKDF. They must agree first, as for fips202. Kekkai checks the
         cases through tests/sha2_test.fk, hmac_test.fk and hkdf_test.fk
         (KEKKAI_FIPS180_FILE, KEKKAI_FIPS198_FILE, KEKKAI_HKDF_FILE), and
         PBKDF2 from hashlib.pbkdf2_hmac and PyCryptodome through
         tests/pbkdf2_test.fk (KEKKAI_PBKDF2_FILE).
aead     Random keys, nonces, aad and messages (lengths around the 16- and
         64-byte blocks) sealed by pyca/cryptography (OpenSSL) and
         PyCryptodome; Kekkai opens and re-seals every case and refuses a
         changed tag for every case (tests/aead_test.fk, KEKKAI_AEAD_FILE).
gcm      The same for AES-GCM: random 16-, 24- or 32-byte keys, 12-byte
         nonces, against pyca/cryptography and PyCryptodome
         (tests/gcm_test.fk, KEKKAI_GCM_FILE).
argon2   Random Argon2id parameters (1-3 passes, 1-4 lanes, up to about
         1.2 MiB, tags of 4..300 bytes around the 64-byte H' boundary).
         pyca/cryptography (OpenSSL) for every case; argon2-cffi (the
         reference C implementation) too for the half without secret and
         associated data, which its API can't take: the report counts
         those single-reference cases (tests/argon2_test.fk,
         KEKKAI_ARGON2_FILE).
mlkem    Random d, z, m per case for ML-KEM-512/768/1024. Expected answers
         come from kyber-py (pure Python, written from FIPS 203) and are
         cross-checked against pyca/cryptography (OpenSSL / AWS-LC) where it
         has the set (768 and 1024): same ek from the seed d || z, its
         decapsulation of kyber-py's ciphertext gives the same key, and both
         give the same implicit-rejection key for a changed ciphertext.
         cryptography has no ML-KEM-512 and no derandomized encaps, so for
         512 (and for dk bytes) kyber-py is the only reference: the report
         says so per case. Kekkai then checks every case through
         tests/mlkem_test.fk (KEKKAI_FIPS203_DIR).
x25519   Random scalars and u-coordinates (a quarter with the top bit set,
         some u at or above p, which RFC 7748 reduces) against
         pyca/cryptography (OpenSSL) and PyCryptodome. An all-zero result
         must be refused; Kekkai checks every case through
         tests/x25519_test.fk (KEKKAI_X25519_FILE).
ed25519  Random seeds and messages (0..300 bytes): public key and signature
         from pyca/cryptography and PyCryptodome (deterministic, so they
         must be equal), and one signature with a random bit flipped that
         both must refuse. Kekkai derives, signs, verifies and refuses the
         same (tests/ed25519_test.fk, KEKKAI_ED25519_FILE).

The seed is printed and recorded so any run can be replayed:

    python3 -I qual/ref/differential.py fips202 --freak /path/to/freak --cases 2000
    python3 -I qual/ref/differential.py fips202 --freak ... --seed 1234 --backend c --opt 3
    python3 -I qual/ref/differential.py mlkem --freak /path/to/freak --cases 300
    python3 -I qual/ref/differential.py sha2 --freak /path/to/freak --cases 1200
    python3 -I qual/ref/differential.py aead --freak /path/to/freak --cases 600
    python3 -I qual/ref/differential.py gcm --freak /path/to/freak --cases 600
    python3 -I qual/ref/differential.py argon2 --freak /path/to/freak --cases 200
    python3 -I qual/ref/differential.py x25519 --freak /path/to/freak --cases 600
    python3 -I qual/ref/differential.py ed25519 --freak /path/to/freak --cases 600
"""
import argparse
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Message lengths are drawn around the rates (136, 72, 104, 144, 168) so
# every padding position near a block edge gets exercised, plus a uniform
# spread up to MAX_LEN.
RATES = (72, 104, 136, 144, 168)
MAX_LEN = 4096
MAX_SHAKE_OUT = 1024
ALGS = ("sha3-224", "sha3-256", "sha3-384", "sha3-512", "shake128", "shake256")


def reference_digests(alg, msg, n):
    """The same answer from two independent implementations, or an error."""
    from Crypto.Hash import SHA3_224, SHA3_256, SHA3_384, SHA3_512, SHAKE128, SHAKE256
    if alg.startswith("sha3-"):
        bits = int(alg[5:])
        a = hashlib.new(f"sha3_{bits}", msg).digest()
        b = {224: SHA3_224, 256: SHA3_256, 384: SHA3_384, 512: SHA3_512}[bits].new(msg).digest()
    else:
        level = int(alg[5:])
        a = hashlib.new(f"shake_{level}", msg).digest(n)
        b = {128: SHAKE128, 256: SHAKE256}[level].new(msg).read(n)
    return a, b


def pick_length(rng):
    if rng.random() < 0.6:
        rate = rng.choice(RATES)
        return max(0, rate * rng.randint(0, 3) + rng.randint(-2, 2))
    return rng.randint(0, MAX_LEN)


def build(freak, source, backend, opt, out):
    cmd = [freak, "build", source, f"--{backend}", f"--opt={opt}", f"--output={out}"]
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                       env=dict(os.environ, FREAK_PLAIN="1"))
    if p.returncode != 0:
        sys.exit(f"build failed:\n{p.stdout[-3000:]}{p.stderr[-3000:]}")


def fips202(args):
    try:
        import Crypto  # noqa: F401
    except ImportError:
        sys.exit("not testable: PyCryptodome is missing (pip install pycryptodome)")
    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(2**32)
    rng = random.Random(seed)
    lines, disagreements = [], []
    for i in range(args.cases):
        alg = ALGS[i % len(ALGS)]
        msg = bytes(rng.getrandbits(8) for _ in range(pick_length(rng)))
        n = 0
        if alg.startswith("shake"):
            n = rng.choice((0, 1, rng.randint(1, MAX_SHAKE_OUT), 168, 136, 337))
        a, b = reference_digests(alg, msg, n)
        if a != b:
            disagreements.append({"alg": alg, "msg": msg.hex(), "n": n,
                                  "hashlib": a.hex(), "pycryptodome": b.hex()})
            continue
        lines.append(f"{alg} {len(a)} {msg.hex() or '-'} {a.hex()}")
    report = {"seed": seed, "cases": len(lines), "reference_disagreements": disagreements,
              "backend": args.backend, "opt": args.opt}
    if disagreements:
        print(json.dumps(report, indent=2))
        sys.exit("the references disagree: investigate against FIPS 202 before anything else")
    with tempfile.TemporaryDirectory(prefix="kekkai-diff-") as tmp:
        vec = Path(tmp) / "fips202-diff.txt"
        vec.write_text("\n".join(lines) + "\n", encoding="ascii")
        exe = Path(tmp) / "sha3_test"
        build(args.freak, "tests/sha3_test.fk", args.backend, args.opt, exe)
        p = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True,
                           env=dict(os.environ, KEKKAI_FIPS202_FILE=str(vec)))
    want = f"kekkai sha3 differential: {len(lines)} cases agree"
    report["kekkai_exit"] = p.returncode
    report["kekkai_output"] = (p.stdout + p.stderr)[-2000:]
    report["verdict"] = "PASS" if p.returncode == 0 and want in p.stdout else "FAIL"
    print(json.dumps(report, indent=2))
    return 0 if report["verdict"] == "PASS" else 1


SHA2_BLOCKS = (64, 128)


def sha2_length(rng, top=MAX_LEN):
    if rng.random() < 0.6:
        block = rng.choice(SHA2_BLOCKS)
        return max(0, block * rng.randint(0, 3) + rng.randint(-17, 2))
    return rng.randint(0, top)


def sha2_references(rng, n_cases):
    """Three vector files' lines (sha2, hmac, hkdf) plus disagreements."""
    from Crypto.Hash import SHA224, SHA256, SHA384, SHA512, HMAC
    from Crypto.Protocol.KDF import HKDF as CryptoHKDF
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF as PycaHKDF
    import hmac as std_hmac
    dome = {224: SHA224, 256: SHA256, 384: SHA384, 512: SHA512}
    pyca = {224: hashes.SHA224, 256: hashes.SHA256, 384: hashes.SHA384, 512: hashes.SHA512}
    from Crypto.Protocol.KDF import PBKDF2 as CryptoPBKDF2
    sha, mac, kdf, pbk, bad = [], [], [], [], []
    for i in range(n_cases):
        bits = (224, 256, 384, 512)[i % 4]
        msg = bytes(rng.getrandbits(8) for _ in range(sha2_length(rng)))
        a = hashlib.new(f"sha{bits}", msg).digest()
        b = dome[bits].new(msg).digest()
        if a != b:
            bad.append({"alg": f"sha{bits}", "msg": msg.hex()})
        else:
            sha.append(f"sha{bits} {msg.hex() or '-'} {a.hex()}")
        key = bytes(rng.getrandbits(8) for _ in range(sha2_length(rng, 300)))
        a = std_hmac.new(key, msg, f"sha{bits}").digest()
        b = HMAC.new(key, msg, digestmod=dome[bits]).digest()
        if a != b:
            bad.append({"alg": f"hmac-sha{bits}", "key": key.hex(), "msg": msg.hex()})
        else:
            mac.append(f"hmac-sha{bits} {key.hex() or '-'} {msg.hex() or '-'} {a.hex()}")
        if i % 8 < 4:
            # PBKDF2 for every other round of sizes: iterations are the cost.
            pw = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 150)))
            salt = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 40)))
            c = rng.choice((1, 2, rng.randint(1, 300), 1000))
            n = rng.choice((0, 1, bits // 8, bits // 8 + 1, rng.randint(1, 200)))
            a = hashlib.pbkdf2_hmac(f"sha{bits}", pw, salt, c, n) if n else b""
            b = CryptoPBKDF2(pw, salt, n, count=c, hmac_hash_module=dome[bits]) if n else b""
            if a != b:
                bad.append({"alg": f"pbkdf2-sha{bits}", "pw": pw.hex(), "salt": salt.hex(),
                            "c": c, "n": n})
            else:
                pbk.append(f"pbkdf2-sha{bits} {pw.hex() or '-'} {salt.hex() or '-'} {c} {n} "
                           f"{a.hex() or '-'}")
        if bits == 224:
            continue  # PyCryptodome's HKDF takes any hash; keep the set to Wycheproof's sizes
        hl = bits // 8
        ikm = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 200)))
        salt = bytes(rng.getrandbits(8) for _ in range(rng.choice((0, rng.randint(1, 300)))))
        info = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 100)))
        n = rng.choice((0, 1, hl, hl + 1, rng.randint(1, 255 * hl), 255 * hl))
        if n == 0:
            a = b = b""  # pyca refuses length 0; RFC 5869 allows it
        else:
            a = PycaHKDF(algorithm=pyca[bits](), length=n, salt=salt or None, info=info).derive(ikm)
            b = CryptoHKDF(ikm, n, salt, dome[bits], context=info)
        if a != b:
            bad.append({"alg": f"hkdf-sha{bits}", "ikm": ikm.hex(), "salt": salt.hex(),
                        "info": info.hex(), "n": n})
        else:
            kdf.append(f"hkdf-sha{bits} {ikm.hex() or '-'} {salt.hex() or '-'} "
                       f"{info.hex() or '-'} {n} {a.hex() or '-'} 1")
    return sha, mac, kdf, pbk, bad


def sha2(args):
    try:
        import Crypto  # noqa: F401
        import cryptography  # noqa: F401
    except ImportError:
        sys.exit("not testable: PyCryptodome and pyca/cryptography are needed")
    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(2**32)
    rng = random.Random(seed)
    sha, mac, kdf, pbk, bad = sha2_references(rng, args.cases)
    report = {"seed": seed, "cases": {"sha2": len(sha), "hmac": len(mac), "hkdf": len(kdf),
                                      "pbkdf2": len(pbk)},
              "reference_disagreements": bad, "backend": args.backend, "opt": args.opt,
              "runs": {}}
    if bad:
        print(json.dumps(report, indent=2))
        sys.exit("the references disagree: investigate against the standard before anything else")
    verdict = "PASS"
    with tempfile.TemporaryDirectory(prefix="kekkai-diff-") as tmp:
        for name, var, lines, want in (
                ("sha2", "KEKKAI_FIPS180_FILE", sha, f"kekkai sha2 differential: {len(sha)} cases agree"),
                ("hmac", "KEKKAI_FIPS198_FILE", mac, f"kekkai hmac differential: {len(mac)} cases agree"),
                ("hkdf", "KEKKAI_HKDF_FILE", kdf, f"kekkai hkdf differential: {len(kdf)} cases agree"),
                ("pbkdf2", "KEKKAI_PBKDF2_FILE", pbk, f"kekkai pbkdf2 differential: {len(pbk)} cases agree")):
            vec = Path(tmp) / f"{name}-diff.txt"
            vec.write_text("\n".join(lines) + "\n", encoding="ascii")
            exe = Path(tmp) / f"{name}_test"
            build(args.freak, f"tests/{name}_test.fk", args.backend, args.opt, exe)
            p = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True,
                               env=dict(os.environ, **{var: str(vec)}))
            ok = p.returncode == 0 and want in p.stdout
            report["runs"][name] = {"exit": p.returncode, "output": (p.stdout + p.stderr)[-1500:],
                                    "verdict": "PASS" if ok else "FAIL"}
            if not ok:
                verdict = "FAIL"
    report["verdict"] = verdict
    print(json.dumps(report, indent=2))
    return 0 if verdict == "PASS" else 1


def aead(args, gcm=False):
    try:
        from Crypto.Cipher import AES, ChaCha20_Poly1305
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    except ImportError:
        sys.exit("not testable: PyCryptodome and pyca/cryptography are needed")
    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(2**32)
    rng = random.Random(seed)

    def length(top):
        if rng.random() < 0.6:
            return max(0, rng.choice((16, 64)) * rng.randint(0, 4) + rng.randint(-2, 2))
        return rng.randint(0, top)

    lines, bad = [], []
    for _ in range(args.cases):
        key = bytes(rng.getrandbits(8) for _ in range(rng.choice((16, 24, 32)) if gcm else 32))
        nonce = bytes(rng.getrandbits(8) for _ in range(12))
        aad = bytes(rng.getrandbits(8) for _ in range(length(100)))
        msg = bytes(rng.getrandbits(8) for _ in range(length(2000)))
        if gcm:
            a = AESGCM(key).encrypt(nonce, msg, aad)
            c = AES.new(key, AES.MODE_GCM, nonce=nonce)
        else:
            a = ChaCha20Poly1305(key).encrypt(nonce, msg, aad)
            c = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        c.update(aad)
        ct, tag = c.encrypt_and_digest(msg)
        if a != ct + tag:
            bad.append({"key": key.hex(), "nonce": nonce.hex(), "aad": aad.hex(), "msg": msg.hex()})
            continue
        f = lambda b: b.hex() or "-"
        lines.append(f"{f(key)} {f(nonce)} {f(aad)} {f(msg)} {f(ct)} {tag.hex()} 1")
        flip = bytearray(tag)
        flip[rng.randrange(16)] ^= 1 << rng.randrange(8)
        lines.append(f"{f(key)} {f(nonce)} {f(aad)} {f(msg)} {f(ct)} {bytes(flip).hex()} 0")
    report = {"seed": seed, "cases": len(lines), "reference_disagreements": bad,
              "backend": args.backend, "opt": args.opt}
    if bad:
        print(json.dumps(report, indent=2))
        sys.exit("the references disagree: investigate against "
                 + ("SP 800-38D" if gcm else "RFC 8439") + " before anything else")
    name, env = ("gcm", "KEKKAI_GCM_FILE") if gcm else ("aead", "KEKKAI_AEAD_FILE")
    with tempfile.TemporaryDirectory(prefix="kekkai-diff-") as tmp:
        vec = Path(tmp) / f"{name}-diff.txt"
        vec.write_text("\n".join(lines) + "\n", encoding="ascii")
        exe = Path(tmp) / f"{name}_test"
        build(args.freak, f"tests/{name}_test.fk", args.backend, args.opt, exe)
        p = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True,
                           env=dict(os.environ, **{env: str(vec)}))
    want = f"kekkai {name} differential: {len(lines)} cases agree"
    report["kekkai_exit"] = p.returncode
    report["kekkai_output"] = (p.stdout + p.stderr)[-2000:]
    report["verdict"] = "PASS" if p.returncode == 0 and want in p.stdout else "FAIL"
    print(json.dumps(report, indent=2))
    return 0 if report["verdict"] == "PASS" else 1


def argon2(args):
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        import argon2.low_level as a2
    except ImportError:
        sys.exit("not testable: pyca/cryptography and argon2-cffi are needed")
    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(2**32)
    rng = random.Random(seed)

    def blob(top):
        return bytes(rng.getrandbits(8) for _ in range(rng.randint(0, top)))

    lines, bad, single = [], [], 0
    for _ in range(args.cases):
        lanes = rng.choice((1, 1, 2, 3, 4))
        m = rng.randint(8 * lanes, 8 * lanes + 300)
        t = rng.randint(1, 3)
        n = rng.choice((4, 16, 32, 63, 64, 65, 96, 128, rng.randint(4, 300)))
        pw = blob(40)
        salt = bytes(rng.getrandbits(8) for _ in range(rng.randint(8, 40)))
        # Half the cases carry a secret and associated data, which only
        # pyca's API takes; the rest are also checked by argon2-cffi (the
        # reference C implementation).
        keyed = rng.random() < 0.5
        secret = blob(32) if keyed else b""
        ad = blob(32) if keyed else b""
        want = Argon2id(salt=salt, length=n, iterations=t, lanes=lanes, memory_cost=m,
                        secret=secret or None, ad=ad or None).derive(pw)
        if keyed:
            single += 1
        else:
            other = a2.hash_secret_raw(pw, salt, t, m, lanes, n, a2.Type.ID, version=0x13)
            if other != want:
                bad.append({"t": t, "m": m, "lanes": lanes, "n": n, "pw": pw.hex(), "salt": salt.hex()})
                continue
        f = lambda b: b.hex() or "-"
        lines.append(f"{t} {m} {lanes} {n} {f(pw)} {f(salt)} {f(secret)} {f(ad)} {want.hex()}")
    report = {"seed": seed, "cases": len(lines), "pyca_only_cases": single,
              "reference_disagreements": bad, "backend": args.backend, "opt": args.opt}
    if bad:
        print(json.dumps(report, indent=2))
        sys.exit("the references disagree: investigate against RFC 9106 before anything else")
    with tempfile.TemporaryDirectory(prefix="kekkai-diff-") as tmp:
        vec = Path(tmp) / "argon2-diff.txt"
        vec.write_text("\n".join(lines) + "\n", encoding="ascii")
        exe = Path(tmp) / "argon2_test"
        build(args.freak, "tests/argon2_test.fk", args.backend, args.opt, exe)
        p = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True,
                           env=dict(os.environ, KEKKAI_ARGON2_FILE=str(vec)))
    want = f"kekkai argon2 differential: {len(lines)} cases agree"
    report["kekkai_exit"] = p.returncode
    report["kekkai_output"] = (p.stdout + p.stderr)[-2000:]
    report["verdict"] = "PASS" if p.returncode == 0 and want in p.stdout else "FAIL"
    print(json.dumps(report, indent=2))
    return 0 if report["verdict"] == "PASS" else 1


def mlkem_reference(level, d, z, m, flip_at):
    """One case's expected values, plus which references vouched for them."""
    from kyber_py import ml_kem
    kem = {512: ml_kem.ML_KEM_512, 768: ml_kem.ML_KEM_768, 1024: ml_kem.ML_KEM_1024}[level]
    ek, dk = kem._keygen_internal(d, z)
    key, c = kem._encaps_internal(ek, m)
    bad = bytearray(c)
    bad[flip_at % len(c)] ^= 1 << (flip_at % 8)
    bad = bytes(bad)
    rejected = kem.decaps(dk, bad)
    problems, refs = [], ["kyber-py"]
    if kem.decaps(dk, c) != key:
        problems.append("kyber-py decaps(encaps) disagrees with itself")
    if level in (768, 1024):
        from cryptography.hazmat.primitives.asymmetric import mlkem as pyca
        cls = {768: pyca.MLKEM768PrivateKey, 1024: pyca.MLKEM1024PrivateKey}[level]
        sk = cls.from_seed_bytes(d + z)
        refs.append("pyca/cryptography")
        if sk.public_key().public_bytes_raw() != ek:
            problems.append("ek differs")
        if sk.decapsulate(c) != key:
            problems.append("shared key differs")
        if sk.decapsulate(bad) != rejected:
            problems.append("implicit-rejection key differs")
    return ek, dk, key, c, bad, rejected, refs, problems


def mlkem(args):
    try:
        import kyber_py  # noqa: F401
        from cryptography.hazmat.primitives.asymmetric import mlkem as _  # noqa: F401
    except ImportError as e:
        sys.exit(f"not testable: {e} (pip install kyber-py cryptography)")
    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(2**32)
    rng = random.Random(seed)
    keygen, encap, decap, disagreements, single = [], [], [], [], 0
    for i in range(args.cases):
        level = (512, 768, 1024)[i % 3]
        d, z, m = (bytes(rng.getrandbits(8) for _ in range(32)) for _ in range(3))
        ek, dk, key, c, bad, rejected, refs, problems = mlkem_reference(
            level, d, z, m, rng.randrange(1 << 20))
        if problems:
            disagreements.append({"level": level, "d": d.hex(), "z": z.hex(), "m": m.hex(),
                                  "problems": problems})
            continue
        if len(refs) == 1:
            single += 1
        keygen.append(f"{level} {d.hex()} {z.hex()} {ek.hex()} {dk.hex()}")
        encap.append(f"{level} {ek.hex()} {m.hex()} {c.hex()} {key.hex()}")
        decap.append(f"{level} {dk.hex()} {c.hex()} {key.hex()}")
        decap.append(f"{level} {dk.hex()} {bad.hex()} {rejected.hex()}")
    report = {"seed": seed, "cases": len(keygen), "single_reference_cases (ML-KEM-512)": single,
              "reference_disagreements": disagreements, "backend": args.backend, "opt": args.opt}
    if disagreements:
        print(json.dumps(report, indent=2))
        sys.exit("the references disagree: investigate against FIPS 203 before anything else")
    with tempfile.TemporaryDirectory(prefix="kekkai-diff-") as tmp:
        for name, rows in (("keygen", keygen), ("encap", encap), ("decap", decap)):
            (Path(tmp) / f"{name}.txt").write_text("\n".join(rows) + "\n", encoding="ascii")
        exe = Path(tmp) / "mlkem_test"
        build(args.freak, "tests/mlkem_test.fk", args.backend, args.opt, exe)
        p = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True,
                           env=dict(os.environ, KEKKAI_FIPS203_DIR=tmp))
    total = len(keygen) + len(encap) + len(decap)
    want = f"kekkai mlkem differential: {total} cases agree"
    report["kekkai_checks"] = total
    report["kekkai_exit"] = p.returncode
    report["kekkai_output"] = (p.stdout + p.stderr)[-2000:]
    report["verdict"] = "PASS" if p.returncode == 0 and want in p.stdout else "FAIL"
    print(json.dumps(report, indent=2))
    return 0 if report["verdict"] == "PASS" else 1


def run_kekkai(args, source, env_name, rows, name, report):
    with tempfile.TemporaryDirectory(prefix="kekkai-diff-") as tmp:
        vec = Path(tmp) / f"{name}-diff.txt"
        vec.write_text("\n".join(rows) + "\n", encoding="ascii")
        exe = Path(tmp) / f"{name}_test"
        build(args.freak, source, args.backend, args.opt, exe)
        p = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True,
                           env=dict(os.environ, **{env_name: str(vec)}))
    want = f"kekkai {name} differential: {len(rows)} cases agree"
    report["kekkai_exit"] = p.returncode
    report["kekkai_output"] = (p.stdout + p.stderr)[-2000:]
    report["verdict"] = "PASS" if p.returncode == 0 and want in p.stdout else "FAIL"
    print(json.dumps(report, indent=2))
    return 0 if report["verdict"] == "PASS" else 1


P25519 = (1 << 255) - 19


def x25519(args):
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        from Crypto.Protocol.DH import import_x25519_private_key, import_x25519_public_key, key_agreement
    except ImportError:
        sys.exit("not testable: pyca/cryptography and PyCryptodome are needed")
    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(2**32)
    rng = random.Random(seed)
    rows, bad, single = [], [], 0
    for _ in range(args.cases):
        k = bytes(rng.getrandbits(8) for _ in range(32))
        pick = rng.random()
        if pick < 0.05:
            # u at or just above p (RFC 7748 §5 reduces it), top bit random.
            u = (P25519 + rng.randrange(19)).to_bytes(32, "little")
        else:
            u = bytes(rng.getrandbits(8) for _ in range(32))
        if rng.random() < 0.25:
            u = u[:31] + bytes([u[31] | 0x80])
        try:
            a = X25519PrivateKey.from_private_bytes(k).exchange(X25519PublicKey.from_public_bytes(u))
        except ValueError:
            a = bytes(32)    # OpenSSL refuses an all-zero result
        # PyCryptodome refuses some u (non-canonical, low order) outright;
        # it is a second opinion where it answers.
        try:
            b = key_agreement(static_priv=import_x25519_private_key(k),
                              static_pub=import_x25519_public_key(u), kdf=lambda x: x)
        except ValueError:
            b = None
            single += 1
        if b is not None and b != a:
            bad.append({"k": k.hex(), "u": u.hex(), "pyca": a.hex(), "pycryptodome": b.hex()})
            continue
        rows.append(f"{k.hex()} {u.hex()} {a.hex()} valid differential")
    report = {"seed": seed, "cases": len(rows), "pyca_only_cases": single,
              "reference_disagreements": bad, "backend": args.backend, "opt": args.opt}
    if bad:
        print(json.dumps(report, indent=2))
        sys.exit("the references disagree: investigate against RFC 7748 before anything else")
    return run_kekkai(args, "tests/x25519_test.fk", "KEKKAI_X25519_FILE", rows, "x25519", report)


def ed25519(args):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
        from cryptography.hazmat.primitives import serialization
        from cryptography.exceptions import InvalidSignature
        from Crypto.PublicKey import ECC
        from Crypto.Signature import eddsa
    except ImportError:
        sys.exit("not testable: pyca/cryptography and PyCryptodome are needed")
    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(2**32)
    rng = random.Random(seed)
    raw = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    rows, bad = [], []
    for _ in range(args.cases):
        sk = bytes(rng.getrandbits(8) for _ in range(32))
        msg = bytes(rng.getrandbits(8) for _ in range(rng.choice((0, 1, 32, 64, 111, 112, 113, rng.randint(0, 300)))))
        key = Ed25519PrivateKey.from_private_bytes(sk)
        pk = key.public_key().public_bytes(*raw)
        sig = key.sign(msg)
        other = ECC.construct(curve="ed25519", seed=sk)
        pk2 = other.public_key().export_key(format="raw")
        sig2 = eddsa.new(other, "rfc8032").sign(msg)
        flip = rng.randrange(512 + 8 * len(msg))
        bad_sig, bad_msg = bytearray(sig), bytearray(msg)
        if flip < 512:
            bad_sig[flip >> 3] ^= 1 << (flip & 7)
        else:
            flip -= 512
            bad_msg[flip >> 3] ^= 1 << (flip & 7)
        refused = []
        try:
            Ed25519PublicKey.from_public_bytes(pk).verify(bytes(bad_sig), bytes(bad_msg))
            refused.append(False)
        except InvalidSignature:
            refused.append(True)
        try:
            eddsa.new(ECC.construct(curve="ed25519", seed=sk).public_key(), "rfc8032").verify(bytes(bad_msg), bytes(bad_sig))
            refused.append(False)
        except ValueError:
            refused.append(True)
        if pk != pk2 or sig != sig2 or refused != [True, True]:
            bad.append({"seed": sk.hex(), "msg": msg.hex()})
            continue
        f = lambda b: b.hex() or "-"
        rows.append(f"{sk.hex()} {pk.hex()} {f(msg)} {sig.hex()} {f(bytes(bad_msg))} {bad_sig.hex()}")
    report = {"seed": seed, "cases": len(rows), "reference_disagreements": bad,
              "backend": args.backend, "opt": args.opt}
    if bad:
        print(json.dumps(report, indent=2))
        sys.exit("the references disagree: investigate against RFC 8032 before anything else")
    return run_kekkai(args, "tests/ed25519_test.fk", "KEKKAI_ED25519_FILE", rows, "ed25519", report)


def positive_int(text):
    """--cases: a run with no cases would compare nothing and still pass."""
    n = int(text)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="mode", required=True)
    f = sub.add_parser("fips202", help="SHA-3 / SHAKE against hashlib + PyCryptodome")
    f.add_argument("--freak", required=True)
    f.add_argument("--cases", type=positive_int, default=1200)
    f.add_argument("--seed", type=int)
    f.add_argument("--backend", default="llvm", choices=("llvm", "c"))
    f.add_argument("--opt", type=int, default=2)
    k = sub.add_parser("mlkem", help="ML-KEM against kyber-py + pyca/cryptography")
    k.add_argument("--freak", required=True)
    k.add_argument("--cases", type=positive_int, default=300)
    k.add_argument("--seed", type=int)
    k.add_argument("--backend", default="llvm", choices=("llvm", "c"))
    k.add_argument("--opt", type=int, default=2)
    h = sub.add_parser("sha2", help="SHA-2, HMAC, HKDF against hashlib + PyCryptodome + pyca")
    h.add_argument("--freak", required=True)
    h.add_argument("--cases", type=positive_int, default=1200)
    h.add_argument("--seed", type=int)
    h.add_argument("--backend", default="llvm", choices=("llvm", "c"))
    h.add_argument("--opt", type=int, default=2)
    e = sub.add_parser("aead", help="ChaCha20-Poly1305 against pyca + PyCryptodome")
    e.add_argument("--freak", required=True)
    e.add_argument("--cases", type=positive_int, default=600)
    e.add_argument("--seed", type=int)
    e.add_argument("--backend", default="llvm", choices=("llvm", "c"))
    e.add_argument("--opt", type=int, default=2)
    g = sub.add_parser("gcm", help="AES-GCM against pyca + PyCryptodome")
    g.add_argument("--freak", required=True)
    g.add_argument("--cases", type=positive_int, default=600)
    g.add_argument("--seed", type=int)
    g.add_argument("--backend", default="llvm", choices=("llvm", "c"))
    g.add_argument("--opt", type=int, default=2)
    a = sub.add_parser("argon2", help="Argon2id against pyca + argon2-cffi")
    a.add_argument("--freak", required=True)
    a.add_argument("--cases", type=positive_int, default=200)
    a.add_argument("--seed", type=int)
    a.add_argument("--backend", default="llvm", choices=("llvm", "c"))
    a.add_argument("--opt", type=int, default=2)
    for name, n, what in (("x25519", 600, "X25519 against pyca + PyCryptodome"),
                          ("ed25519", 600, "Ed25519 against pyca + PyCryptodome")):
        c = sub.add_parser(name, help=what)
        c.add_argument("--freak", required=True)
        c.add_argument("--cases", type=positive_int, default=n)
        c.add_argument("--seed", type=int)
        c.add_argument("--backend", default="llvm", choices=("llvm", "c"))
        c.add_argument("--opt", type=int, default=2)
    args = ap.parse_args()
    if args.mode == "x25519":
        return x25519(args)
    if args.mode == "ed25519":
        return ed25519(args)
    if args.mode == "argon2":
        return argon2(args)
    if args.mode == "aead":
        return aead(args)
    if args.mode == "gcm":
        return aead(args, gcm=True)
    if args.mode == "sha2":
        return sha2(args)
    if args.mode == "fips202":
        return fips202(args)
    if args.mode == "mlkem":
        return mlkem(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
