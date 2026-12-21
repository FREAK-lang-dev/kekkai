#!/usr/bin/env python3
"""Kekkai performance evidence (plan §11: reproducible performance numbers).

Builds bench/bench.fk per backend and opt level, runs it --runs times and
keeps each operation's best run (least disturbed by the machine). For
context it times the same operations in reference implementations on the
same machine: CPython hashlib / hmac (OpenSSL C) for SHA-3/SHAKE, SHA-2
and HMAC, pyca/cryptography for HKDF, ChaCha20-Poly1305, X25519, Ed25519
and ML-KEM-768/1024 (OpenSSL / AWS-LC C) and kyber-py (pure Python).
These are context, not targets: Kekkai is a portable FREAK implementation
without vector code.

    python3 -I qual/bench.py --freak /path/to/freak [--configs llvm:3,c:3] [--runs 5]

Writes qual/out/<stamp>/bench.json and bench.md, with the same identity
block as qual/run_qual.py.
"""
import argparse
import datetime as _dt
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_qual  # noqa: E402  (identity, build)

ROOT = Path(__file__).resolve().parents[1]


def kekkai_numbers(args, backend, opt, tmp):
    exe = Path(tmp) / f"bench-{backend}-{opt}"
    ok, _, log = run_qual.build(args, "bench/bench.fk", exe, backend, opt, ROOT)
    if not ok:
        sys.exit(f"bench build failed ({backend} O{opt}):\n{log}")
    best = {}
    for _ in range(args.runs):
        out = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 4 and parts[0] == "bench":
                per_op_us = int(parts[3]) / int(parts[2]) / 1000
                best[parts[1]] = min(best.get(parts[1], per_op_us), per_op_us)
    return best


# The RSA-2048 PSS case of bench_rsa in bench/bench.fk: the first valid
# Wycheproof rsa_pss_2048_sha256_mgf1_32 case (empty message).
RSA_BENCH_N = (
    "00a2b451a07d0aa5f96e455671513550514a8a5b462ebef717094fa1fee82224"
    "e637f9746d3f7cafd31878d80325b6ef5a1700f65903b469429e89d6eac88450"
    "97b5ab393189db92512ed8a7711a1253facd20f79c15e8247f3d3e42e46e48c9"
    "8e254a2fe9765313a03eff8f17e1a029397a1fa26a8dce26f490ed81299615d9"
    "814c22da610428e09c7d9658594266f5c021d0fceca08d945a12be82de4d1ece"
    "6b4c03145b5d3495d4ed5411eb878daf05fd7afc3e09ada0f1126422f590975a"
    "1969816f48698bcbba1b4d9cae79d460d8f9f85e7975005d9bc22c4e5ac0f7c1"
    "a45d12569a62807d3b9a02e5a530e773066f453d1f5b4c2e9cf7820283f742b9"
    "d5")
RSA_BENCH_SIG = (
    "4f01e0c12b08625ecac89a69231906edf826380f37c959a96690d046316d68ff"
    "ce9d5c471694fcebfc6b45534864689256e4fc81c78e583f675d0c94b4496474"
    "51e81beff01a11a516d5e5ce3f1a910437cb8a3a5096b19fb15f4524a35b23d8"
    "9cdba12cf5b71aac1047b28c562df7c5542c34ce23a182cf7e0e231934b17294"
    "799d44877a1d68ef1b8f073619b7618e6b7c22db20030d98cf591ffc3d4da5f5"
    "8613ecd5ecfc3b40a1d02f40891ca43695cd4c088b05a8054c89c595a47e2748"
    "16f35384226f74459ee63e25a1bfc03c360490552ec38343f8ace502f065303b"
    "00bc0ec320711b211fde92e57feb9013c3609342495ec0d7cabdec21e54acc38")


def timed(fn, iterations):
    best = None
    for _ in range(3):
        t = time.perf_counter_ns()
        for _ in range(iterations):
            fn()
        us = (time.perf_counter_ns() - t) / iterations / 1000
        best = us if best is None else min(best, us)
    return best


def reference_numbers():
    import hashlib
    refs = {}
    mib = bytes((i * 131 + 7) & 255 for i in range(1 << 20))
    refs["sha3-256/MiB"] = {"hashlib (OpenSSL)": timed(lambda: hashlib.sha3_256(mib).digest(), 8)}
    refs["shake128/MiB"] = {"hashlib (OpenSSL)": timed(lambda: hashlib.shake_128(mib).digest(32), 8)}
    refs["sha256/MiB"] = {"hashlib (OpenSSL)": timed(lambda: hashlib.sha256(mib).digest(), 8)}
    refs["sha512/MiB"] = {"hashlib (OpenSSL)": timed(lambda: hashlib.sha512(mib).digest(), 8)}
    import hmac
    key = bytes((i * 131 + 3) & 255 for i in range(32))
    msg = bytes((i * 131 + 4) & 255 for i in range(64))
    info = bytes((i * 131 + 5) & 255 for i in range(16))
    refs["hmac-sha256/64B"] = {"hmac (OpenSSL)": timed(lambda: hmac.digest(key, msg, "sha256"), 2000)}
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        # OpenSSL runs the four lanes on threads where it can.
        refs["argon2id/t3-m64MiB-p4"] = {"pyca/cryptography (C)": timed(
            lambda: Argon2id(salt=msg, length=32, iterations=3, lanes=4, memory_cost=65536).derive(key), 1)}
    except ImportError:
        pass
    except Exception as e:  # UnsupportedAlgorithm: the OpenSSL build has no Argon2id
        if type(e).__name__ != "UnsupportedAlgorithm":
            raise
    refs["pbkdf2-sha256/iteration"] = {"hashlib (OpenSSL)": timed(
        lambda: hashlib.pbkdf2_hmac("sha256", key, msg, 100000, 32), 1) / 100000}
    try:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        ck = ChaCha20Poly1305(bytes((i * 131 + 5) & 255 for i in range(32)))
        cn = bytes((i * 131 + 6) & 255 for i in range(12))
        ca = bytes((i * 131 + 7) & 255 for i in range(13))
        sealed = ck.encrypt(cn, mib, ca)
        refs["chacha20-poly1305-seal/MiB"] = {"pyca/cryptography (C)": timed(lambda: ck.encrypt(cn, mib, ca), 8)}
        refs["chacha20-poly1305-open/MiB"] = {"pyca/cryptography (C)": timed(lambda: ck.decrypt(cn, sealed, ca), 8)}
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        gk = AESGCM(bytes((i * 131 + 5) & 255 for i in range(32)))
        gsealed = gk.encrypt(cn, mib, ca)
        # OpenSSL uses AES-NI and PCLMULQDQ here where the CPU has them.
        refs["aes-256-gcm-seal/MiB"] = {"pyca/cryptography (C)": timed(lambda: gk.encrypt(cn, mib, ca), 8)}
        refs["aes-256-gcm-open/MiB"] = {"pyca/cryptography (C)": timed(lambda: gk.decrypt(cn, gsealed, ca), 8)}
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        refs["hkdf-sha256/32B"] = {"pyca/cryptography (C)": timed(
            lambda: HKDF(algorithm=hashes.SHA256(), length=32, salt=msg, info=info).derive(key), 2000)}
    except ImportError:
        pass
    d, z, m = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96))
    try:
        from kyber_py import ml_kem
        for level, kem in ((512, ml_kem.ML_KEM_512), (768, ml_kem.ML_KEM_768), (1024, ml_kem.ML_KEM_1024)):
            ek, dk = kem._keygen_internal(d, z)
            _, c = kem._encaps_internal(ek, m)
            for op, fn in (("keygen", lambda: kem._keygen_internal(d, z)),
                           ("encaps", lambda: kem._encaps_internal(ek, m)),
                           ("decaps", lambda: kem.decaps(dk, c))):
                refs.setdefault(f"mlkem{level}/{op}", {})["kyber-py (Python)"] = timed(fn, 20)
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem as pyca
        for level, cls in ((768, pyca.MLKEM768PrivateKey), (1024, pyca.MLKEM1024PrivateKey)):
            sk = cls.from_seed_bytes(d + z)
            pk = sk.public_key()
            _, c = pk.encapsulate()
            for op, fn in (("keygen", lambda: cls.from_seed_bytes(d + z).public_key()),
                           ("encaps", lambda: pk.encapsulate()),
                           ("decaps", lambda: sk.decapsulate(c))):
                refs.setdefault(f"mlkem{level}/{op}", {})["pyca/cryptography (C)"] = timed(fn, 500)
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        raw = (Encoding.Raw, PublicFormat.Raw)  # public_bytes_raw() needs cryptography 40+
        # The same fixed inputs as bench_curves in bench/bench.fk.
        k = bytes((i * 131 + 11) & 255 for i in range(32))
        u = bytes((i * 131 + 12) & 255 for i in range(32))
        cm = bytes((i * 131 + 13) & 255 for i in range(64))
        xk = x25519.X25519PrivateKey.from_private_bytes(k)
        xu = x25519.X25519PublicKey.from_public_bytes(u)
        refs["x25519/shared"] = {"pyca/cryptography (C)": timed(lambda: xk.exchange(xu), 2000)}
        refs["x25519/public"] = {"pyca/cryptography (C)": timed(
            lambda: x25519.X25519PrivateKey.from_private_bytes(k).public_key().public_bytes(*raw), 2000)}
        ek = ed25519.Ed25519PrivateKey.from_private_bytes(k)
        epk = ek.public_key()
        esig = ek.sign(cm)
        refs["ed25519/public"] = {"pyca/cryptography (C)": timed(
            lambda: ed25519.Ed25519PrivateKey.from_private_bytes(k).public_key().public_bytes(*raw), 2000)}
        refs["ed25519/sign"] = {"pyca/cryptography (C)": timed(lambda: ek.sign(cm), 2000)}
        refs["ed25519/verify"] = {"pyca/cryptography (C)": timed(lambda: epk.verify(esig, cm), 2000)}
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        # The same fixed inputs as bench_nist / bench_rsa in bench/bench.fk.
        # pyca signs with a random nonce (OpenSSL), Kekkai with RFC 6979.
        cm = bytes((i * 131 + 13) & 255 for i in range(64))
        for bits, curve, digest in ((256, ec.SECP256R1(), hashes.SHA256()),
                                    (384, ec.SECP384R1(), hashes.SHA384())):
            nb = bits // 8
            d = int.from_bytes(bytes((i * 131 + 11) & 255 for i in range(nb)), "big")
            e = int.from_bytes(bytes((i * 131 + 12) & 255 for i in range(nb)), "big")
            sk = ec.derive_private_key(d, curve)
            peer = ec.derive_private_key(e, curve).public_key()
            pk = sk.public_key()
            sig = sk.sign(cm, ec.ECDSA(digest))
            ref = "pyca/cryptography (C)"
            refs[f"p{bits}/public"] = {ref: timed(lambda: ec.derive_private_key(d, curve).public_key()
                                                  .public_bytes(Encoding.X962, PublicFormat.UncompressedPoint), 500)}
            refs[f"p{bits}/ecdh"] = {ref: timed(lambda: sk.exchange(ec.ECDH(), peer), 500)}
            refs[f"p{bits}/sign"] = {ref: timed(lambda: sk.sign(cm, ec.ECDSA(digest)), 500)}
            refs[f"p{bits}/verify"] = {ref: timed(lambda: pk.verify(sig, cm, ec.ECDSA(digest)), 500)}
        n = int(RSA_BENCH_N, 16)
        rpk = rsa.RSAPublicNumbers(65537, n).public_key()
        rsig = bytes.fromhex(RSA_BENCH_SIG)
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
        rpk.verify(rsig, b"", pss, hashes.SHA256())
        refs["rsa2048/pss_verify"] = {"pyca/cryptography (C)": timed(
            lambda: rpk.verify(rsig, b"", pss, hashes.SHA256()), 500)}
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        # The same fixed inputs as bench_mldsa in bench/bench.fk. pyca's
        # sign is hedged (Kekkai's bench signs deterministically); the cost
        # is the same apart from 32 random bytes.
        seed = bytes((i * 131 + 21) & 255 for i in range(32))
        cm = bytes((i * 131 + 13) & 255 for i in range(64))
        for level, cls in ((44, mldsa.MLDSA44PrivateKey), (65, mldsa.MLDSA65PrivateKey),
                           (87, mldsa.MLDSA87PrivateKey)):
            sk = cls.from_seed_bytes(seed)
            pk = sk.public_key()
            sig = sk.sign(cm)
            ref = "pyca/cryptography (C)"
            refs[f"mldsa{level}/keygen"] = {ref: timed(lambda: cls.from_seed_bytes(seed).public_key(), 500)}
            refs[f"mldsa{level}/sign"] = {ref: timed(lambda: sk.sign(cm), 500)}
            refs[f"mldsa{level}/verify"] = {ref: timed(lambda: pk.verify(sig, cm), 500)}
    except ImportError:
        pass
    try:
        import slhdsa as slh
        from slhdsa.lowlevel import slhdsa as ll
        from slhdsa.lowlevel.xmss import XMSS
        from slhdsa.lowlevel.addresses import Address
        # The same fixed inputs as bench_slhdsa in bench/bench.fk: keys from
        # the seeds, a deterministic pure signature (empty context) over a
        # 64-byte message.
        cm = bytes([0, 0]) + bytes((i * 131 + 13) & 255 for i in range(64))
        ref = "slh-dsa (Python, mypyc)"
        for name in ("sha2_128s", "shake_128s", "sha2_128f", "shake_128f", "sha2_192s",
                     "shake_192s", "sha2_192f", "shake_192f", "sha2_256s", "shake_256s",
                     "sha2_256f", "shake_256f"):
            par = getattr(slh, name)
            seeds = [bytes((i * 131 + s) & 255 for i in range(par.n)) for s in (21, 22, 23)]
            rounds = 1 if name.endswith("s") else 5

            def keygen(par=par, seeds=seeds):
                return XMSS(par).node(seeds[0], 0, par.h_m, seeds[2], Address(par.d - 1, 0))
            key = (seeds[0], seeds[1], seeds[2], keygen())
            sig = ll.sign(cm, key, par)
            refs[f"slhdsa_{name}/keygen"] = {ref: timed(keygen, rounds)}
            refs[f"slhdsa_{name}/sign"] = {ref: timed(lambda par=par, key=key: ll.sign(cm, key, par), rounds)}
            refs[f"slhdsa_{name}/verify"] = {ref: timed(
                lambda par=par, key=key, sig=sig: ll.verify(cm, sig, (key[2], key[3]), par), 20)}
    except ImportError:
        pass
    return refs


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--freak", required=True)
    ap.add_argument("--freak-src")
    ap.add_argument("--compiler-rev")
    ap.add_argument("--configs", default="llvm:2,llvm:3,c:2,c:3")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--out")
    args = ap.parse_args()
    if args.runs < 1:
        ap.error("--runs must be at least 1")
    args.freak = str(Path(args.freak).resolve())
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(args.out) if args.out else ROOT / "qual" / "out" / stamp
    out_dir.mkdir(parents=True, exist_ok=True)
    configs = [c.split(":") for c in args.configs.split(",")]
    kekkai = {}
    with tempfile.TemporaryDirectory(prefix="kekkai-bench-") as tmp:
        for backend, opt in configs:
            kekkai[f"{backend} O{opt}"] = kekkai_numbers(args, backend, int(opt), tmp)
    refs = reference_numbers()
    report = {"identity": run_qual.identity(args), "unit": "microseconds per operation (best of runs)",
              "kekkai": kekkai, "references": refs, "runs": args.runs}
    (out_dir / "bench.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    ref_names = sorted({n for r in refs.values() for n in r})
    cols = list(kekkai) + ref_names
    lines = ["| operation | " + " | ".join(cols) + " |", "|---" * (len(cols) + 1) + "|"]
    for op in next(iter(kekkai.values())):
        cells = [f"{kekkai[c].get(op, float('nan')):,.0f}" for c in kekkai]
        cells += [f"{refs.get(op, {})[n]:,.1f}" if n in refs.get(op, {}) else "–" for n in ref_names]
        lines.append(f"| {op} | " + " | ".join(cells) + " |")
    ident = report["identity"]
    md = (f"# Kekkai performance ({stamp})\n\nMicroseconds per operation, best of {args.runs} runs. "
          f"kekkai {ident.get('kekkai_rev', '?')[:12]}, freak {ident.get('freak_version', '?')}, "
          f"{ident.get('cpu', {}).get('model', '?')}.\n\n" + "\n".join(lines) + "\n")
    (out_dir / "bench.md").write_text(md, encoding="utf-8")
    print(md)
    print(f"-> {out_dir}")


if __name__ == "__main__":
    main()
