#!/usr/bin/env python3
"""Known-answer file for kekkai::sigfmt (docs/signature-format.md).

Builds vectors/sigfmt-kat.txt from the format's specification alone,
with other implementations doing the cryptography: pyca/cryptography for
Ed25519 and deterministic ECDSA (RFC 6979), dilithium-py for ML-DSA
(each signature also verified by pyca), slh-dsa for SLH-DSA. Nothing
here calls Kekkai, so tests/sigfmt_test.fk checks Kekkai against an
independent reading of the format.

Keys come from fixed labels, signatures are deterministic, so the file
is the same on every run: `--check` rebuilds it and compares.

Line format (hex, "-" for empty):
    name alg public_envelope secret_envelope ctx msg signature_envelope

Needs: pip install cryptography dilithium-py slh-dsa
"""
import argparse
import hashlib
import sys
from pathlib import Path

VERSION = 1
HEAD_PK, HEAD_SK, HEAD_SG = b"KKPK", b"KKSK", b"KKSG"
DOMAIN = b"kekkai/sig"

SLH = ["sha2_128s", "shake_128s", "sha2_128f", "shake_128f", "sha2_192s", "shake_192s",
       "sha2_192f", "shake_192f", "sha2_256s", "shake_256s", "sha2_256f", "shake_256f"]
SLH_TITLE = ["SHA2-128s", "SHAKE-128s", "SHA2-128f", "SHAKE-128f", "SHA2-192s", "SHAKE-192s",
             "SHA2-192f", "SHAKE-192f", "SHA2-256s", "SHAKE-256s", "SHA2-256f", "SHAKE-256f"]

ALGS = ([("Ed25519", 0x0101), ("ECDSA-P256-SHA256", 0x0201), ("ECDSA-P384-SHA384", 0x0202),
         ("ML-DSA-44", 0x0301), ("ML-DSA-65", 0x0302), ("ML-DSA-87", 0x0303)]
        + [("SLH-DSA-" + t, 0x0401 + i) for i, t in enumerate(SLH_TITLE)])


def envelope(magic, alg, body):
    return magic + bytes([VERSION, 0, alg >> 8, alg & 0xFF]) + body


def signed_message(alg, ctx, msg):
    """M* = "kekkai/sig" | 0 | version | alg (2) | len(ctx) | ctx | msg"""
    assert len(ctx) <= 255
    return DOMAIN + bytes([0, VERSION, alg >> 8, alg & 0xFF, len(ctx)]) + ctx + msg


def stream(label, n):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(f"kekkai sigfmt kat {label} {i}".encode()).digest()
        i += 1
    return out[:n]


def keys_and_sign(name, alg, ctx, msg):
    """(raw public, raw secret, raw signature over M*)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, utils
    m = signed_message(alg, ctx, msg)
    if alg == 0x0101:
        seed = stream(name, 32)
        key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        pk = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return pk, seed, key.sign(m)
    if alg in (0x0201, 0x0202):
        curve, h, nb = (ec.SECP256R1(), hashes.SHA256(), 32) if alg == 0x0201 else (ec.SECP384R1(), hashes.SHA384(), 48)
        d = int.from_bytes(stream(name, nb), "big")
        key = ec.derive_private_key(d, curve)
        pk = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        r, s = utils.decode_dss_signature(key.sign(m, ec.ECDSA(h, deterministic_signing=True)))
        return pk, d.to_bytes(nb, "big"), r.to_bytes(nb, "big") + s.to_bytes(nb, "big")
    if 0x0301 <= alg <= 0x0303:
        from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
        d = (ML_DSA_44, ML_DSA_65, ML_DSA_87)[alg - 0x0301]
        pyk = (mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey)[alg - 0x0301]
        xi = stream(name, 32)
        pk, sk = d.key_derive(xi)
        sig = d.sign(sk, m, b"", deterministic=True)
        pyca = pyk.from_seed_bytes(xi).public_key()
        if pyca.public_bytes_raw() != pk:
            sys.exit(f"{name}: pyca and dilithium-py derive different keys")
        pyca.verify(sig, m)  # raises if pyca refuses it
        return pk, sk, sig
    import slhdsa as slh
    from slhdsa.lowlevel import slhdsa as ll
    from slhdsa.lowlevel.xmss import XMSS
    from slhdsa.lowlevel.addresses import Address
    par = getattr(slh, SLH[alg - 0x0401])
    n = par.n
    seeds = stream(name, 3 * n)
    a, b, p = seeds[:n], seeds[n:2 * n], seeds[2 * n:]
    root = XMSS(par).node(a, 0, par.h_m, p, Address(par.d - 1, 0))
    key = (a, b, p, root)
    sig = ll.sign(bytes([0, 0]) + m, key, par)  # pure, empty context, deterministic
    if slh.SecretKey(key, par).sign_pure(m, False, b"") != sig:
        sys.exit(f"{name}: slh-dsa's pure interface disagrees with M' built here")
    if not ll.verify(bytes([0, 0]) + m, sig, (p, root), par):
        sys.exit(f"{name}: slh-dsa refuses its own signature")
    return p + root, a + b + p + root, sig


def build():
    ctx_lens, msg_lens = (0, 1, 7, 32, 255), (0, 3, 64, 200)
    lines = []
    for i, (name, alg) in enumerate(ALGS):
        ctx = stream(name + " ctx", ctx_lens[i % len(ctx_lens)])
        msg = stream(name + " msg", msg_lens[i % len(msg_lens)])
        pk, sk, sig = keys_and_sign(name, alg, ctx, msg)
        f = lambda x: x.hex() or "-"
        lines.append(" ".join([name, f"{alg:04x}", f(envelope(HEAD_PK, alg, pk)), f(envelope(HEAD_SK, alg, sk)),
                               f(ctx), f(msg), f(envelope(HEAD_SG, alg, sig))]))
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(Path(__file__).resolve().parents[2] / "vectors" / "sigfmt-kat.txt"))
    ap.add_argument("--check", action="store_true", help="rebuild and compare instead of writing")
    args = ap.parse_args()
    text = build()
    if args.check:
        same = Path(args.out).read_text() == text
        print("sigfmt-kat: " + ("matches" if same else "DIFFERS from a fresh build"))
        return 0 if same else 1
    Path(args.out).write_text(text)
    print(f"wrote {args.out}: {len(ALGS)} algorithms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
