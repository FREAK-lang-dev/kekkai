#!/usr/bin/env python3
"""Differential verification against independent implementations (plan §6 layer B).

fips202  Random messages and output lengths, hashed by two independent
         references, CPython's hashlib (OpenSSL's Keccak) and PyCryptodome
         (its own C Keccak), then checked by Kekkai's tests/sha3_test.fk.
         The references must agree with each other first: a disagreement is
         reported as such and investigated against FIPS 202, never settled
         by majority vote.
mlkem    See --help of that subcommand (added with Slice 2).

The seed is printed and recorded so any run can be replayed:

    python3 -I qual/ref/differential.py fips202 --freak /path/to/freak --cases 2000
    python3 -I qual/ref/differential.py fips202 --freak ... --seed 1234 --backend c --opt 3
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


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="mode", required=True)
    f = sub.add_parser("fips202", help="SHA-3 / SHAKE against hashlib + PyCryptodome")
    f.add_argument("--freak", required=True)
    f.add_argument("--cases", type=int, default=1200)
    f.add_argument("--seed", type=int)
    f.add_argument("--backend", default="llvm", choices=("llvm", "c"))
    f.add_argument("--opt", type=int, default=2)
    args = ap.parse_args()
    if args.mode == "fips202":
        return fips202(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
