#!/usr/bin/env python3
"""Kekkai qualification runner (implementation plan §6, layers A, C, D, E).

Builds and runs every Kekkai test on each compiler configuration in the
matrix, plus the checks that can't run inside a FREAK test:

* traps     qual/traps/*.fk must stop the program (overflow, division by
            zero, out-of-range index, use after release), on every config.
* entropy   tests/entropy_test.fk run with the OS generator forced to fail
            (qual/entropy/*.c through LD_PRELOAD) must stop between BEFORE
            and AFTER. Linux only.
* ct-shape  the branch-free helpers (kekkai::core, mlkem, aesblock, blake2block; see
            BRANCH_FREE) are disassembled from each
            config's binary; the only conditional branches allowed are the
            overflow-trap edges the checked arithmetic adds (a jump to a
            call of the runtime's integer-failure exit). x86-64.

Every result is tagged with the qualification identity (docs/qualification.md):
compiler revision, backend, optimization level, target, CPU features,
toolchain and runtime API. A check that can't run here is reported as
"not testable" with the reason and fails the run unless --allow-untestable
is given: a skipped check never counts as a pass.

Usage (from the kekkai checkout):
    python3 -I qual/run_qual.py --freak /path/to/freak --freak-src /path/to/Freak-lang
    python3 -I qual/run_qual.py --freak ... --backends llvm --opts 2 --only capability
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
QUAL = ROOT / "qual"
ANSI = re.compile(r"\x1b\[[0-9;]*m")

# kekkai::core helpers that must compile to straight-line code. Their only
# allowed conditional branch is the overflow trap of checked arithmetic.
# [tests] entries that are not pass/fail tests (qual/bench.py runs them).
NOT_TESTS = ("bench",)
# module -> ([tests] binary that calls every helper, helpers). The mlkem
# group is the straight-line arithmetic secrets go through (Barrett reduce
# and divide, Compress_d); loops over public bounds are not listed.
BRANCH_FREE = {
    "core": ("capability", (
        "kk_lsr", "kk_rotl", "kk_u64", "kk_ct_nonzero_mask", "kk_ct_eq_mask",
        "kk_ct_lt_mask", "kk_ct_select")),
    "mlkem": ("mlkem", (
        "kk_q_reduce", "kk_q_add", "kk_q_sub", "kk_q_mul", "kk_q_div",
        "kk_compress", "kk_decompress",
        "kk_pack4", "kk_p_mulz", "kk_p_addw", "kk_p_subw")),
    # The AES S-box circuit and transposition (SubWord), the round-key
    # bitslicing, and the unrolled GHASH multiply. The CTR loop around the
    # same generated circuit loops on public lengths, so it isn't listed.
    "aesblock": ("gcm", ("kk_aes_sub_word", "kk_aes_round_key", "kk_ghash_mul")),
    # BLAKE2b compression and Argon2's G, generated whole (the list reads
    # and writes are at public offsets).
    "blake2block": ("argon2", ("kk_blake2b_compress", "kk_argon2_g", "kk_argon2_gx")),
    # GF(2^255 - 19) and the Ed25519 point formulas, generated straight-line.
    # The ladder and the scalar multiplications loop on public counters
    # around the same circuits, so they aren't listed.
    "fe25519": ("ed25519", (
        "kk_fe_mul", "kk_fe_sq", "kk_fe_add", "kk_fe_sub", "kk_fe_neg",
        "kk_fe_frombytes", "kk_fe_tolist", "kk_ge_add", "kk_ge_double")),
    # P-256 / P-384: GF(p) and GF(n) arithmetic generated straight-line, the
    # point formulas (complete, and the Jacobian doubling with its
    # conversions), the masked table select and the fixed
    # inversion chains (sequences of calls at public offsets). The window
    # loop of the scalar multiplication loops on public counters, so it
    # isn't listed.
    "p256": ("ecdsa", tuple(f"kk_p256_{h}" for h in (
        "f_mul", "f_sq", "f_add", "f_sub", "f_frombytes", "f_tolist", "f_inv",
        "n_mul", "n_add", "n_frombytes", "n_tolist", "n_inv", "add",
        "select", "tojac", "jdouble", "fromjac"))),
    "p384": ("ecdsa", tuple(f"kk_p384_{h}" for h in (
        "f_mul", "f_sq", "f_add", "f_sub", "f_frombytes", "f_tolist", "f_inv",
        "n_mul", "n_add", "n_frombytes", "n_tolist", "n_inv", "add",
        "select", "tojac", "jdouble", "fromjac"))),
    # ML-DSA arithmetic mod q that secrets pass through: Montgomery and
    # reduce32 reductions, freeze and centering, Decompose / LowBits and
    # MakeHint (branch-free, in the reference's form). The NTT passes and
    # the norm checks loop on public counters around the same arithmetic,
    # so they aren't listed.
    "mldsa": ("mldsa", tuple(f"kk_dl_{h}" for h in (
        "mont", "reduce", "caddq", "freeze", "center", "decompose",
        "lowbits", "make_hint"))),
    # SLH-DSA's H for the SHA2 sets: one SHA-256 or SHA-512 block, generated
    # straight-line (tools/gen_slh.py). F and the WOTS+ chains loop on the
    # public chain counters and the SHAKE functions on Keccak's round
    # counter around the same kind of circuit, so they aren't listed.
    "slhchain": ("slhdsa", ("kk_slh_h256_16", "kk_slh_h512_24", "kk_slh_h512_32")),
}
# An x86 conditional jump: mnemonic and target address.
X86_JCC = re.compile(r"^\s*[0-9a-f]+:\s+(j(?!mp\b)[a-z]+)\s+([0-9a-f]+)\b")
# A conditional jump is an overflow-trap edge when the block it jumps to
# calls the runtime's integer-failure exit within this many instructions.
# (LLVM emits `jo`; the C backend at -O0 tests a seto byte and emits `jne`.)
TRAP_CALL = re.compile(r"\bcall\b.*<(__freak_int_fail|__freak_int_\w*fail\w*)>")
TRAP_WINDOW = 8
# Unconditional jumps followed from a trap edge to the shared call block.
TRAP_HOPS = 3
X86_CONTROL = re.compile(r"^\s*[0-9a-f]+:\s+(j[a-z]+|call|ret)\b")
X86_JMP = re.compile(r"^\s*[0-9a-f]+:\s+jmp\s+([0-9a-f]+)\b")
# Every test switch is an environment variable with this prefix
# (differential replays such as KEKKAI_MLDSA_FILE, full-vector runs).
# The gate removes them all, so only the pinned suites earn a pass.
TEST_SWITCH_PREFIX = "KEKKAI_"
# Per-run limits: a hung program fails instead of stalling the run.
BUILD_TIMEOUT_S = 600
RUN_TIMEOUT_S = 1800


def run(cmd, cwd=None, env=None, timeout=RUN_TIMEOUT_S):
    started = time.monotonic()
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                           errors="replace", timeout=timeout)
        code, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        # The captured streams may be bytes even with text=True: decode
        # them before appending the marker.
        out, err = e.stdout or "", e.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        code, err = None, err + "\n[timeout]"
    return code, out, err, round((time.monotonic() - started) * 1000)


def first_line(cmd):
    try:
        return ANSI.sub("", subprocess.run(cmd, capture_output=True, text=True,
                                           timeout=60).stdout).strip().splitlines()[0]
    except Exception as e:  # noqa: BLE001 - identity is best effort, recorded as such
        return f"unavailable ({e.__class__.__name__})"


def cpu_identity():
    model, flags = platform.processor() or "unknown", []
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        text = cpuinfo.read_text(errors="replace")
        m = re.search(r"^model name\s*:\s*(.+)$", text, re.M)
        if m:
            model = m.group(1).strip()
        m = re.search(r"^(flags|Features)\s*:\s*(.+)$", text, re.M)
        if m:
            flags = sorted(set(m.group(2).split()))
    interesting = [f for f in flags if f in (
        "aes", "pclmulqdq", "sha_ni", "avx", "avx2", "avx512f", "bmi1", "bmi2",
        "adx", "rdrand", "rdseed", "sse4_1", "sse4_2", "pmull", "sha2", "sha3")]
    return {
        "model": model,
        "features": interesting,
        "all_features_sha256": hashlib.sha256(" ".join(flags).encode()).hexdigest(),
    }


def git_rev(path):
    if not path:
        return None
    code, out, _, _ = run(["git", "-C", str(path), "rev-parse", "HEAD"], timeout=60)
    if code != 0:
        return None
    dirty = run(["git", "-C", str(path), "status", "--porcelain", "--untracked-files=no"],
                timeout=60)[1].strip() != ""
    return out.strip() + ("+dirty" if dirty else "")


def identity(args):
    runtime_api = None
    if args.freak_src:
        marker = Path(args.freak_src) / "freakc" / "runtime" / "freak_runtime_api"
        if marker.exists():
            runtime_api = marker.read_text().strip()
    return {
        "kekkai_rev": git_rev(ROOT),
        "freak_version": first_line([args.freak, "version"]),
        "compiler_rev": git_rev(args.freak_src) or args.compiler_rev or "unrecorded",
        "runtime_api": runtime_api or "unrecorded",
        "clang": first_line(["clang", "--version"]),
        "target": first_line(["clang", "-dumpmachine"]),
        "os": f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
        "cpu": cpu_identity(),
        "runtime_config": {k: os.environ[k] for k in sorted(os.environ)
                           if k.startswith("FREAK_")},
        "c_build_flags": c_build_flags("c"),
    }


def manifest_tests():
    """[tests] of hangar.toml, in file order: name -> relative path."""
    tests, section = {}, None
    for raw in (ROOT / "hangar.toml").read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("["):
            section = line
            continue
        if section == "[tests]" and "=" in line:
            name, value = (part.strip() for part in line.split("=", 1))
            tests[name] = value.strip('"')
    return tests


def c_build_flags(backend):
    """Extra `freak build` flags. C builds on Linux go without debug info:
    FREAK 0.16.1 gives clang a fixed 120 s, and -g doubles clang's time on
    the generated whole-formula code (tests/sigfmt_test.fk, which links
    every algorithm, takes about 66 s at C -O2 without it and more than
    120 s with it on a 4-vCPU container). Debug info doesn't change the
    machine code the checks look at; symbols stay for the shape check."""
    if backend == "c" and sys.platform.startswith("linux"):
        return ["--no-clang-debug"]
    return []


def build(args, source, output, backend, opt, cwd):
    cmd = [args.freak, "build", str(source), f"--{backend}", f"--opt={opt}",
           f"--output={output}"] + c_build_flags(backend)
    env = dict(os.environ, FREAK_PLAIN="1")
    code, out, err, ms = run(cmd, cwd=cwd, env=env, timeout=BUILD_TIMEOUT_S)
    log = ANSI.sub("", out + err)
    return code == 0 and Path(output).exists(), ms, log[-4000:]


def check_tests(args, cfg, workdir, results, binaries):
    for name, rel in manifest_tests().items():
        if args.only and name not in args.only:
            continue
        if name in NOT_TESTS:
            continue
        exe = workdir / f"test_{name}"
        ok, bms, log = build(args, rel, exe, cfg["backend"], cfg["opt"], ROOT)
        entry = {"check": f"test:{name}", **cfg, "build_ms": bms}
        if not ok:
            results.append({**entry, "status": "fail", "detail": "build failed",
                            "log": log})
            continue
        binaries[name] = exe
        code, out, err, ms = run([str(exe)], cwd=ROOT)
        status = "pass" if code == 0 and err.strip() == "" else "fail"
        results.append({**entry, "status": status, "run_ms": ms, "exit": code,
                        "stdout_tail": out[-1500:], "stderr_tail": err[-1500:]})


def check_traps(args, cfg, workdir, results):
    trap_dir = workdir / "traps"
    trap_dir.mkdir(exist_ok=True)
    for source in sorted((QUAL / "traps").glob("*.fk")):
        text = source.read_text(encoding="utf-8")
        m = re.search(r"^-- expect-stderr:\s*(.+)$", text, re.M)
        pattern = re.compile(m.group(1).strip()) if m else None
        # Built outside the package: traps test the compiler, not Kekkai.
        local = trap_dir / source.name
        shutil.copyfile(source, local)
        exe = trap_dir / source.stem
        ok, bms, log = build(args, local.name, exe, cfg["backend"], cfg["opt"], trap_dir)
        entry = {"check": f"trap:{source.stem}", **cfg, "build_ms": bms}
        if not ok:
            results.append({**entry, "status": "fail", "detail": "build failed", "log": log})
            continue
        code, out, err, ms = run([str(exe)], cwd=trap_dir)
        stopped = code not in (0, None) and "BEFORE" in out and "AFTER" not in out
        matched = pattern is None or bool(pattern.search(err))
        results.append({**entry, "status": "pass" if stopped and matched else "fail",
                        "exit": code, "run_ms": ms, "stdout_tail": out[-500:],
                        "stderr_tail": err[-500:],
                        "detail": None if stopped and matched else
                        ("program did not stop" if not stopped else "unexpected message")})


def entropy_shims(workdir):
    built = {}
    cc = shutil.which("cc") or shutil.which("clang")
    for source in sorted((QUAL / "entropy").glob("*.c")):
        lib = workdir / f"lib{source.stem}.so"
        code, _, err, _ = run([cc, "-shared", "-fPIC", "-O2", "-o", str(lib), str(source), "-ldl"],
                              timeout=BUILD_TIMEOUT_S)
        built[source.stem] = (lib if code == 0 else None, err[-800:])
    return built


def check_entropy(args, cfg, workdir, results, binaries, shims):
    exe = binaries.get("entropy")
    if exe is None:
        results.append({"check": "entropy:fail-closed", **cfg, "status": "not testable",
                        "detail": "entropy test binary missing (build failed or filtered)"})
        return
    if platform.system() != "Linux":
        results.append({"check": "entropy:fail-closed", **cfg, "status": "not testable",
                        "detail": f"LD_PRELOAD shims are Linux-only (this is {platform.system()})"})
        return
    for name, (lib, err) in shims.items():
        entry = {"check": f"entropy:{name}", **cfg}
        if lib is None:
            results.append({**entry, "status": "fail", "detail": "shim failed to build",
                            "log": err})
            continue
        env = dict(os.environ, LD_PRELOAD=str(lib))
        code, out, err, ms = run([str(exe)], cwd=ROOT, env=env)
        if "kekkai-entropy-shim:" not in err:
            results.append({**entry, "status": "not testable", "exit": code,
                            "detail": "shim never intercepted the OS generator "
                                      "(static libc or direct syscall?)",
                            "stderr_tail": err[-500:]})
            continue
        stopped = code not in (0, None) and "BEFORE" in out and "AFTER" not in out
        reported = "secure random source failed" in err
        results.append({**entry, "status": "pass" if stopped and reported else "fail",
                        "exit": code, "run_ms": ms, "stdout_tail": out[-500:],
                        "stderr_tail": err[-500:]})


def disassembly_by_symbol(exe):
    code, out, err, _ = run(["objdump", "-d", "--no-show-raw-insn", str(exe)])
    if code != 0:
        return None, err
    functions, current = {}, None
    for line in out.splitlines():
        m = re.match(r"^[0-9a-f]+ <(.+)>:$", line)
        if m:
            current = m.group(1)
            functions[current] = []
        elif current is not None and line.strip():
            functions[current].append(line)
    return functions, ""


def reaches_trap(body, by_address, target):
    """True when the straight-line block at `target` ends in a call to the
    integer-failure exit, following unconditional jumps inside the function
    (LLVM shares one call block between several trap edges). A block is
    read up to TRAP_WINDOW instructions or its first control transfer."""
    for _ in range(TRAP_HOPS):
        start = next((i for a, i in by_address.items() if int(a, 16) == int(target, 16)), None)
        if start is None:
            return False
        jump = None
        for line in body[start:start + TRAP_WINDOW]:
            if TRAP_CALL.search(line):
                return True
            jump = X86_JMP.match(line)
            if jump or X86_CONTROL.match(line):
                break
        if jump is None:
            return False
        target = jump.group(1)
    return False


# A list parameter is retained on entry and released on exit; the exit
# tests the handle (a public value: which list, never what it holds) for
# null before the release call. Only that exact shape is exempt:
#   test %R,%R ; je SKIP ; mov %R,%rdi ; <epilogue> ; call/jmp release
# (or jne to the release side), where <epilogue> is only stack-pointer
# adds and pops; the `mov` is absent when %R is %rdi itself, and a load of
# another register may sit between the test and the jump. The skip side
# must not release %R: it may only be the epilogue, `ret`, or the next
# handle's exit in a chain of them (a load into %rdi, test, je/jne and the
# release of a different handle), within the window.
RELEASE_CALL = re.compile(r"^\s*[0-9a-f]+:\s+(call|jmp)\s+[0-9a-f]+\s+<freak_v3_array_release>\s*$")
HANDLE_TEST = re.compile(r"^\s*[0-9a-f]+:\s+test\s+(%\w+),\1\s*$")
EPILOGUE = re.compile(r"^\s*[0-9a-f]+:\s+(pop\s+%\w+|add\s+\$0x[0-9a-f]+,%rsp)\s*$")
RELEASE_WINDOW = 10
SCHEDULED_LOADS = 2
HANDLE_LOAD = re.compile(r"^\s*[0-9a-f]+:\s+mov\s+[^,]+,(%\w+)\s*$")
LEGACY_REGS = {name: base for base, names in {
    "a": ("rax", "eax", "ax", "al", "ah"), "b": ("rbx", "ebx", "bx", "bl", "bh"),
    "c": ("rcx", "ecx", "cx", "cl", "ch"), "d": ("rdx", "edx", "dx", "dl", "dh"),
    "si": ("rsi", "esi", "si", "sil"), "di": ("rdi", "edi", "di", "dil"),
    "bp": ("rbp", "ebp", "bp", "bpl"), "sp": ("rsp", "esp", "sp", "spl"),
}.items() for name in names}


def reg_family(reg):
    """The 64-bit register a register name writes (%edi, %dil -> di;
    %r12d -> r12): a write to any alias changes the tested handle."""
    name = reg.lstrip("%")
    if name in LEGACY_REGS:
        return LEGACY_REGS[name]
    return re.sub(r"^(r(?:[89]|1[0-5]))[dwb]?$", r"\1", name)


def releases_handle(body, start, reg):
    """body[start] is `mov reg,%rdi`, then only epilogue instructions, then
    the array-release call or tail jump, within RELEASE_WINDOW lines."""
    if start >= len(body):
        return False
    if reg != "%rdi":
        if not re.match(rf"^\s*[0-9a-f]+:\s+mov\s+{re.escape(reg)},%rdi\s*$", body[start]):
            return False
        start += 1
    for line in body[start:start + RELEASE_WINDOW]:
        if RELEASE_CALL.match(line):
            return True
        if not EPILOGUE.match(line):
            return False
    return False


def is_handle_release_edge(body, by_address, index, target):
    """A je/jne right after `test %R,%R` whose release side passes exactly %R
    to the array release (releases_handle) and whose other side doesn't
    release within the window."""
    # The scheduler may put up to SCHEDULED_LOADS plain `mov` loads (no
    # flags) into other registers between the test and the jump.
    m, loads = None, []
    for back in range(1, SCHEDULED_LOADS + 2):
        if index - back < 0:
            break
        m = HANDLE_TEST.match(body[index - back])
        if m is not None:
            break
        load = HANDLE_LOAD.match(body[index - back])
        if load is None:
            break
        loads.append(reg_family(load.group(1)))
    if m is not None and reg_family(m.group(1)) in loads:
        m = None
    if m is None or target not in by_address:
        return False
    jcc = X86_JCC.match(body[index]).group(1)
    taken, fall = by_address[target], index + 1
    release_side, skip_side = (fall, taken) if jcc == "je" else (taken, fall)
    if not releases_handle(body, release_side, m.group(1)):
        return False
    if jcc == "je" and skips_one_release(body, release_side, skip_side, m.group(1)):
        return True
    return skip_side_keeps_handle(body, skip_side, m.group(1))


def skips_one_release(body, release_side, skip_side, reg):
    """Mid-function release of a call argument (C backend): the jump lands
    on the instruction right after `[mov %R,%rdi ;] call release`, so both
    sides run the same code from there and differ only by that release."""
    after = release_side + (0 if reg == "%rdi" else 1)
    call = RELEASE_CALL.match(body[after]) if after < len(body) else None
    if call is None or call.group(1) != "call" or skip_side != after + 1:
        return False
    # With the handle tested in %rdi itself, the joined code must not
    # release %rdi again (it would release the tested handle on the skip side).
    return reg != "%rdi" or skip_side >= len(body) or not RELEASE_CALL.match(body[skip_side])


SKIP_LOAD_RDI = re.compile(r"^\s*[0-9a-f]+:\s+mov\s+(\S+),%rdi\s*$")
SKIP_TEST = re.compile(r"^\s*[0-9a-f]+:\s+test\s+%\w+,%\w+\s*$")
SKIP_JCC = re.compile(r"^\s*[0-9a-f]+:\s+j(e|ne)\s+[0-9a-f]+\b")
RET = re.compile(r"^\s*[0-9a-f]+:\s+ret\b")
# The return value computed between the last release and the epilogue: a
# compare, a setcc or a move into %eax/%al (C backend, bool results).
RETURN_VALUE = re.compile(r"^\s*[0-9a-f]+:\s+(cmp[a-z]?\s+\S+|set[a-z]+\s+%al|"
                          r"movz[a-z]*\s+%al,%eax|mov[a-z]?\s+\S+,%(?:e|r)ax)\s*$")
# A chain of exits for a few list parameters is longer than one exit.
SKIP_WINDOW = 4 * RELEASE_WINDOW


def skip_side_keeps_handle(body, start, reg):
    """The skip side of a handle-release edge never releases the tested
    handle `reg`: only the epilogue, `ret`, or another handle's release exit
    (load into %rdi, test, je/jne, release of a different value) may follow,
    and it must end in `ret` or a release tail jump within SKIP_WINDOW."""
    rdi_holds = reg == "%rdi"
    for line in body[start:start + SKIP_WINDOW]:
        if RET.match(line):
            return True
        call = RELEASE_CALL.match(line)
        if call:
            if rdi_holds:
                return False
            if call.group(1) == "jmp":
                return True
            continue
        load = SKIP_LOAD_RDI.match(line)
        if load:
            rdi_holds = load.group(1) == reg
            continue
        if (EPILOGUE.match(line) or SKIP_TEST.match(line) or SKIP_JCC.match(line)
                or RETURN_VALUE.match(line)):
            continue
        return False
    return False


def self_check_branch_classifier():
    """The exemption must take the C backend's handle-release exit and
    nothing that only looks like it."""
    def body(*lines):
        return [f"   {0x100 + 4 * k:x}:\t{text}" for k, text in enumerate(lines)]
    release = "jmp    9000 <freak_v3_array_release>"
    good = body("test   %rbx,%rbx", "je     118", "mov    %rbx,%rdi", "add    $0x18,%rsp",
                "pop    %rbx", release, "pop    %rbx", "ret")
    assert classify_branches(good) == ([], []), "handle-release exit must be exempt"
    # CodeRabbit's counterexample: the tested scalar isn't the released handle.
    other_reg = body("test   %eax,%eax", "je     108", "xor    %edx,%edx", "mov    %rbx,%rdi",
                     "call   9000 <freak_v3_array_release>", "ret")
    assert classify_branches(other_reg)[1] == ["je"], "a different tested register must count"
    wrong_reg = body("test   %rcx,%rcx", "je     118", "mov    %rbx,%rdi", "add    $0x18,%rsp",
                     "pop    %rbx", release, "pop    %rbx", "ret")
    assert classify_branches(wrong_reg)[1] == ["je"], "the released handle must be the tested one"
    work = body("test   %rbx,%rbx", "je     118", "mov    %rbx,%rdi", "xor    %rax,%r12",
                "pop    %rbx", release, "pop    %rbx", "ret")
    assert classify_branches(work)[1] == ["je"], "only epilogue instructions may sit before the release"
    both = body("test   %rbx,%rbx", "je     110", "mov    %rbx,%rdi", release,
                "mov    %rbx,%rdi", release)
    assert classify_branches(both)[1] == ["je"], "the skip side must not release"
    # The C backend's exit for three list parameters at -O3: two handles
    # loaded straight into %rdi, the last one released by a tail jump.
    chain = body("mov    0x28(%rsp),%rdi", "test   %rdi,%rdi", "je     110",
                 "call   9000 <freak_v3_array_release>", "mov    0x30(%rsp),%rdi",
                 "test   %rdi,%rdi", "je     120", "call   9000 <freak_v3_array_release>",
                 "test   %r14,%r14", "je     138", "mov    %r14,%rdi", "add    $0x98,%rsp",
                 "pop    %rbx", release, "add    $0x98,%rsp", "pop    %rbx", "ret")
    assert classify_branches(chain) == ([], []), "a chain of handle-release exits must be exempt"
    # The next handle's load scheduled between the test and the jump.
    sched = body("mov    0x338(%rsp),%rdi", "test   %rdi,%rdi", "mov    0x330(%rsp),%rbx",
                 "je     114", "call   9000 <freak_v3_array_release>", "test   %rbx,%rbx",
                 "je     12c", "mov    %rbx,%rdi", "add    $0x98,%rsp", "pop    %rbx", release,
                 "add    $0x98,%rsp", "pop    %rbx", "ret")
    assert classify_branches(sched) == ([], []), "a load between test and jump is allowed"
    two = body("test   %r14,%r14", "mov    0x18(%rsp),%r13", "mov    0x20(%rsp),%rbp",
               "je     118", "mov    %r14,%rdi", "call   9000 <freak_v3_array_release>",
               "mov    %r15,%rdi")
    assert classify_branches(two) == ([], []), "two loads between test and jump are allowed"
    three = body("test   %r14,%r14", "mov    0x18(%rsp),%r13", "mov    0x20(%rsp),%rbp",
                 "mov    0x28(%rsp),%rbx", "je     11c", "mov    %r14,%rdi",
                 "call   9000 <freak_v3_array_release>", "mov    %r15,%rdi")
    assert classify_branches(three)[1] == ["je"], "at most two scheduled loads"
    clobber2 = body("test   %r14,%r14", "mov    0x18(%rsp),%r14d", "mov    0x20(%rsp),%rbp",
                    "je     118", "mov    %r14,%rdi", "call   9000 <freak_v3_array_release>",
                    "mov    %r15,%rdi")
    assert classify_branches(clobber2)[1] == ["je"], "no scheduled load may replace the handle"
    clobber = body("test   %rdi,%rdi", "mov    0x330(%rsp),%rdi", "je     110",
                   "call   9000 <freak_v3_array_release>", "ret")
    assert classify_branches(clobber)[1] == ["je"], "the load must not replace the tested handle"
    # CodeRabbit's counterexample: a write to %edi is a write to %rdi.
    alias = body("test   %rdi,%rdi", "mov    $0x1,%edi", "je     110",
                 "call   9000 <freak_v3_array_release>", "ret")
    assert classify_branches(alias)[1] == ["je"], "a partial-register write replaces the handle"
    alias12 = body("test   %r12,%r12", "mov    0x8(%rsp),%r12d", "je     118", "mov    %r12,%rdi",
                   "add    $0x18,%rsp", release, "ret")
    assert classify_branches(alias12)[1] == ["je"], "%r12d is %r12"
    # The skip side reaches a release of the tested handle (%rdi kept).
    keep = body("mov    0x28(%rsp),%rdi", "test   %rdi,%rdi", "je     110",
                "call   9000 <freak_v3_array_release>", "call   9000 <freak_v3_array_release>", "ret")
    assert classify_branches(keep)[1] == ["je"], "the skip side must not release the tested handle"
    # Work on the skip side (not epilogue / another exit) counts.
    busy = body("test   %rbx,%rbx", "je     110", "mov    %rbx,%rdi", release,
                "xor    %rax,%r12", "ret")
    assert classify_branches(busy)[1] == ["je"], "the skip side may only be an exit"
    # A bool result computed on the skip side before the epilogue.
    retval = body("test   %rbp,%rbp", "je     110", "mov    %rbp,%rdi",
                  "call   9000 <freak_v3_array_release>", "cmpq   $0x10000000,0x78(%rsp)",
                  "setae  %al", "add    $0xf8,%rsp", "pop    %rbp", "ret")
    assert classify_branches(retval) == ([], []), "a return value may be computed on the skip side"
    store = body("test   %rbp,%rbp", "je     110", "mov    %rbp,%rdi", release,
                 "mov    %rax,0x8(%rsp)", "ret")
    assert classify_branches(store)[1] == ["je"], "only %eax/%al results, no stores"
    # A call argument released mid-function: the jump lands right after it.
    mid = body("call   8000 <kk_p256_f_sq>", "test   %rbx,%rbx", "je     114",
               "mov    %rbx,%rdi", "call   9000 <freak_v3_array_release>",
               "test   %r12,%r12", "je     124", "mov    %r12,%rdi",
               "call   9000 <freak_v3_array_release>", "mov    %r15,%rdi")
    assert classify_branches(mid) == ([], []), "a skipped mid-function release must be exempt"
    past = body("test   %rbx,%rbx", "je     114", "mov    %rbx,%rdi",
                "call   9000 <freak_v3_array_release>", "xor    %rax,%r12", "mov    %r15,%rdi")
    assert classify_branches(past)[1] == ["je"], "the jump must land right after the release"
    tail = body("test   %rbx,%rbx", "je     110", "mov    %rbx,%rdi", release, "xor    %rax,%r12")
    assert classify_branches(tail)[1] == ["je"], "a tail jump is not a skipped call"
    mid_wrong = body("test   %rcx,%rcx", "je     110", "mov    %rbx,%rdi",
                     "call   9000 <freak_v3_array_release>", "mov    %r15,%rdi")
    assert classify_branches(mid_wrong)[1] == ["je"], "the skipped release must be the tested handle"


def classify_branches(body):
    """Conditional jumps of one function: (overflow-trap edges, others).
    Handle-release edges (is_handle_release_edge) count as neither."""
    by_address = {}
    for index, line in enumerate(body):
        m = re.match(r"^\s*([0-9a-f]+):", line)
        if m:
            by_address[m.group(1)] = index
    traps, other = [], []
    for index, line in enumerate(body):
        m = X86_JCC.match(line)
        if not m:
            continue
        if m.group(1) in ("je", "jne") and is_handle_release_edge(body, by_address, index, m.group(2)):
            continue
        hit = reaches_trap(body, by_address, m.group(2))
        if not hit and m.group(1) == "jno":
            # Inverted overflow test (C backend, tail call on success):
            # the fall-through is the trap block.
            after = re.match(r"^\s*([0-9a-f]+):", body[index + 1]) if index + 1 < len(body) else None
            hit = after is not None and reaches_trap(body, by_address, after.group(1))
        (traps if hit else other).append(m.group(1))
    return traps, other


def check_ct_canary(args, cfg, workdir, results):
    """The ct-shape check must see the canary's secret-dependent loop."""
    entry = {"check": "ct-shape:canary", **cfg}
    if platform.machine() not in ("x86_64", "AMD64") or not shutil.which("objdump"):
        results.append({**entry, "status": "not testable",
                        "detail": f"x86-64 + objdump only (this is {platform.machine()})"})
        return
    canary_dir = workdir / "ct"
    canary_dir.mkdir(exist_ok=True)
    local = canary_dir / "canary.fk"
    shutil.copyfile(QUAL / "ct" / "canary.fk", local)
    exe = canary_dir / "canary"
    ok, bms, log = build(args, local.name, exe, cfg["backend"], cfg["opt"], canary_dir)
    if not ok:
        results.append({**entry, "status": "fail", "detail": "build failed", "log": log})
        return
    functions, err = disassembly_by_symbol(exe)
    names = [n for n in (functions or {}) if n.endswith("kk_canary_secret_loop")]
    if not names:
        results.append({**entry, "status": "not testable",
                        "detail": "canary inlined or objdump failed " + err[-200:]})
        return
    traps, other = classify_branches(functions[names[0]])
    results.append({**entry, "status": "pass" if other else "fail",
                    "overflow_trap_edges": len(traps), "other_branches": other,
                    "detail": None if other else "the check missed a secret-dependent loop"})


def check_ct_shape(args, cfg, results, binaries):
    for module, (test, helpers) in BRANCH_FREE.items():
        if args.only and test not in args.only:
            continue
        check_ct_shape_group(cfg, results, binaries, module, test, helpers)


def check_ct_shape_group(cfg, results, binaries, module, test, helpers):
    entry = {"check": f"ct-shape:kekkai::{module}", **cfg}
    exe = binaries.get(test)
    if exe is None:
        results.append({**entry, "status": "not testable",
                        "detail": f"{test} test binary missing"})
        return
    if platform.machine() not in ("x86_64", "AMD64") or not shutil.which("objdump"):
        results.append({**entry, "status": "not testable",
                        "detail": f"branch classification is x86-64 + objdump only "
                                  f"(this is {platform.machine()})"})
        return
    functions, err = disassembly_by_symbol(exe)
    if functions is None:
        results.append({**entry, "status": "not testable", "detail": f"objdump failed: {err[-300:]}"})
        return
    report, failures = {}, []
    for helper in helpers:
        names = [n for n in functions if n == helper or n.endswith("_" + helper)]
        if not names:
            # Inlined everywhere: no out-of-line body left to inspect.
            report[helper] = {"found": False}
            continue
        body = functions[names[0]]
        traps, other = classify_branches(body)
        report[helper] = {"found": True, "symbol": names[0], "instructions": len(body),
                          "overflow_trap_edges": len(traps), "other_branches": other}
        if other:
            failures.append(f"{helper}: {', '.join(other)}")
    # A pass needs every listed helper inspected: one with no out-of-line
    # body left (inlined everywhere) makes the group "not testable", never
    # a pass by omission. Branches found still fail.
    missing = [h for h, r in report.items() if not r.get("found")]
    status = "fail" if failures else ("not testable" if missing else "pass")
    results.append({**entry, "status": status, "helpers": report,
                    "detail": "; ".join(failures) if failures else
                    (f"no out-of-line body for {', '.join(missing)}" if missing else None)})


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--freak", required=True, help="the freak CLI to qualify")
    ap.add_argument("--freak-src", help="Freak-lang checkout the CLI was built from")
    ap.add_argument("--compiler-rev", help="compiler revision when --freak-src isn't given")
    ap.add_argument("--backends", default="llvm,c")
    ap.add_argument("--opts", default="0,2,3")
    ap.add_argument("--only", nargs="*", help="run only these [tests] names")
    ap.add_argument("--skip-traps", action="store_true")
    ap.add_argument("--allow-untestable", action="store_true")
    ap.add_argument("--out", help="report directory (default qual/out/<stamp>)")
    args = ap.parse_args()
    self_check_branch_classifier()
    args.freak = str(Path(args.freak).resolve())
    # Test switches put tests into differential or replay mode
    # (qual/ref/differential.py sets them on purpose). Inherited here they
    # would replace the pinned vectors with whatever the files hold, and a
    # replay could pass in place of the conformance suite.
    for var in [v for v in os.environ if v.startswith(TEST_SWITCH_PREFIX)]:
        os.environ.pop(var, None)

    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(args.out) if args.out else QUAL / "out" / stamp
    out_dir.mkdir(parents=True, exist_ok=True)
    ident = identity(args)
    results = []
    with tempfile.TemporaryDirectory(prefix="kekkai-qual-") as tmp:
        tmp = Path(tmp)
        shims = entropy_shims(tmp)
        for backend in args.backends.split(","):
            for opt in args.opts.split(","):
                cfg = {"backend": backend, "opt": int(opt)}
                workdir = tmp / f"{backend}-O{opt}"
                workdir.mkdir()
                binaries = {}
                print(f"== {backend} --opt={opt}", flush=True)
                check_tests(args, cfg, workdir, results, binaries)
                if not args.skip_traps:
                    check_traps(args, cfg, workdir, results)
                if not args.only or "entropy" in args.only:
                    check_entropy(args, cfg, workdir, results, binaries, shims)
                check_ct_canary(args, cfg, workdir, results)
                check_ct_shape(args, cfg, results, binaries)
                for r in results:
                    if r.get("_printed") or r["backend"] != backend or r["opt"] != int(opt):
                        continue
                    r["_printed"] = True
                    print(f"   {r['status']:<13} {r['check']}"
                          + (f"  ({r['detail']})" if r.get("detail") else ""), flush=True)
    for r in results:
        r.pop("_printed", None)

    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    failed = counts.get("fail", 0) > 0 or (
        counts.get("not testable", 0) > 0 and not args.allow_untestable)
    report = {"identity": ident, "matrix": {"backends": args.backends.split(","),
                                            "opts": [int(o) for o in args.opts.split(",")]},
              "counts": counts, "verdict": "FAIL" if failed else "PASS", "results": results}
    (out_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    lines = [f"# Kekkai qualification run {stamp}", "",
             f"Verdict: **{report['verdict']}** ({', '.join(f'{v} {k}' for k, v in sorted(counts.items()))})",
             "", "## Identity", ""]
    for k, v in ident.items():
        lines.append(f"- {k}: `{json.dumps(v) if isinstance(v, (dict, list)) else v}`")
    lines += ["", "## Results", "", "| check | backend | opt | status | detail |",
              "|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['check']} | {r['backend']} | {r['opt']} | {r['status']} | "
                     f"{(r.get('detail') or '').replace('|', '/')} |")
    (out_dir / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n{report['verdict']}: {counts}  ->  {out_dir}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
