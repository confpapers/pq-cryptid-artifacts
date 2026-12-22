#!/usr/bin/env python3
"""Unified single-core local microbenchmark harness for PQ-CRYPTID (Table III).

Measures on the same machine (Ryzen 7 5700G, Linux, OpenSSL 3.5.5):
  1. Keygen, Sign, and Verify mean time (ms/op) via `openssl speed` for
     Ed25519, ML-DSA-44, and ML-DSA-65.
  2. SHAKE-256 sorted-Merkle non-membership prove/verify p50/p95 (10,000 leaves).

Writes raw outputs to benchmarks/local_unified_bench.json.
"""
import bisect
import hashlib
import json
import os
import platform
import re
import subprocess
import time
import numpy as np


def H(*parts):
    h = hashlib.shake_256()
    for p in parts:
        h.update(p)
    return h.digest(32)


def build_tree(leaves):
    levels = [leaves]
    cur = leaves
    while len(cur) > 1:
        if len(cur) % 2:
            cur = cur + [cur[-1]]
            levels[-1] = cur
        cur = [H(b"\x01", cur[i], cur[i + 1]) for i in range(0, len(cur), 2)]
        levels.append(cur)
    return levels


def auth_path(levels, idx):
    path = []
    for lvl in levels[:-1]:
        sib = idx ^ 1
        path.append(lvl[sib] if sib < len(lvl) else lvl[idx])
        idx >>= 1
    return path


def verify_path(root, leaf, idx, path):
    cur = leaf
    for sib in path:
        cur = H(b"\x01", cur, sib) if idx % 2 == 0 else H(b"\x01", sib, cur)
        idx >>= 1
    return cur == root


def nonmember_prove(levels, sorted_vals, x):
    i = bisect.bisect_left(sorted_vals, x)
    lo, hi = i - 1, i
    return (lo, sorted_vals[lo], auth_path(levels, lo),
            hi, sorted_vals[hi], auth_path(levels, hi))


def nonmember_verify(root, x, proof):
    lo, vlo, plo, hi, vhi, phi = proof
    if hi != lo + 1 or not (vlo < x < vhi):
        return False
    return (verify_path(root, H(b"\x00", vlo), lo, plo)
            and verify_path(root, H(b"\x00", vhi), hi, phi))


def pct(samples_s):
    a = np.array(samples_s) * 1e3
    return round(float(np.percentile(a, 50)), 3), round(float(np.percentile(a, 95)), 3)


def timeit(fn, iters, warmup=10):
    for _ in range(warmup):
        fn()
    out = []
    for _ in range(iters):
        t0 = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t0)
    return out


def parse_openssl_speed(alg, seconds=3):
    out = subprocess.run(
        ["openssl", "speed", "-seconds", str(seconds), alg],
        capture_output=True, text=True, check=True,
    ).stdout
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    # For ed25519: header has keygen, sign, verify; data line starts with "253 bits Ed25519"
    # For ML-DSA-*: data line contains alg name with keygens/s, signs/s, verifies/s
    for ln in lines:
        low = ln.lower()
        if alg.lower() == "ed25519" and "ed25519" in low and "sign/s" not in low:
            # e.g. "253 bits EdDSA (Ed25519)   0.0000s   0.0001s  32780.6  11768.7" (sign, verify only)
            nums = [float(x) for x in re.findall(r"(?<!\S)(\d+(?:\.\d+)?)(?!\S)", ln)]
            if len(nums) >= 2:
                s_s, v_s = nums[-2], nums[-1]
                return {
                    "keygen_ms": None,
                    "sign_ms": round(1e3 / s_s, 3),
                    "verify_ms": round(1e3 / v_s, 3),
                    "keygen_per_s": None,
                    "sign_per_s": s_s,
                    "verify_per_s": v_s,
                    "raw_line": ln,
                }
        elif alg.lower() != "ed25519" and alg.lower() in low and "keygens/s" not in low and "sign/s" not in low:
            nums = [float(x) for x in re.findall(r"(?<!\S)(\d+(?:\.\d+)?)(?!\S)", ln)]
            if len(nums) >= 3:
                kg_s, s_s, v_s = nums[-3], nums[-2], nums[-1]
                return {
                    "keygen_ms": round(1e3 / kg_s, 3),
                    "sign_ms": round(1e3 / s_s, 3),
                    "verify_ms": round(1e3 / v_s, 3),
                    "keygen_per_s": kg_s,
                    "sign_per_s": s_s,
                    "verify_per_s": v_s,
                    "raw_line": ln,
                }
    raise RuntimeError(f"Could not parse openssl speed output for {alg}:\n{out}")


def main():
    cpu_model = platform.processor()
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    cpu_model = line.split(":", 1)[1].strip()
                    break
    except Exception:
        pass

    ossl_ver = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
    leaves = 10_000
    iters = 1000
    rng_seed = 2026
    np.random.seed(rng_seed)

    # 1. Merkle non-membership
    vals = sorted(H(os.urandom(32)) for _ in range(leaves))
    levels = build_tree([H(b"\x00", v) for v in vals])
    root = levels[-1][0]
    probes = []
    while len(probes) < 64:
        x = H(os.urandom(32))
        if vals[0] < x < vals[-1]:
            probes.append(x)
    it = iter(range(10**9))
    prove = timeit(lambda: nonmember_prove(levels, vals, probes[next(it) % 64]), iters)
    proofs = [nonmember_prove(levels, vals, x) for x in probes]
    assert all(nonmember_verify(root, x, p) for x, p in zip(probes, proofs))
    it2 = iter(range(10**9))
    verify = timeit(lambda: nonmember_verify(root, probes[(j := next(it2) % 64)], proofs[j]), iters)

    # 2. OpenSSL keygen/sign/verify
    ossl = {alg: parse_openssl_speed(alg, seconds=3) for alg in ("ed25519", "ML-DSA-44", "ML-DSA-65")}

    res = {
        "machine": {
            "cpu": cpu_model,
            "os": platform.platform(),
            "python": platform.python_version(),
            "numpy": np.__version__,
            "openssl": ossl_ver,
        },
        "config": {"iters": iters, "leaves": leaves, "seconds": 3, "seed": rng_seed},
        "openssl": ossl,
        "merkle": {
            "prove_p50_p95_ms": pct(prove),
            "verify_p50_p95_ms": pct(verify),
            "leaves": leaves,
        },
    }
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "local_unified_bench.json")
    with open(out_path, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
