#!/usr/bin/env python3
"""Benchmark verified LaZer linear+norm proof instantiations as measured proxies
for PQ-CRYPTID's core hardware-key relation (c) t_hw = A_hw * s_1 + s_2 mod q.

Outputs exact proof sizes (bytes), proving times (ms), and verification times (ms)
over multiple timed runs to benchmarks/lazer_bench_results.json.
"""
import hashlib
import json
import os
import platform
import secrets
import sys
import time
import numpy as np

LAZER_PY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lazer", "python")
sys.path.insert(0, LAZER_PY)
from lazer import *  # noqa: E402,F403


def stats_ms(samples_s):
    arr = np.array(samples_s) * 1e3
    return {
        "mean_ms": round(float(np.mean(arr)), 3),
        "p50_ms": round(float(np.percentile(arr, 50)), 3),
        "p95_ms": round(float(np.percentile(arr, 95)), 3),
        "min_ms": round(float(np.min(arr)), 3),
        "max_ms": round(float(np.max(arr)), 3),
    }


def bench_kyber1024(iters=20, warmup=3):
    """Exact (m, n) = (4, 8), deg=256, eta=2 dimensions (mod=3329)."""
    d = os.path.join(LAZER_PY, "kyber1024")
    sys.path.insert(0, d)
    import kyber1024_params as kp
    from _kyber1024_params_cffi import lib

    pub_pp = hashlib.shake_128(b"\x00").digest(32)
    p_pp = hashlib.shake_128(b"\x01").digest(32)
    prover = lin_prover_state_t(p_pp, lib.get_params("param"))
    verifier = lin_verifier_state_t(p_pp, lib.get_params("param"))

    R = polyring_t(kp.deg, kp.mod)
    A1 = polymat_t.urandom_static(R, kp.m, kp.n - kp.m, kp.mod, pub_pp, 0)
    A2 = polymat_t.identity(R, kp.m)
    A = polymat_t(R, kp.m, kp.n, [A1, A2])

    prove_t, verify_t, proof_lens = [], [], []
    for i in range(warmup + iters):
        sk = polyvec_t.brandom_static(R, kp.n, kp.wlinf, secrets.token_bytes(32), 0)
        pk = A * sk
        prover.set_statement(A, -pk)
        prover.set_witness(sk)
        t0 = time.perf_counter()
        proof = prover.prove()
        t1 = time.perf_counter()

        verifier.set_statement(A, -pk)
        t2 = time.perf_counter()
        verifier.verify(proof)
        t3 = time.perf_counter()

        if i >= warmup:
            prove_t.append(t1 - t0)
            verify_t.append(t3 - t2)
            proof_lens.append(len(proof))

    sys.path.remove(d)
    return {
        "name": "LaZer kyber1024 (proxy: ML-DSA-44 dims m=4, n=8, eta=2, smaller mod)",
        "deg": kp.deg,
        "mod": kp.mod,
        "mod_bits": kp.mod.bit_length(),
        "dim": list(kp.dim),
        "wlinf": kp.wlinf,
        "iters": iters,
        "proof_bytes_mean": round(float(np.mean(proof_lens)), 1),
        "proof_bytes_min": int(np.min(proof_lens)),
        "proof_bytes_max": int(np.max(proof_lens)),
        "proof_kb_mean": round(float(np.mean(proof_lens)) / 1024.0, 2),
        "prove": stats_ms(prove_t),
        "verify": stats_ms(verify_t),
    }


def bench_demo(iters=20, warmup=3):
    """Exact (m, n) = (4, 8), deg=256, 32-bit modulus (larger than ML-DSA q=8380417)."""
    d = os.path.join(LAZER_PY, "demo")
    sys.path.insert(0, d)
    import demo_params as dp
    from _demo_params_cffi import lib

    seed = b"\x00" * 32
    prover = lin_prover_state_t(seed, lib.get_params("param"))
    verifier = lin_verifier_state_t(seed, lib.get_params("param"))

    Rp = polyring_t(dp.deg, dp.mod)
    A = polymat_t(Rp, dp.dim[0], dp.dim[1])
    A.urandom(dp.mod, seed, 0)

    prove_t, verify_t, proof_lens = [], [], []
    for i in range(warmup + iters):
        s = polyvec_t(Rp, dp.dim[1])
        s.brandom(dp.wlinf, secrets.token_bytes(32), 0)
        t = -A * s
        prover.set_statement(A, t)
        prover.set_witness(s)
        t0 = time.perf_counter()
        proof = prover.prove()
        t1 = time.perf_counter()

        verifier.set_statement(A, t)
        t2 = time.perf_counter()
        verifier.verify(proof)
        t3 = time.perf_counter()

        if i >= warmup:
            prove_t.append(t1 - t0)
            verify_t.append(t3 - t2)
            proof_lens.append(len(proof))

    sys.path.remove(d)
    return {
        "name": "LaZer demo (proxy: ML-DSA-44 dims m=4, n=8, 32-bit mod > 23-bit q)",
        "deg": dp.deg,
        "mod": dp.mod,
        "mod_bits": dp.mod.bit_length(),
        "dim": list(dp.dim),
        "wlinf": dp.wlinf,
        "iters": iters,
        "proof_bytes_mean": round(float(np.mean(proof_lens)), 1),
        "proof_bytes_min": int(np.min(proof_lens)),
        "proof_bytes_max": int(np.max(proof_lens)),
        "proof_kb_mean": round(float(np.mean(proof_lens)) / 1024.0, 2),
        "prove": stats_ms(prove_t),
        "verify": stats_ms(verify_t),
    }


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

    results = {
        "machine": {
            "cpu": cpu_model,
            "os": platform.platform(),
            "python": platform.python_version(),
            "numpy": np.__version__,
            "lazer_commit": "b958e247a2fdb9593b3c25c9603c6c5305c19420",
        },
        "benchmarks": [
            bench_kyber1024(iters=20, warmup=3),
            bench_demo(iters=20, warmup=3),
        ],
    }

    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lazer_bench_results.json")
    with open(out_path, "w") as f:
        json.dump(results, f, indent=2)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
