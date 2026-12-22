import hashlib, json, platform, secrets, sys, time
import numpy as np

sys.path.insert(0, "/home/dmohanty/pq_work/lazer/python")
sys.path.insert(0, "/home/dmohanty/pq_work/pq_params")
from lazer import *

def stats_ms(samples_s):
    a = np.array(samples_s) * 1e3
    return {
        "mean_ms": round(float(np.mean(a)), 3),
        "p50_ms": round(float(np.percentile(a, 50)), 3),
        "p95_ms": round(float(np.percentile(a, 95)), 3),
        "min_ms": round(float(np.min(a)), 3),
        "max_ms": round(float(np.max(a)), 3),
    }

def run_combined_bc(label, cffi_mod, vname, k, l, eta, iters=20, warmup=3):
    q = 8380417
    d = 256
    ell = k
    m_r = k + l + ell
    rows = k + ell
    cols = m_r + l + k
    assert rows == 2 * k and cols == 3 * k + 2 * l

    pp_mat = hashlib.shake_128(f"PQ-CRYPTID-MAT-{label}".encode()).digest(32)
    pp_zk = hashlib.shake_128(f"PQ-CRYPTID-ZK-{label}".encode()).digest(32)

    prover = lin_prover_state_t(pp_zk, cffi_mod.get_params(vname))
    verifier = lin_verifier_state_t(pp_zk, cffi_mod.get_params(vname))

    R = polyring_t(d, q)
    # Build combined matrix:
    #   [ B0        0      0 ] [ r_hw ]   [ c0 ]
    #   [ B1      A_hw     I ] [  s1  ] = [ c1 ]
    #                          [  s2  ]
    B0 = polymat_t.urandom_static(R, k, m_r, q, pp_mat, 0)
    B1 = polymat_t.urandom_static(R, ell, m_r, q, pp_mat, 1)
    A_hw = polymat_t.urandom_static(R, k, l, q, pp_mat, 2)
    Z_kl = polymat_t(R, k, l)  # zero
    Z_kk = polymat_t(R, k, k)  # zero
    I_k = polymat_t.identity(R, k)

    # Assemble row-by-row via blocks
    M = polymat_t(R, rows, cols)
    for r in range(k):
        for c in range(m_r):
            M.set_elem(B0.get_elem(r, c), r, c)
    for r in range(k):
        for c in range(m_r):
            M.set_elem(B1.get_elem(r, c), k + r, c)
        for c in range(l):
            M.set_elem(A_hw.get_elem(r, c), k + r, m_r + c)
        M.set_elem(I_k.get_elem(r, r), k + r, m_r + l + r)

    prove_t, verify_t, lens = [], [], []
    for i in range(warmup + iters):
        r_hw = polyvec_t.brandom_static(R, m_r, 1, secrets.token_bytes(32), 0)
        s1 = polyvec_t.brandom_static(R, l, eta, secrets.token_bytes(32), 1)
        s2 = polyvec_t.brandom_static(R, k, eta, secrets.token_bytes(32), 2)
        w = polyvec_t(R, cols)
        for j in range(m_r):
            w.set_elem(r_hw.get_elem(j), j)
        for j in range(l):
            w.set_elem(s1.get_elem(j), m_r + j)
        for j in range(k):
            w.set_elem(s2.get_elem(j), m_r + l + j)

        c_vec = M * w
        prover.set_statement(M, -c_vec)
        prover.set_witness(w)
        t0 = time.perf_counter()
        proof = prover.prove()
        t1 = time.perf_counter()

        verifier.set_statement(M, -c_vec)
        t2 = time.perf_counter()
        verifier.verify(proof)
        t3 = time.perf_counter()

        if i >= warmup:
            prove_t.append(t1 - t0)
            verify_t.append(t3 - t2)
            lens.append(len(proof))

    return {
        "label": label,
        "deg": d,
        "mod": q,
        "mod_bits": q.bit_length(),
        "dim": [rows, cols],
        "k": k, "l": l, "eta": eta,
        "r_hw_polys": m_r,
        "witness_coeffs": cols * d,
        "iters": iters,
        "proof_bytes_mean": round(float(np.mean(lens)), 1),
        "proof_bytes_min": int(np.min(lens)),
        "proof_bytes_max": int(np.max(lens)),
        "proof_kb_mean": round(float(np.mean(lens)) / 1024.0, 2),
        "prove": stats_ms(prove_t),
        "verify": stats_ms(verify_t),
    }

from _pq_l2_bc_params_cffi import lib as lib_l2
from _pq_l3_bc_params_cffi import lib as lib_l3

cpu = platform.processor()
with open("/proc/cpuinfo") as f:
    for ln in f:
        if ln.startswith("model name"):
            cpu = ln.split(":", 1)[1].strip()
            break

out = {
    "machine": {
        "instance": "GCP c3-standard-4 (us-central1-a)",
        "cpu": cpu,
        "os": platform.platform(),
        "python": platform.python_version(),
        "lazer_commit": "b958e247a2fdb9593b3c25c9603c6c5305c19420",
        "avx512": True,
    },
    "exact_modq_combined_bc": [
        run_combined_bc("ML-DSA-44-L2", lib_l2, "pq_l2_bc", k=4, l=4, eta=2, iters=20, warmup=3),
        run_combined_bc("ML-DSA-65-L3", lib_l3, "pq_l3_bc", k=6, l=5, eta=4, iters=20, warmup=3),
    ],
}
with open("/home/dmohanty/pq_work/pq_params/exact_modq_results.json", "w") as f:
    json.dump(out, f, indent=2)
print(json.dumps(out, indent=2))
