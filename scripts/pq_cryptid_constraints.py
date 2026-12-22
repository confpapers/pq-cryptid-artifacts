#!/usr/bin/env python3
"""Analytical constraint count for PQ-CRYPTID's pi_PQ (revised for M1 & M2).

Key revisions:
  - M2: m_root now embeds H(Com_hw) (32 B) instead of raw Com_hw ring elements.
        The single leaf hash h_hw = H(Com_hw) is computed once inside pi_PQ and
        reused for BOTH mu = H(tr || m_root) and the Merkle non-membership check (d).
  - M1: Reports BOTH:
        (i)  Binary-field AND-gate count (chi step: 24 * 1600 = 38,400 / perm), and
        (ii) Conservative prime-field Z_q R1CS estimate (~150,000 R1CS / perm,
             reflecting non-free XORs x + y - 2xy across theta/rho/pi/iota).
        Also counts HighBits / UseHint bit-decomposition constraints explicitly
        (k * 256 coeffs * 23 bits/coeff).

Saves JSON to benchmarks/constraint_counts.json.
"""
import json
import math
import os

N = 256
Q = 8380417
Q_BITS = 23
KECCAK_RATE_SHAKE128_BYTES = 168
KECCAK_RATE_SHAKE256_BYTES = 136

# Per Keccak-f[1600] permutation:
KECCAK_AND_GATES_ONLY = 24 * 1600        # 38,400 (chi step only; binary field where XOR is free)
KECCAK_PRIME_FIELD_R1CS = 150_000        # Conservative Z_q estimate (~4x AND count for XORs + bit packing)

FIPS204 = {
    "ML-DSA-44": {
        "k": 4, "l": 4, "eta": 2, "gamma2": (Q - 1) // 88,
        "pk_bytes": 1312, "sig_bytes": 2420,
        "w1_bytes_per_poly": 192, "expand_a_blocks_per_poly": 5,
    },
    "ML-DSA-65": {
        "k": 6, "l": 5, "eta": 4, "gamma2": (Q - 1) // 32,
        "pk_bytes": 1952, "sig_bytes": 3309,
        "w1_bytes_per_poly": 128, "expand_a_blocks_per_poly": 5,
    },
}


def shake_perms(byte_len, rate):
    return math.ceil((byte_len + 1) / rate)


def count_level(name, p, merkle_leaves=10_000):
    k, l = p["k"], p["l"]
    depth = math.ceil(math.log2(merkle_leaves))

    # --- Shared commitment hash h_hw = H(Com_hw) (computed ONCE, reused for m_root & Merkle leaf!) ---
    com_hw_bytes = (k + k) * N * 3  # (c0, c1) in R_q^k x R_q^k (~3 B/coeff)
    keccak_h_com = shake_perms(com_hw_bytes, KECCAK_RATE_SHAKE256_BYTES)

    # --- (a) ML-DSA.Verify(pk_fed, m_root, sigma_root) = 1 ---
    # m_root = H(Com_hw) [32 B] || PolicyDigest [32 B] || Exp_root [8 B] || e [4 B] = 76 B
    m_root_bytes = 32 + 32 + 8 + 4
    mu_bytes = 64 + m_root_bytes  # tr (64 B) || m_root (76 B) = 140 B
    keccak_mu = shake_perms(mu_bytes, KECCAK_RATE_SHAKE256_BYTES)
    keccak_c_tilde = shake_perms(64 + k * p["w1_bytes_per_poly"], KECCAK_RATE_SHAKE256_BYTES)
    keccak_sample_in_ball = 2
    keccak_a = keccak_mu + keccak_c_tilde + keccak_sample_in_ball

    # --- (b)+(c) Combined linear relation (0 Keccak thanks to shared A_hw) ---
    ring_eqs_bc = 2 * k
    witness_polys_bc = 3 * k + 2 * l

    # --- (d) Sorted SHAKE-256 Merkle non-membership path (N = 10,000, depth 14) ---
    # Adjacent leaf values are hashed (2 x 1 perm) + 2 x depth internal nodes (28 perms)
    keccak_d_paths = 2 + 2 * depth

    # --- (e) PolicyDigest = H(RootScope || PolicyMeta) (128 B input -> 1 perm) ---
    keccak_e = 1

    # --- Totals (revised M2 design: H(Com_hw) computed once & reused) ---
    keccak_total = keccak_h_com + keccak_a + keccak_d_paths + keccak_e

    # --- Previous unsimplified design (sigma_bind + per-key ExpandA + raw Com_hw in m_root) ---
    keccak_expand_a_hw = k * l * p["expand_a_blocks_per_poly"]
    keccak_tr_hw = shake_perms(p["pk_bytes"], KECCAK_RATE_SHAKE256_BYTES)
    keccak_mu_bind = shake_perms(64 + p["pk_bytes"] + 128, KECCAK_RATE_SHAKE256_BYTES)
    keccak_sigma_bind = keccak_tr_hw + keccak_mu_bind + keccak_c_tilde + keccak_sample_in_ball
    # Old design hashed raw Com_hw inside mu (without reusing h_hw)
    keccak_old_total = (shake_perms(64 + com_hw_bytes + 44, KECCAK_RATE_SHAKE256_BYTES)
                        + keccak_c_tilde + keccak_sample_in_ball
                        + keccak_d_paths + keccak_e
                        + keccak_expand_a_hw + keccak_sigma_bind)
    # Old design IF leaf hash H(Com_hw) were also computed separately (as caught by M2):
    keccak_old_with_separate_leaf = keccak_old_total + keccak_h_com

    # --- HighBits / UseHint bit decompositions (k * 256 coeffs decomposed to Q_BITS bits) ---
    highbits_coeffs = k * N
    highbits_bit_constraints = highbits_coeffs * Q_BITS  # ~1 bit-check per bit (lower bound)

    # --- R1CS estimates ---
    and_only_total = keccak_total * KECCAK_AND_GATES_ONLY
    prime_field_total = keccak_total * KECCAK_PRIME_FIELD_R1CS + highbits_bit_constraints
    # Sensitivity: Poseidon2 (~300 R1CS/perm) for Merkle internal/leaf path hashes
    poseidon2_merkle_prime = (keccak_h_com + keccak_a + keccak_e) * KECCAK_PRIME_FIELD_R1CS + keccak_d_paths * 300 + highbits_bit_constraints

    return {
        "level": name,
        "fips204": {"k": k, "l": l, "eta": p["eta"], "gamma2": p["gamma2"]},
        "combined_bc_ring_relation": {
            "matrix_dim_m_by_n": [ring_eqs_bc, witness_polys_bc],
            "witness_coeffs": witness_polys_bc * N,
        },
        "keccak_f1600_breakdown": {
            "h_com_hw_reused": keccak_h_com,
            "(a)_mldsa_root_verify": {"mu_hash": keccak_mu, "c_tilde_hash": keccak_c_tilde, "sample_in_ball": keccak_sample_in_ball, "subtotal": keccak_a},
            "(d)_merkle_paths_N10k": {"depth": depth, "leaf_plus_paths": keccak_d_paths},
            "(e)_policy_digest": keccak_e,
            "total_revised_m2": keccak_total,
            "old_total_without_separate_leaf": keccak_old_total,
            "old_total_with_separate_leaf": keccak_old_with_separate_leaf,
            "reduction_vs_old_pct": round(100.0 * (keccak_old_with_separate_leaf - keccak_total) / keccak_old_with_separate_leaf, 1),
        },
        "constraints": {
            "binary_and_gates_only_chi": and_only_total,
            "highbits_usehint_coeffs": highbits_coeffs,
            "highbits_bit_decomp_constraints": highbits_bit_constraints,
            "prime_field_zq_estimate_shake": prime_field_total,
            "prime_field_zq_estimate_poseidon2_merkle": poseidon2_merkle_prime,
            "per_perm_and_only": KECCAK_AND_GATES_ONLY,
            "per_perm_prime_field_est": KECCAK_PRIME_FIELD_R1CS,
        },
    }


def main():
    out = {
        "merkle_leaves": 10_000,
        "levels": [
            count_level("ML-DSA-44", FIPS204["ML-DSA-44"]),
            count_level("ML-DSA-65", FIPS204["ML-DSA-65"]),
        ],
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "constraint_counts.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
