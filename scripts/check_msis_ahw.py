#!/usr/bin/env python3
"""Gaussian-heuristic shortness check for ker([A_hw | I]) in PQ-CRYPTID Claim 3.

For A_hw in R_q^{k x l} with d = 256, q = 8,380,417:
  lattice dimension n = (k + l) * d
  volume            V = q^(k * d)
  Gaussian heuristic GH ~ sqrt(n / (2 * pi * e)) * V^(1/n)

Compares GH against the Claim 3 extraction difference bound 2 * beta'
where beta' = eta * sqrt(n) (LaZer exact Euclidean norm proof).
"""
import json
import math
import os

D = 256
Q = 8380417
CASES = [
    ("L2 (ML-DSA-44) [A_hw | I]", 4, 4, 2),
    ("L3 (ML-DSA-65) [A_hw | I]", 6, 5, 4),
]


def main():
    rows = []
    for name, k, l, eta in CASES:
        n = (k + l) * D
        gh = math.sqrt(n / (2.0 * math.pi * math.e)) * (Q ** (k / (k + l)))
        beta_prime = eta * math.sqrt(n)
        two_beta = 2.0 * beta_prime
        rows.append({
            "name": name,
            "k": k,
            "l": l,
            "d": D,
            "q": Q,
            "lattice_dim_n": n,
            "vol_exponent_kd": k * D,
            "beta_prime_l2": round(beta_prime, 2),
            "two_beta_prime_l2": round(two_beta, 2),
            "gaussian_heuristic_l2": round(gh, 1),
            "ratio_gh_over_2beta": round(gh / two_beta, 1),
        })

    out_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "results", "msis_ahw_results.json"
    )
    with open(out_path, "w") as f:
        json.dump(rows, f, indent=2)
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
