# PQ-CRYPTID Benchmark & Evaluation Artifact

Reproducibility package for **PQ-CRYPTID: Post-Quantum Threshold Issuance and Unlinkable Ephemeral Credentials for Autonomous Agent Federations** (Rajesh Purushothaman, Deepak Mohanty).

Includes all input parameter specifications, generated LaZer headers, benchmark scripts, raw JSON results, and step-by-step instructions to reproduce the AVX-512 experiments on Google Cloud Platform (GCP).

---

## Repository Layout

```text
pq-cryptid-artifacts/
├── README.md
├── requirements.txt
├── params/
│   ├── l2_bc_params.py              # ML-DSA-44 (L2) combined (b)+(c) input spec (q=8,380,417)
│   ├── l3_bc_params.py              # ML-DSA-65 (L3) combined (b)+(c) input spec (q=8,380,417)
│   ├── pq_l2_bc_params.h            # Generated lattice-estimator-verified LaZer header (L2)
│   └── pq_l3_bc_params.h            # Generated lattice-estimator-verified LaZer header (L3)
├── scripts/
│   ├── bench_local_unified.py       # Table III: OpenSSL 3.6.5 keygen/sign/verify + SHAKE-256 Merkle
│   ├── bench_exact_modq.py          # Table IV Part A: exact q=8,380,417 LaZer (b)+(c) proofs
│   ├── pq_cryptid_constraints.py    # Table IV Part B: Keccak-f[1600] & Z_q constraint estimates
│   ├── check_msis_ahw.py            # Standalone [A_hw | I] MSIS Core-SVP bound check
│   └── bench_lazer_core.py          # Earlier non-AVX-512 proxy benchmark (kept for provenance)
├── results/
│   ├── local_unified_bench.json     # Raw Table III outputs (GCP c3-standard-4, Xeon 8481C, OpenSSL 3.6.5)
│   ├── exact_modq_results.json      # Raw Table IV Part A outputs (GCP c3-standard-4, AVX-512)
│   ├── constraint_counts.json       # Raw Table IV Part B analytical estimates
│   ├── msis_ahw_results.json        # Standalone [A_hw | I] MSIS check (BKZ-2000+ lower bound)
│   └── lazer_bench_results.json     # Raw proxy outputs (provenance only)
└── gcp/
    └── setup_and_run.sh             # End-to-end AVX-512 build & benchmark script
```

---

## Summary of Measured Results

### 1. Local Microbenchmarks (Table III — Single-Host Xeon 8481C)
Host: **GCP `c3-standard-4`** (`us-central1-a`), **Intel Xeon Platinum 8481C** (Sapphire Rapids, full AVX-512), Ubuntu 24.04 LTS, Python 3.12.16, **OpenSSL 3.6.5**, NumPy 2.5.5 (`results/local_unified_bench.json`).

| Operation (ms) | Ed25519 | ML-DSA-44 | ML-DSA-65 |
| :--- | :---: | :---: | :---: |
| Keygen mean (OpenSSL 3.6.5) | N/R\* | 0.105 | 0.188 |
| Sign / Verify mean (OpenSSL 3.6.5) | 0.033 / 0.107 | 0.574 / 0.113 | 0.928 / 0.173 |
| Merkle non-mem. prove p50/p95 (10k leaves) | N/A | 0.003 / 0.003 | 0.003 / 0.003 |
| Merkle non-mem. verify p50/p95 (10k leaves) | N/A | 0.029 / 0.033 | 0.029 / 0.033 |

*\*`openssl speed ed25519` reports sign and verify only.*

Standalone `[A_hw | I]` Gaussian-heuristic check (`scripts/check_msis_ahw.py`, `results/msis_ahw_results.json`): for $\ker([A_{\mathrm{hw}} \mid I])$ at $q = 8{,}380{,}417$ and $d = 256$, the Claim 3 extraction bounds ($2\beta' = 181.02$ for L2 `4×8`, $n=2{,}048$; $424.53$ for L3 `6×11`, $n=2{,}816$) lie roughly **175×–181× below** the Gaussian-heuristic shortest-vector length ($\approx 3.2 \times 10^4$ at L2, $\approx 7.7 \times 10^4$ at L3), so with overwhelming probability no such short kernel vector exists.

### 2. Exact mod-q LaZer Combined `(b)+(c)` Proofs (Table IV Part A)
Host: **GCP `c3-standard-4`** (`us-central1-a`), **Intel Xeon Platinum 8481C** (Sapphire Rapids, full AVX-512), Ubuntu 24.04 LTS, LaZer commit `b958e247`, 20 timed runs + 3 warmup (`results/exact_modq_results.json`).

| Relation ($d=256$, $q=8{,}380{,}417$) | Dim ($m\times n$, coeffs) | Proof Size (mean) | Prove p50 / p95 (ms) | Verify p50 / p95 (ms) |
| :--- | :---: | :---: | :---: | :---: |
| ML-DSA-44 (L2) comb. `(b)+(c)` ($\eta=2$) | $8\times 20$ (5,120) | 29.43 KB (30,140 B) | 132.6 / 244.4 | 79.6 / 80.4 |
| ML-DSA-65 (L3) comb. `(b)+(c)` ($\eta=4$) | $12\times 28$ (7,168) | 35.83 KB (36,686 B) | 199.0 / 315.9 | 135.8 / 136.3 |

Reference native AVX-512 LaBRADOR `agg_sig.py` on the same VM: **110.22 KB** estimated proof, **8.41 s** prove, **3.02 s** verify.

### 3. Analytical Full-$\pi_{\mathrm{PQ}}$ Constraint Estimates (Table IV Part B)
Computed with `scripts/pq_cryptid_constraints.py` (`results/constraint_counts.json`), reusing $h_{\mathrm{hw}} = H(\mathsf{Com}_{\mathrm{hw}})$ for both $\mu$ and Merkle non-membership ($N = 10{,}000$ leaves, depth 14):

| Security Level | Combined `(b)+(c)` | Keccak-$f$[1600] (Old $\to$ New) | AND-only / $\mathbb{Z}_q$ Est. (SHAKE) | $\mathbb{Z}_q$ Est. (Poseidon2 Merkle) |
| :--- | :---: | :---: | :---: | :---: |
| Level 2 (ML-DSA-44) | $8\times 20$ over $R_q$ | 243 $\to$ 88 (−63.8%) | 3.38M / ≈13.2M | ≈8.7M |
| Level 3 (ML-DSA-65) | $12\times 28$ over $R_q$ | 367 $\to$ 110 (−70.0%) | 4.22M / ≈16.5M | ≈12.0M |

---

## Reproducing the Local Benchmarks & Constraint Counts

```bash
pip install -r requirements.txt
python3 scripts/bench_local_unified.py      # requires OpenSSL >= 3.5 with ML-DSA
python3 scripts/pq_cryptid_constraints.py   # pure Python, no external deps
```

---

## Reproducing the AVX-512 LaZer Experiments on GCP

### Step 1: Install `gcloud` and Enable Compute Engine
```bash
gcloud init
gcloud services enable compute.googleapis.com
```

### Step 2: Create a `c3-standard-4` VM (Intel Sapphire Rapids, AVX-512)
```bash
gcloud compute instances create pq-avx512 \
  --zone=us-central1-a \
  --machine-type=c3-standard-4 \
  --image-family=ubuntu-2404-lts-amd64 \
  --image-project=ubuntu-os-cloud \
  --boot-disk-size=50GB \
  --boot-disk-type=pd-balanced
```

*(If `C3_CPUS` quota is unavailable, use `n2-standard-4` with `--min-cpu-platform="Intel Ice Lake"`, which also provides AVX-512.)*

### Step 3: Upload This Repository and Run `gcp/setup_and_run.sh`
```bash
gcloud compute scp --recurse --zone=us-central1-a . pq-avx512:~/pq-cryptid-artifacts
gcloud compute ssh pq-avx512 --zone=us-central1-a --command="bash ~/pq-cryptid-artifacts/gcp/setup_and_run.sh"
```

- By default, `setup_and_run.sh` uses the pre-generated, lattice-estimator-verified headers in `params/`.
- To also install **SageMath 10.4** via `micromamba` and regenerate `pq_l2_bc_params.h` / `pq_l3_bc_params.h` from scratch (~3–5 min):
  ```bash
  gcloud compute ssh pq-avx512 --zone=us-central1-a --command="REGEN_PARAMS=1 bash ~/pq-cryptid-artifacts/gcp/setup_and_run.sh"
  ```

### Step 4: Retrieve Results
```bash
gcloud compute scp --zone=us-central1-a \
  pq-avx512:~/pq_work/pq_params/exact_modq_results.json \
  pq-avx512:~/pq_work/local_unified_bench.json \
  pq-avx512:~/pq_work/msis_ahw_results.json \
  pq-cryptid-artifacts/results/
```

*(To reproduce Table III standalone on the same GCP VM, `setup_and_run.sh` installs `openssl>=3.5` via `micromamba` and runs `scripts/bench_local_unified.py` plus `scripts/check_msis_ahw.py` automatically.)*

### Step 5: Delete the VM When Done
```bash
gcloud compute instances delete pq-avx512 --zone=us-central1-a
```

*(A full run takes ~15–20 minutes on `c3-standard-4` at ~\$0.20/hr on-demand, under \$0.10 total.)*

---

## External Dependencies
- **LaZer**: https://github.com/lazer-crypto/lazer (tested at commit `b958e247a2fdb9593b3c25c9603c6c5305c19420`)
- **Quorus** (reference figures in Table II of the paper): Bienstock et al., USENIX Security '26, https://www.usenix.org/system/files/usenixsecurity26-bienstock.pdf (artifact DOI: `10.5281/zenodo.17888654`)
