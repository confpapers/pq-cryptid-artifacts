#!/usr/bin/env bash
# Reproducible AVX-512 build & benchmark script for PQ-CRYPTID exact mod-q LaZer proofs.
# Tested on GCP c3-standard-4 (Intel Xeon Platinum 8481C, Ubuntu 24.04 LTS, us-central1-a).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="${WORK_DIR:-$HOME/pq_work}"
LAZER_COMMIT="b958e247a2fdb9593b3c25c9603c6c5305c19420"
REGEN_PARAMS="${REGEN_PARAMS:-0}"   # Set REGEN_PARAMS=1 to re-run SageMath lin-codegen.sage

echo "==> Checking AVX-512 support"
lscpu | grep -i -E "model name|avx512|aes" | head -n 5

echo "==> Installing system dependencies"
sudo apt-get update -qq
sudo apt-get install -y -qq \
  gcc g++ cmake make git unzip \
  libgmp-dev libmpfr-dev \
  python3-cffi python3-dev python3-numpy python3-pip \
  curl jq bzip2

mkdir -p "$WORK_DIR/pq_params"
cd "$WORK_DIR"

echo "==> Cloning LaZer at commit $LAZER_COMMIT"
if [ ! -d "$WORK_DIR/lazer" ]; then
  git clone https://github.com/lazer-crypto/lazer.git "$WORK_DIR/lazer"
fi
cd "$WORK_DIR/lazer"
git checkout "$LAZER_COMMIT"
git submodule update --init --recursive

echo "==> Building Intel HEXL (with CMake policy compatibility flag)"
if [ ! -d third_party/hexl-development ]; then
  (cd third_party && unzip -q hexl-development.zip)
fi
(
  cd third_party/hexl-development
  cmake -S . -B build -DHEXL_BENCHMARK=OFF -DHEXL_TESTING=OFF -DCMAKE_POLICY_VERSION_MINIMUM=3.5
  cmake --build build -j"$(nproc)"
  ln -sfn lib build/hexl/lib64
)

echo "==> Building full AVX-512 LaZer libraries and Python bindings"
make -j"$(nproc)" all
(cd python && make)

export LD_LIBRARY_PATH="$WORK_DIR/lazer:${LD_LIBRARY_PATH:-}"

echo "==> Copying PQ-CRYPTID parameter specs and benchmark script"
cp "$REPO_ROOT/params/l2_bc_params.py" "$WORK_DIR/pq_params/"
cp "$REPO_ROOT/params/l3_bc_params.py" "$WORK_DIR/pq_params/"
cp "$REPO_ROOT/scripts/bench_exact_modq.py" "$WORK_DIR/pq_params/"

if [ "$REGEN_PARAMS" = "1" ]; then
  echo "==> Installing SageMath 10.4 via micromamba and regenerating exact mod-q headers"
  if [ ! -x "$HOME/bin/micromamba" ]; then
    mkdir -p "$HOME/bin"
    curl -Ls https://micro.mamba.pm/api/micromamba/linux-64/latest \
      | tar -xvj -C "$HOME/bin" --strip-components=1 bin/micromamba
  fi
  if [ ! -d "$HOME/.local/share/mamba/envs/sage" ]; then
    "$HOME/bin/micromamba" create -y -q -n sage -c conda-forge sage=10.4 python=3.11
  fi

  # Minimal SageMath 10.4 / mpmath compatibility patches
  WORK_DIR="$WORK_DIR" python3 - << "PY"
import os
import re
from pathlib import Path

scripts = Path(os.environ["WORK_DIR"]) / "lazer/scripts"
tbox = scripts / "lnp-tbox-codegen.sage"
s = tbox.read_text()
hook = """
_orig_mpf = mpf
def mpf(x, *a, **kw):
    try:
        return _orig_mpf(x, *a, **kw)
    except Exception:
        try:
            return _orig_mpf(str(x), *a, **kw)
        except Exception:
            return _orig_mpf(float(x), *a, **kw)
"""
if "_orig_mpf = mpf" not in s:
    s = s.replace("from mpmath import mpf, nstr", "from mpmath import mpf, nstr\n" + hook, 1)
lines = s.splitlines(True)
out = []
for i, ln in enumerate(lines, 1):
    if i >= 320:
        ln = re.sub(r"(?<![.\w])log\(", "mp.log(", ln)
    out.append(ln)
tbox.write_text("".join(out))

est = scripts.parent / "third_party/estimator.py"
es = est.read_text()
if "import math\n" not in es:
    es = "import math\n" + es
es = es.replace(
    "return RR(sqrt(2 * pi)) * stddev",
    "return RR(math.sqrt(2 * math.pi)) * RR(float(stddev))",
)
est.write_text(es)

libmpf = Path(os.environ["HOME"]) / ".local/share/mamba/envs/sage/lib/python3.11/site-packages/mpmath/libmp/libmpf.py"
ls = libmpf.read_text()
ls = ls.replace("assert type(man) == MPZ", "man = MPZ(man)")
ls = ls.replace("quot, rem = divmod(sman<<extra, tman)", "quot, rem = divmod(int(sman)<<int(extra), int(tman))")
libmpf.write_text(ls)
PY

  (
    cd "$WORK_DIR/lazer/scripts"
    "$HOME/bin/micromamba" run -n sage sage lin-codegen.sage "$WORK_DIR/pq_params/l2_bc_params.py" > "$WORK_DIR/pq_params/pq_l2_bc_params.h"
    "$HOME/bin/micromamba" run -n sage sage lin-codegen.sage "$WORK_DIR/pq_params/l3_bc_params.py" > "$WORK_DIR/pq_params/pq_l3_bc_params.h"
  )
else
  echo "==> Using pre-generated verified headers from params/"
  cp "$REPO_ROOT/params/pq_l2_bc_params.h" "$WORK_DIR/pq_params/"
  cp "$REPO_ROOT/params/pq_l3_bc_params.h" "$WORK_DIR/pq_params/"
fi

echo "==> Building CFFI parameter modules"
cd "$WORK_DIR/pq_params"
python3 "$WORK_DIR/lazer/python/params_cffi_build.py" pq_l2_bc_params.h "$WORK_DIR/lazer"
python3 "$WORK_DIR/lazer/python/params_cffi_build.py" pq_l3_bc_params.h "$WORK_DIR/lazer"

echo "==> Running exact mod-q combined (b)+(c) benchmarks (20 runs, 3 warmup)"
python3 bench_exact_modq.py

echo "==> Running native AVX-512 LaBRADOR agg_sig reference"
(cd "$WORK_DIR/lazer/python/agg_sig" && python3 agg_sig.py) | tee "$WORK_DIR/pq_params/labrador_agg_sig.log"

echo "==> Installing OpenSSL >= 3.5 via micromamba and running single-host Table III benchmark"
if [ ! -x "$HOME/bin/micromamba" ]; then
  mkdir -p "$HOME/bin"
  curl -Ls https://micro.mamba.pm/api/micromamba/linux-64/latest \
    | tar -xvj -C "$HOME/bin" --strip-components=1 bin/micromamba
fi
if [ ! -d "$HOME/.local/share/mamba/envs/ossl35" ]; then
  "$HOME/bin/micromamba" create -y -q -n ossl35 -c conda-forge "openssl>=3.5" python=3.12 numpy
fi
cp "$REPO_ROOT/scripts/bench_local_unified.py" "$WORK_DIR/"
cp "$REPO_ROOT/scripts/check_msis_ahw.py" "$WORK_DIR/"
(cd "$WORK_DIR" && "$HOME/bin/micromamba" run -n ossl35 python3 bench_local_unified.py)
(cd "$WORK_DIR" && python3 check_msis_ahw.py)

echo "==> Done! Results saved to:"
echo "    $WORK_DIR/pq_params/exact_modq_results.json"
echo "    $WORK_DIR/pq_params/labrador_agg_sig.log"
echo "    $WORK_DIR/local_unified_bench.json"
echo "    $WORK_DIR/msis_ahw_results.json"
