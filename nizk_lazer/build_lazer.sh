#!/usr/bin/env bash
# Build the LaZer library (core + Python CFFI module) and the LPAS proof
# parameters.  Usage:
#
#     bash nizk_lazer/build_lazer.sh            # clones LaZer into nizk_lazer/lazer
#     LAZER_DIR=$HOME/lazer bash nizk_lazer/build_lazer.sh
#
# Requirements: x86-64 Linux with AES-NI, gcc/g++ >= 13, make, git, cmake,
# GMP and MPFR development headers, Python >= 3.10 with cffi and numpy.
# (Ubuntu: sudo apt install build-essential cmake git libgmp-dev libmpfr-dev
#  python3-dev python3-cffi; without root see setup_toolchain_noroot.sh.)
#
# AVX-512 is NOT required: only LaZer's optional LaBRADOR and lattice-hash
# back ends use it, and the "lin" proofs used by LPAS need neither.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAZER_DIR="${LAZER_DIR:-$HERE/lazer}"
LAZER_REPO="https://github.com/lazer-crypto/lazer.git"
LAZER_COMMIT="b958e247a2fdb9593b3c25c9603c6c5305c19420"   # version used for all measurements
JOBS="$(nproc 2>/dev/null || echo 2)"

echo "[1/5] LaZer source in $LAZER_DIR (commit $LAZER_COMMIT)"
if [ ! -d "$LAZER_DIR/.git" ]; then
    git clone -q "$LAZER_REPO" "$LAZER_DIR"
fi
git -C "$LAZER_DIR" checkout -q "$LAZER_COMMIT"

echo "[2/5] Intel HEXL (static library)"
cd "$LAZER_DIR/third_party"
[ -d hexl-development ] || unzip -q hexl-development.zip
cd hexl-development
cmake -S . -B build -DHEXL_BENCHMARK=OFF -DHEXL_TESTING=OFF \
      -DCMAKE_POLICY_VERSION_MINIMUM=3.5 > /dev/null
cmake --build build -j "$JOBS" > /dev/null
[ -e build/hexl/lib64 ] || ln -s lib build/hexl/lib64     # LaZer's Makefile expects lib64
touch "$LAZER_DIR/third_party/hexl-development"            # keep make from re-unpacking

echo "[3/5] liblazer.so"
cd "$LAZER_DIR"
make -j "$JOBS" liblazer.so lazer.h > /dev/null

echo "[4/5] LaZer Python CFFI module"
cd "$LAZER_DIR/python"
python3 lazer_cffi_build.py .. > /dev/null

echo "[5/5] LPAS proof parameters (nizk_lazer/build/)"
cd "$HERE"
LAZER_DIR="$LAZER_DIR" python3 build_params.py

echo
echo "Done.  Before running LPAS with real proofs:"
echo "    export LAZER_DIR=$LAZER_DIR"
echo "    export LD_LIBRARY_PATH=$LAZER_DIR:\${LD_LIBRARY_PATH:-}"
