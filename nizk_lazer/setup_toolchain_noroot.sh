#!/usr/bin/env bash
# Toolchain for build_lazer.sh on a machine without root access (this is
# how the measurements on the Ubuntu 22.04 VM were produced: its gcc 11 is too
# old for LaZer and GMP/MPFR headers were missing).  Installs gcc/g++ 13,
# GMP, MPFR, cmake, make and Python 3.10 with cffi/numpy from conda-forge
# into $HOME/lzenv using a standalone micromamba binary.
#
#     bash nizk_lazer/setup_toolchain_noroot.sh
#     source $HOME/lzenv.sh
#     LAZER_DIR=$HOME/lazer bash nizk_lazer/build_lazer.sh
set -euo pipefail
cd "$HOME"
[ -x micromamba ] || curl -sL -o micromamba \
    https://github.com/mamba-org/micromamba-releases/releases/latest/download/micromamba-linux-64
chmod +x micromamba
export MAMBA_ROOT_PREFIX="$HOME/mamba"
./micromamba create -y -p "$HOME/lzenv" -c conda-forge \
    "gcc=13" "gxx=13" gmp mpfr cmake make "python=3.10" cffi numpy setuptools unzip git
cat > "$HOME/lzenv.sh" <<EOT
export E=\$HOME/lzenv
export PATH=\$E/bin:\$PATH
export CPATH=\$E/include
export LIBRARY_PATH=\$E/lib
export LD_LIBRARY_PATH=\$E/lib:\${LAZER_DIR:-\$HOME/lazer}
export CC=gcc CXX=g++
EOT
echo "toolchain ready: source \$HOME/lzenv.sh"
