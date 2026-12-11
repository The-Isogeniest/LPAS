#!/usr/bin/env bash
# Our classical instantiation (the parent folder), with the same (t, n) settings and
# the same convention as TGT's harness: configuration (t, n) runs with t + 1
# active proxies.  The benchmark is single-threaded and pinned to one core.
# Each mean is over 160 executions, as TGT's (32 iterations x 5 runs).
#
#   LPAS_HOST_LABEL=mine bash run_ours.sh
#   (env: CORE=0, TRIALS=160, PRESIGN_RUNS=160,
#         CONFIGS="2,3 3,5 7,10 14,20 16,30 20,30 21,40 27,40 30,40")
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
LABEL=${LPAS_HOST_LABEL:-host}
CORE=${CORE:-0}
TRIALS=${TRIALS:-160}
PRESIGN_RUNS=${PRESIGN_RUNS:-160}
CONFIGS=${CONFIGS:-"2,3 3,5 7,10 14,20 16,30 20,30 21,40 27,40 30,40"}
CFG=$(echo $CONFIGS | tr ' ' ',')
cd "$HERE/.."
cargo build --release
PIN=""
command -v taskset >/dev/null && PIN="taskset -c $CORE"
$PIN "${CARGO_TARGET_DIR:-target}/release/bench" --active-plus-one --trials "$TRIALS" --presign-runs "$PRESIGN_RUNS" \
  --configs "$CFG" --label "$LABEL" --out "$HERE/results"
