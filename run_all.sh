#!/usr/bin/env bash
# Run the complete evaluation on this machine and write a report.
#
#   bash run_all.sh real       # every NIZK proof is generated with LaZer, including the
#                              # TRaccoon advertisement proof (needs about 10-12 GB RAM + swap)
#   bash run_all.sh recorded   # no proofs are generated; NIZK sizes and prove/verify times
#                              # are taken from nizk_lazer/results/summary.json (from an earlier
#                              # 'real' run on this machine), else LaZer's size estimate
#
# Environment (all optional):
#   LPAS_HOST_LABEL  label used in the result file names (default: host name)
#   PYTHON           Python interpreter (default: python3; with conda active use /usr/bin/python3)
#   NIZK_RUNS        proofs per profile for single / Pino-Niot   (default 100)
#   TR_RUNS          proofs for TRaccoon                          (default 10, about 30 s each)
#   E2E_RUNS         complete exchanges for single / Pino-Niot   (default 10)
#   TR_E2E_RUNS      complete exchanges for TRaccoon              (default 3, about 1.5 min each)
#   E2E_RTT_MS       assumed network round-trip time added to the end-to-end latency (default 0)
#   SELLER_SKIPS_ADVERIFY=1  the seller's Adapt checks only AS.PreVerify (default: as in Fig. 1)
#   LAZER_DIR        LaZer checkout (default: $HOME/lazer)
#
# Outputs: results/bench_<profile>_<label>.{md,json} (per algorithm),
#          results/bench_<profile>_<label>_e2e.{md,json} (complete exchanges, 'real' only),
#          nizk_lazer/results/nizk_runs_*_<label>.jsonl,
#          nizk_lazer/results/summary.json and results/REPORT_<label>.md
set -euo pipefail

MODE="${1:-}"
if [ "$MODE" != "real" ] && [ "$MODE" != "recorded" ]; then
    echo "usage: bash run_all.sh real|recorded"; exit 1
fi
cd "$(dirname "${BASH_SOURCE[0]}")"
PY="${PYTHON:-python3}"
export LPAS_HOST_LABEL="${LPAS_HOST_LABEL:-$(hostname -s)}"
export LAZER_DIR="${LAZER_DIR:-$HOME/lazer}"
export LD_LIBRARY_PATH="$LAZER_DIR:${LD_LIBRARY_PATH:-}"
export PYTHONDONTWRITEBYTECODE=1
NIZK_RUNS="${NIZK_RUNS:-100}"
TR_RUNS="${TR_RUNS:-10}"
E2E_RUNS="${E2E_RUNS:-10}"
TR_E2E_RUNS="${TR_E2E_RUNS:-3}"
E2E_OPTS="--rtt-ms ${E2E_RTT_MS:-0}"
[ "${SELLER_SKIPS_ADVERIFY:-0}" = "1" ] && E2E_OPTS="$E2E_OPTS --seller-skips-adverify"
H="$LPAS_HOST_LABEL"
echo "== mode: $MODE, host label: $H, python: $($PY -c 'import sys; print(sys.executable)')"

if [ "$MODE" = "real" ]; then
    export LPAS_TR_REAL_ADVT=1
    # make sure all proof parameters are compiled for this Python
    $PY nizk_lazer/build_params.py req_S_params advt_S_params req_PN_params advt_PN_params \
        req_TR_params advt_TR_params
    echo "== tests (real proofs)"
    $PY tests.py
    echo "== NIZK measurements"
    $PY nizk_lazer/measure_nizk.py --profile single   --runs "$NIZK_RUNS"
    $PY nizk_lazer/measure_nizk.py --profile pinoniot --runs "$NIZK_RUNS"
    $PY nizk_lazer/measure_nizk.py --profile traccoon --runs "$TR_RUNS"
    $PY nizk_lazer/measure_nizk.py --summarize --only-host "$H" > /dev/null
    echo "== benchmarks"
    $PY bench.py --mode real --profile single   --trials 50 --nizk-trials 10
    $PY bench.py --mode real --profile pinoniot --N 8 --t 5 --trials 40 --nizk-trials 10
    $PY bench.py --mode real --profile traccoon --N 8 --t 5 --trials 30 --nizk-trials 3
    echo "== end-to-end exchanges (complete protocol, real proofs in every trial)"
    $PY bench.py --mode real --end-to-end $E2E_OPTS --profile single   --trials "$E2E_RUNS"
    $PY bench.py --mode real --end-to-end $E2E_OPTS --profile pinoniot --N 8 --t 5 --trials "$E2E_RUNS"
    $PY bench.py --mode real --end-to-end $E2E_OPTS --profile traccoon --N 8 --t 5 --trials "$TR_E2E_RUNS"
else
    $PY nizk_lazer/measure_nizk.py --summarize --only-host "$H" > /dev/null || true
    echo "== tests (reference stand-in)"
    LPAS_NIZK=reference $PY tests.py
    echo "== benchmarks (recorded NIZK values)"
    $PY bench.py --mode recorded --profile single   --trials 50 --nizk-trials 10
    $PY bench.py --mode recorded --profile pinoniot --N 8 --t 5 --trials 40 --nizk-trials 10
    $PY bench.py --mode recorded --profile traccoon --N 8 --t 5 --trials 30 --nizk-trials 10
fi

echo "== report"
$PY make_report.py --host "$H" > /dev/null
echo "Done: results/REPORT_$H.md"
