#!/usr/bin/env bash
# TGT's construction, measured with their own code and benchmark harness:
# clones pas-rust at the commit of their published artifact, checks that it is
# unmodified, builds it, and runs their built/run_bench.sh as provided.
#
#   LPAS_HOST_LABEL=mine bash run_tgt.sh
#   (env: ITERS=32, REPEATS=5, CONFIG_TIMEOUT=600, CONFIGS="2,3 3,5 7,10 14,20 16,30 20,30 21,40 27,40 30,40")
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
case "$HERE" in *" "*)
  echo "This folder's path contains a space, which the GMP build used by TGT's code cannot handle:" >&2
  echo "  $HERE" >&2
  echo "Copy the repository to a path without spaces (for example ~/LPAS_repo-main) and run it there." >&2
  exit 1;;
esac
LABEL=${LPAS_HOST_LABEL:-host}
ITERS=${ITERS:-32}
REPEATS=${REPEATS:-5}   # their harness times ProxGen once per run, so repeat the run
CONFIG_TIMEOUT=${CONFIG_TIMEOUT:-600}   # seconds for one (t, n), then retry
CONFIGS=${CONFIGS:-"2,3 3,5 7,10 14,20 16,30 20,30 21,40 27,40 30,40"}
COMMIT=e98b52ace3d2728697e588248622e2ecc4029109   # "Publish artifact", 2025-09-20
TGT="$HERE/tgt/pas-rust"
# One build folder for TGT's workspace and for tgt_sizes, so that GMP (slow to
# build) is compiled once.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$TGT/target}"
BIN="$CARGO_TARGET_DIR/release"

if [ ! -d "$TGT/.git" ]; then
  mkdir -p "$HERE/tgt"
  git clone https://github.com/proxy-adaptor-signatures/pas-rust "$TGT"
fi
git -C "$TGT" checkout -q "$COMMIT"
if ! git -C "$TGT" diff --quiet; then
  echo "TGT's code has local modifications; refusing to benchmark it." >&2
  exit 1
fi
(cd "$TGT" && cargo build --release -p sparkle_test -p luban_manager)

# Their harness starts a local message server (luban_manager, port 8000) that keeps
# its state in SQLite; stop if another one is already running.
if (echo > /dev/tcp/127.0.0.1/8000) 2>/dev/null; then
  echo "Port 8000 is in use, probably by another run of TGT's message server (luban_manager)." >&2
  echo "Wait for that run to finish, or stop it with: pkill luban_manager" >&2
  exit 1
fi

# Run their harness in a separate folder so that their repository stays untouched.
# The folder is on the Linux file system: SQLite fails on Windows drives (/mnt/c).
RUNROOT="${TMPDIR:-/tmp}/lpas_tgt_$LABEL"
OUT="$HERE/results/tgt_$LABEL"
rm -rf "$OUT"          # results of an earlier run with the same label
mkdir -p "$OUT"
for rep in $(seq 1 "$REPEATS"); do
  RUN="$RUNROOT/run_$rep"
  rm -rf "$RUN"
  mkdir -p "$RUN"
  cp "$TGT/built/run_bench.sh" "$TGT/built/paillier_keystore.json" "$RUN/"
  cp "$BIN/sparkle_test" "$BIN/luban_manager" "$RUN/"
  # One call of their script per (t, n). Their harness has no timeout, and when two
  # parties get the same id from the message server it waits forever, so a call
  # that takes longer than CONFIG_TIMEOUT seconds is stopped and repeated.
  for cfg in $CONFIGS; do
    ok=0
    for attempt in 1 2 3; do
      if (cd "$RUN" && timeout "$CONFIG_TIMEOUT" bash run_bench.sh -i "$ITERS" "$cfg"); then
        ok=1; break
      fi
      echo "TGT's harness failed or hung on ($cfg), attempt $attempt of 3." >&2
      pkill -f "$RUN/luban_manager" 2>/dev/null || true
      pkill -f "$RUN/sparkle_test" 2>/dev/null || true
      sleep 2
    done
    if [ "$ok" != 1 ]; then echo "Giving up on ($cfg)." >&2; exit 1; fi
  done
  for f in "$RUN"/benchmarks/bench_*.csv; do cp "$f" "$OUT/run${rep}_$(basename "$f")"; done
done

# Average the runs with their own script (built/benchmarks -> summary.csv).
python3 "$TGT/aggregate_benchmarks.py" -d "$OUT" -o "$OUT/summary.csv"

# Sizes of TGT's objects, computed with their library and their locked dependency versions.
cp "$TGT/Cargo.lock" "$HERE/tgt_sizes/Cargo.lock"
(cd "$HERE/tgt_sizes" && cargo run --release -q -- \
   --keystore "$TGT/built/paillier_keystore.json" --out "$HERE/results/tgt_sizes.json")
echo "TGT results in $OUT and $HERE/results/tgt_sizes.json"
