"""
Measure real LaZer proofs for R_req and R_advt (sizes, proving and
verification times) with exactly the code path used by the protocol
(lazer_backend.LazerNIZK).

    python3 measure_nizk.py --profile single --runs 100
    python3 measure_nizk.py --profile pinoniot --runs 40 --append    # add more runs
    python3 measure_nizk.py --summarize [--only-host wsl]            # rebuild results/summary.json

For TRaccoon the advertisement proof is measured only if LPAS_TR_REAL_ADVT=1
(and advt_TR_params is built); it needs about 10-12 GB of memory.

Every run uses a fresh statement (new buyer key pk_B, new relation instances,
new ciphertext) under one verification key.  Times include LaZer's state
initialisation and statement setup, i.e. they are the full cost of
NIZK.Prove / NIZK.Verify.  Each run is appended to
results/nizk_runs_<profile>_<host>.jsonl (<host> = $LPAS_HOST_LABEL or the
host name); --summarize aggregates them.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import platform
import re
import socket
import statistics as st
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
RESULTS = os.path.join(HERE, "results")
TAGS = {"single": "S", "pinoniot": "PN", "traccoon": "TR"}


def header_estimate(name: str):
    """LaZer's proof-size estimate recorded in a generated header (KiB)."""
    path = os.path.join(HERE, "params", f"{name}.h")
    try:
        with open(path) as f:
            txt = f.read()
        m = re.search(r"// Proof size\s*\n//\s*~\s*([0-9.]+)\s*KiB", txt)
        return float(m.group(1)) if m else None
    except OSError:
        return None


def cpu_name() -> str:
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor()


def measure(profile: str, runs: int, append: bool):
    import tdpke as TD
    from lpas import LPAS
    from nizk import AdvtStatement, AdvtWitness
    from params import get_params
    from relation import gen_R

    p = get_params(profile)
    L = LPAS(p, nizk="lazer")
    pp, _ = L.setup() if not p.is_threshold else L.setup(min(p.N_max, 5), 3)
    host = os.environ.get("LPAS_HOST_LABEL") or socket.gethostname().split(".")[0]
    os.makedirs(RESULTS, exist_ok=True)
    path = os.path.join(RESULTS, f"nizk_runs_{p.name}_{host}.jsonl")
    mode = "a" if append else "w"
    nz, ppE = L.nizk, pp.ppE
    with open(path, mode) as f:
        for r in range(runs):
            stmt, wit = L.gen_statement(pp)
            pk_B, sk_B = TD.local_keygen(ppE, L.S)
            t0 = time.perf_counter()
            pi_req = nz.prove_req(pp.crs, ppE, pk_B, sk_B)
            t1 = time.perf_counter()
            ok_req = nz.verify_req(pp.crs, ppE, pk_B, pi_req)
            t2 = time.perf_counter()
            if not getattr(nz, "real_advt", True):
                rec = {"profile": p.name, "host": host, "cpu": cpu_name(),
                       "pi_req_bytes": len(pi_req), "prove_req_s": t1 - t0,
                       "verify_req_s": t2 - t1, "verified": bool(ok_req)}
                f.write(json.dumps(rec) + "\n")
                f.flush()
                print(f"[{p.name}] run {r + 1}/{runs}: pi_req {len(pi_req)} B, prove {t1 - t0:.3f} s, "
                      f"verify {t2 - t1:.3f} s, ok={rec['verified']}", flush=True)
                continue
            stmt_p, wit_p = gen_R(ppE.pm, L.S)
            pk = TD.key_aggr(ppE, pk_B, stmt_p)
            ct, rand = TD.enc(ppE, pk, wit, L.S, return_randomness=True)
            x = AdvtStatement(stmt, stmt_p, pk_B, stmt_p, ct)
            t3 = time.perf_counter()
            pi_advt = nz.prove_advt(pp.crs, ppE, x, AdvtWitness(wit, wit_p, rand))
            t4 = time.perf_counter()
            ok_advt = nz.verify_advt(pp.crs, ppE, x, pi_advt)
            t5 = time.perf_counter()
            rec = {"profile": p.name, "host": host, "cpu": cpu_name(),
                   "pi_req_bytes": len(pi_req), "pi_advt_bytes": len(pi_advt),
                   "prove_req_s": t1 - t0, "verify_req_s": t2 - t1,
                   "prove_advt_s": t4 - t3, "verify_advt_s": t5 - t4,
                   "verified": bool(ok_req and ok_advt)}
            f.write(json.dumps(rec) + "\n")
            f.flush()
            print(f"[{p.name}] run {r + 1}/{runs}: pi_req {len(pi_req)} B, pi_advt {len(pi_advt)} B, "
                  f"prove {t1 - t0:.3f}/{t4 - t3:.3f} s, verify {t2 - t1:.3f}/{t5 - t4:.3f} s, "
                  f"ok={rec['verified']}", flush=True)
    return path


def summarize(prefer_host: str = None, only_host: str = None):
    from params import PROFILES
    summary = {}
    for name, p in PROFILES.items():
        tag = TAGS[name]
        entry = {"lazer_estimate_req_kib": header_estimate(f"req_{tag}_params"),
                 "lazer_estimate_advt_kib": header_estimate(f"advt_{tag}_params"),
                 "paper_pi_req_kib": p.paper_pi_req_kib, "paper_pi_advt_kib": p.paper_pi_advt_kib,
                 "hosts": {}}
        for path in sorted(glob.glob(os.path.join(RESULTS, f"nizk_runs_{name}_*.jsonl"))):
            recs = [json.loads(l) for l in open(path) if l.strip()]
            if only_host and recs and recs[0]["host"] != only_host:
                continue
            if not recs:
                continue
            kibs_r = [r["pi_req_bytes"] / 1024 for r in recs]
            h = {"cpu": recs[0].get("cpu"), "runs": len(recs),
                 "all_verified": all(r["verified"] for r in recs),
                 "pi_req_kib_mean": st.mean(kibs_r), "pi_req_kib_sd": st.pstdev(kibs_r),
                 "pi_req_kib_min": min(kibs_r), "pi_req_kib_max": max(kibs_r),
                 "prove_req_s_mean": st.mean(r["prove_req_s"] for r in recs),
                 "verify_req_s_mean": st.mean(r["verify_req_s"] for r in recs)}
            if all("pi_advt_bytes" in r for r in recs):
                kibs_a = [r["pi_advt_bytes"] / 1024 for r in recs]
                h.update({"pi_advt_kib_mean": st.mean(kibs_a), "pi_advt_kib_sd": st.pstdev(kibs_a),
                          "pi_advt_kib_min": min(kibs_a), "pi_advt_kib_max": max(kibs_a),
                          "prove_advt_s_mean": st.mean(r["prove_advt_s"] for r in recs),
                          "verify_advt_s_mean": st.mean(r["verify_advt_s"] for r in recs)})
            entry["hosts"][recs[0]["host"]] = h
        hosts = entry["hosts"]

        def pick(key):
            """Host for one relation: prefer_host if it has data, else the one with most runs."""
            cand = [k for k in hosts if key in hosts[k]]
            if not cand:
                return None
            return prefer_host if prefer_host in cand else max(cand, key=lambda k: hosts[k]["runs"])

        h = pick("pi_req_kib_mean")
        if h:
            entry["pi_req_kib"] = hosts[h]["pi_req_kib_mean"]
            entry["prove_req_s"] = hosts[h]["prove_req_s_mean"]
            entry["verify_req_s"] = hosts[h]["verify_req_s_mean"]
            entry["runs_req"], entry["host_req"] = hosts[h]["runs"], h
            entry["source_req"] = f"real LaZer proofs, mean of {hosts[h]['runs']} runs on {h}"
        else:
            entry["pi_req_kib"] = entry["lazer_estimate_req_kib"]
            entry["source_req"] = "LaZer size estimate (lin-codegen); no real proofs recorded"
        h = pick("pi_advt_kib_mean")
        if h:
            entry["pi_advt_kib"] = hosts[h]["pi_advt_kib_mean"]
            entry["prove_advt_s"] = hosts[h]["prove_advt_s_mean"]
            entry["verify_advt_s"] = hosts[h]["verify_advt_s_mean"]
            entry["runs_advt"], entry["host_advt"] = hosts[h]["runs"], h
            entry["source_advt"] = f"real LaZer proofs, mean of {hosts[h]['runs']} runs on {h}"
        else:
            entry["pi_advt_kib"] = entry["lazer_estimate_advt_kib"]
            entry["source_advt"] = "LaZer size estimate (lin-codegen); no real proofs recorded" + (
                " (TRaccoon needs LPAS_TR_REAL_ADVT=1 and about 10-12 GB)" if name == "traccoon" else "")
        summary[name] = entry
    with open(os.path.join(RESULTS, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", choices=["single", "pinoniot", "traccoon"],
                    help="traccoon: request proof only (its R_advt proof does not fit in memory)")
    ap.add_argument("--runs", type=int, default=100)
    ap.add_argument("--append", action="store_true")
    ap.add_argument("--summarize", action="store_true")
    ap.add_argument("--prefer-host", default=None)
    ap.add_argument("--only-host", default=None,
                    help="summarize only the runs recorded under this host label")
    a = ap.parse_args()
    if a.profile:
        measure(a.profile, a.runs, a.append)
    if a.summarize or a.profile:
        summarize(a.prefer_host, a.only_host)
