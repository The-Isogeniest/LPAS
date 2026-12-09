"""
Combine the benchmark and NIZK results of one machine into a single report
(results/REPORT_<host>.md), in the format of the README tables.

    python3 make_report.py --host wsl
"""
from __future__ import annotations

import argparse
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILES = ["single", "pinoniot", "traccoon"]
NAMES = {"single": "single LPAS", "pinoniot": "Pino–Niot TLPAS", "traccoon": "TRaccoon TLPAS"}
PAPER = {   # Table 4 (KiB): vk, pi_req, req, pi_advt, advt, sig
    "single": (2.14, 25.849, 32.099, 85.840, 120.215, 6.28),
    "pinoniot": (2.27, 26.079, 32.579, 85.913, 121.663, 6.53),
    "traccoon": (5.64, 43.585, 77.335, 187.164, 355.914, 30.47),
}
ROWS = [
    ("Setup / key generation", ["Setup (Pi.KeyGen + TDPKE.Setup + crs)", "Setup (TS.KeyGen"]),
    ("ReqGen (incl. NIZK.Prove R_req)", ["ReqGen (total)"]),
    ("  NIZK.Prove(R_req)", ["  ReqGen: NIZK.Prove(R_req)"]),
    ("ReqVerify (NIZK.Verify R_req)", ["ReqVerify (NIZK.Verify(R_req))"]),
    ("AdGen (incl. ReqVerify and NIZK.Prove R_advt)", ["AdGen (total)"]),
    ("  Gen_R + LocalPk + KeyAggr + TDPKE.Enc", ["  AdGen: Gen_R + LocalPk + KeyAggr + TDPKE.Enc"]),
    ("  NIZK.Prove(R_advt)", ["  AdGen: NIZK.Prove(R_advt)"]),
    ("AdVerify (NIZK.Verify R_advt)", ["AdVerify (NIZK.Verify(R_advt))"]),
    ("ProxySign / distributed pre-signing", ["ProxySign (AS.PreSign", "Distributed ProxySign"]),
    ("  ShareProxySign_1 / _2 / _3 per party", ["SHARE"]),
    ("ProxyPreVerify (AdVerify excluded)", ["ProxyPreVerify"]),
    ("Adapt", ["Adapt ("]),
    ("Verify (final signature)", ["Verify (Pi.Verify)"]),
    ("ProxyExt", ["ProxyExt"]),
    ("ReqExt (2 PartDec + DecAggr)", ["ReqExt"]),
    ("TDPKE.Enc", ["TDPKE.Enc"]),
]


def find(T: dict, prefixes):
    for pre in prefixes:
        for k, v in T.items():
            if k.startswith(pre):
                return k, v
    return None, None


def fmt_ms(v):
    if v is None:
        return "–"
    return f"{v:,.1f}" if v < 100 else f"{v:,.0f}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True, help="host label used for the runs (LPAS_HOST_LABEL)")
    a = ap.parse_args()
    res = {}
    for p in PROFILES:
        path = os.path.join(HERE, "results", f"bench_{p}_{a.host}.json")
        if os.path.exists(path):
            res[p] = json.load(open(path))
    if not res:
        raise SystemExit(f"no results/bench_*_{a.host}.json found")
    nizk = {}
    sp = os.path.join(HERE, "nizk_lazer", "results", "summary.json")
    if os.path.exists(sp):
        nizk = json.load(open(sp))
    profs = [p for p in PROFILES if p in res]
    sysi = next(iter(res.values()))["system"]
    out = [f"# LPAS results on `{a.host}`", "",
           f"Machine: {sysi.get('cpu', sysi.get('processor'))} ({sysi.get('cores')} cores), "
           f"{sysi['platform']}, Python {sysi['python']}, numpy {sysi['numpy']}.", ""]
    for p in profs:
        r = res[p]
        out.append(f"* {NAMES[p]}: mode `{r.get('mode', 'auto')}`, NIZK back end: {r['nizk_backend']}; "
                   f"{r['trials']} runs of the lattice algorithms, {r['nizk_trials']} of the NIZK steps"
                   + (f"; threshold N={r['extra']['N']}, t={r['extra']['t']}" if "N" in r["extra"] else ""))
    out += ["", "## Timings (mean, ms)", "",
            "| algorithm | " + " | ".join(NAMES[p] for p in profs) + " |",
            "|---|" + "---:|" * len(profs)]
    notes = set()
    for label, keys in ROWS:
        cells = []
        for p in profs:
            T = res[p]["timings"]
            if keys == ["SHARE"]:
                vals = [T.get(f"  ShareProxySign_{i} per party per execution") for i in (1, 2, 3)]
                cells.append(" / ".join(fmt_ms(v["mean_ms"]) for v in vals) if all(vals) else "–")
                continue
            k, v = find(T, keys)
            if v is None:
                cells.append("–")
                continue
            txt = fmt_ms(v["mean_ms"])
            stand_req = not res[p].get("nizk_real_req") and \
                not T.get("  ReqGen: NIZK.Prove(R_req)", {}).get("recorded")
            stand_advt = not res[p].get("nizk_real_advt") and \
                not T.get("  AdGen: NIZK.Prove(R_advt)", {}).get("recorded")
            uses_req = "R_req" in k or k in ("ReqGen (total)", "AdGen (total)", "  AdGen: ReqVerify")
            uses_advt = "R_advt" in k or k == "AdGen (total)"
            if (uses_req and stand_req) or (uses_advt and stand_advt):
                txt += " *"
                notes.add("* includes the reference stand-in instead of a LaZer proof")
            elif v.get("recorded"):
                txt += " ‡"
                notes.add("‡ uses NIZK times recorded with `nizk_lazer/measure_nizk.py` on this "
                          "machine, not proofs run in this benchmark")
            cells.append(txt)
        out.append(f"| {label} | " + " | ".join(cells) + " |")
    out += [""] + sorted(notes) + [""]
    for p in profs:
        e = res[p]["extra"]
        if "attempts_mean" in e:
            out.append(f"{NAMES[p]}: {e['attempts_mean']:.2f} executions per pre-signature on average; "
                       f"per-party broadcast bytes per round: "
                       f"{res[p]['sizes'].get('threshold_message_bytes_per_party')}.")
    out += ["", "## Sizes (KiB)", "",
            "| object | " + " | ".join(f"{NAMES[p]} | paper" for p in profs) + " |",
            "|---|" + "---:|---:|" * len(profs)]
    keys = [("vk", "vk_kib", 0), ("π_req", "pi_req_kib", 1), ("req = (stmt, pk_B, π_req)", "req_kib", 2),
            ("π_advt", "pi_advt_kib", 3), ("advt = (stmt′, ct, π_advt)", "advt_kib", 4),
            ("pre-signature = signature", "sig_kib", 5), ("TDPKE pk", "tdpke_pk_kib", None),
            ("TDPKE ct", "ct_kib", None)]
    for label, key, i in keys:
        cells = []
        for p in profs:
            v = res[p]["sizes"].get(key)
            cells.append("–" if v is None else f"{v:.3f}")
            cells.append("" if i is None else f"{PAPER[p][i]:.3f}")
        out.append(f"| {label} | " + " | ".join(cells) + " |")
    out.append("")
    for p in profs:
        out.append(f"* {NAMES[p]} proof sizes: {res[p]['sizes']['proof_size_source']}.")
    if nizk:
        out += ["", "## NIZK measurements (nizk_lazer/results/summary.json)", "",
                "| | runs | π_req (KiB) | π_advt (KiB) | prove req / advt (s) | verify req / advt (s) |",
                "|---|---:|---:|---:|---:|---:|"]
        for p in profs:
            h = nizk.get(p, {}).get("hosts", {}).get(a.host)
            if not h:
                continue
            adv = (f"{h['pi_advt_kib_mean']:.3f} ± {h['pi_advt_kib_sd']:.3f}"
                   if "pi_advt_kib_mean" in h else "–")
            pa = f"{h['prove_advt_s_mean']:.3f}" if "prove_advt_s_mean" in h else "–"
            va = f"{h['verify_advt_s_mean']:.3f}" if "verify_advt_s_mean" in h else "–"
            out.append(f"| {NAMES[p]} | {h['runs']} | {h['pi_req_kib_mean']:.3f} ± {h['pi_req_kib_sd']:.3f} "
                       f"| {adv} | {h['prove_req_s_mean']:.3f} / {pa} | {h['verify_req_s_mean']:.3f} / {va} |")
    # ---------------- end-to-end exchanges ----------------
    e2e = {}
    for p in PROFILES:
        ep = os.path.join(HERE, "results", f"bench_{p}_{a.host}_e2e.json")
        if os.path.exists(ep):
            e2e[p] = json.load(open(ep))
    if e2e:
        eprofs = [p for p in PROFILES if p in e2e]
        out += ["", "## End-to-end protocol (mean per complete exchange, ms)", "",
                "Every exchange runs the whole protocol with all checks and real proofs: ReqGen -> "
                "AdGen (with ReqVerify) -> ProxySign (with AdVerify, run by every proxy) -> Adapt "
                "(with ProxyPreVerify) -> Verify -> ProxyExt -> ReqExt.  Each proxy is timed "
                "separately; the latency assumes the proxies run in parallel on their own machines "
                "(per step the slowest proxy counts), the total computation sums all parties.", "",
                "| step | " + " | ".join(NAMES[p] for p in eprofs) + " |",
                "|---|" + "---:|" * len(eprofs)]
        erows = [("[buyer] ReqGen", ["[buyer] ReqGen"]),
                 ("[seller] AdGen", ["[seller] AdGen"]),
                 ("[proxy] ProxySign incl. AdVerify (single proxy)", ["[proxy] ProxySign"]),
                 ("[each proxy] AdVerify (mean)", ["[each proxy] AdVerify, mean"]),
                 ("[each proxy] rounds 1 / 2 / 3, all executions (mean)", ["ROUNDS"]),
                 ("[proxies] signing phase latency (parallel)", ["[proxies] signing phase latency"]),
                 ("[proxies] signing phase total computation", ["[proxies] signing phase total"]),
                 ("[seller] Adapt", ["[seller] Adapt"]),
                 ("[anyone] Verify", ["[anyone] Verify"]),
                 ("[buyer] ProxyExt", ["[buyer] ProxyExt"]),
                 ("[buyer] ReqExt", ["[buyer] ReqExt"]),
                 ("**exchange latency (critical path)**", ["Exchange latency"]),
                 ("exchange total computation (all parties)", ["Exchange total computation"]),
                 ("  buyer: own computation", ["  buyer: own"]),
                 ("  seller: own computation", ["  seller: own"]),
                 ("  each proxy: own computation", ["  each proxy: own", "  proxy: own"])]
        for label, keys in erows:
            cells = []
            for p in eprofs:
                if keys == ["ROUNDS"]:
                    vals = [e2e[p]["timings"].get(f"[each proxy] ShareProxySign_{i} (all executions), "
                                                  f"mean over proxies") for i in (1, 2, 3)]
                    cells.append(" / ".join(fmt_ms(v["mean_ms"]) for v in vals) if all(vals) else "–")
                    continue
                k, v = find(e2e[p]["timings"], keys)
                cells.append("–" if v is None else fmt_ms(v["mean_ms"]))
            out.append(f"| {label} | " + " | ".join(cells) + " |")
        out.append("")
        for p in eprofs:
            r_ = e2e[p]
            out.append(f"* {NAMES[p]}: {r_['trials']} exchanges, mode `{r_.get('mode')}`, NIZK back end: "
                       f"{r_['nizk_backend']}; proofs π_req / π_advt = {r_['sizes']['pi_req_kib']:.3f} / "
                       f"{r_['sizes']['pi_advt_kib']:.3f} KiB"
                       + (f"; {r_['extra']['t']} of {r_['extra']['N']} proxies, "
                          f"{r_['extra']['attempts_mean']:.2f} executions per pre-signature"
                          if "N" in r_.get("extra", {}) else "")
                       + f"; assumed RTT {r_.get('extra', {}).get('rtt_ms', 0)} ms; seller's Adapt "
                       + ("without" if r_.get("extra", {}).get("seller_skips_adverify") else "with")
                       + " AdVerify")
    path = os.path.join(HERE, "results", f"REPORT_{a.host}.md")
    with open(path, "w") as f:
        f.write("\n".join(out) + "\n")
    print("\n".join(out))
    print(f"\nwrote {path}")


if __name__ == "__main__":
    main()
