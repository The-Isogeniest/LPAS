"""
Generate the LaTeX material for the paper from the measured results of one
machine: a per-algorithm table (time and output size), an end-to-end table
(two scenarios) and a sequence-diagram figure annotated with times and
sizes for the three instantiations.

    python3 paper_tables.py --host wsl            # -> results/paper/*.tex (+ preview.tex)

The platform in the table caption is the machine of the paper (SETUP_SHORT and
DEFAULT_OS below); change it when you use measurements from another machine.

Inputs (all written by run_all.sh / bench.py / measure_nizk.py):
    results/bench_<profile>_<host>.json              per-algorithm benchmark
    results/bench_<profile>_<host>_e2e.json          end-to-end, deployment scenario
    results/fig1_as_written/bench_<profile>_<host>_e2e.json   end-to-end, Fig. 1 as written
    nizk_lazer/results/nizk_runs_<profile>_<host>.jsonl       NIZK measurements

All times are means by default (--stat median for medians).  Algorithms
containing a proof (ReqGen, ReqVerify, AdGen, AdVerify) use the mean proving /
verification times of the dedicated NIZK measurements plus the mean of their
lattice part.  Proof sizes are means over all generated proofs.

    results/paper/lpas_table_algorithms.tex          Table 1 alone (per algorithm, full width)
    results/paper/lpas_table_algorithms_onecol.tex   the same table for one column
"""
from __future__ import annotations

import argparse
import json
import os
import statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILES = ["single", "pinoniot", "traccoon"]
# Operating system of the measurements in results/*_wsl*.  bench.py records it
# (system.os) from new runs on; these runs predate that, so it is given here.
DEFAULT_OS = "Ubuntu 26.04 LTS"


# ----------------------------------------------------------------------
def _json_or_none(path):
    return json.load(open(path)) if os.path.exists(path) else None


def load(host: str, nizk_host: str = "wsl"):
    """Result files of one machine.  The end-to-end files are optional (Table 1 does not
    need them); NIZK runs fall back to `nizk_host` if this host has none."""
    R = os.path.join(HERE, "results")
    Z = os.path.join(HERE, "nizk_lazer", "results")
    D = {}
    for p in PROFILES:
        zf = os.path.join(Z, f"nizk_runs_{p}_{host}.jsonl")
        if not os.path.exists(zf):
            zf = os.path.join(Z, f"nizk_runs_{p}_{nizk_host}.jsonl")
            print(f"note: no NIZK runs for host '{host}', using {os.path.relpath(zf, HERE)}")
        D[p] = {
            "bench": json.load(open(os.path.join(R, f"bench_{p}_{host}.json"))),
            "e2e": _json_or_none(os.path.join(R, f"bench_{p}_{host}_e2e.json")),
            "fig1": _json_or_none(os.path.join(R, "fig1_as_written", f"bench_{p}_{host}_e2e.json")),
            "nizk": [json.loads(l) for l in open(zf) if l.strip()],
        }
    return D


STAT = "mean"          # "mean" or "median", set from --stat
STAT_WORD = {"mean": "average", "median": "median"}


def _agg(xs):
    xs = list(xs)
    return st.mean(xs) if STAT == "mean" else st.median(xs)


def med(T, key):
    return T[key][f"{STAT}_ms"]


def find(T, prefix):
    for k, v in T.items():
        if k.startswith(prefix):
            return v[f"{STAT}_ms"]
    raise KeyError(prefix)


def numbers(D):
    """All numbers used in the tables and the figure (ms / KiB)."""
    N = {}
    for p in PROFILES:
        B, E, F, Z = D[p]["bench"], D[p]["e2e"], D[p]["fig1"], D[p]["nizk"]
        T, S = B["timings"], B["sizes"]
        nz = {k: 1000 * _agg(r[k] for r in Z)
              for k in ("prove_req_s", "verify_req_s", "prove_advt_s", "verify_advt_s")}
        kib = lambda key: [r[key] / 1024 for r in Z]
        n = {
            "runs_nizk": len(Z),
            "trials": B["trials"],
            "setup": find(T, "Setup ("),
            "reqgen": med(T, "  ReqGen: TDPKE.LocalKeyGen") + nz["prove_req_s"],
            "reqverify": nz["verify_req_s"],
            "adgen": nz["verify_req_s"] + med(T, "  AdGen: Gen_R + LocalPk + KeyAggr + TDPKE.Enc")
                     + nz["prove_advt_s"],
            "adverify": nz["verify_advt_s"],
            "enc": med(T, "TDPKE.Enc"),
            "preverify": med(T, "ProxyPreVerify (AS.PreVerify; AdVerify excluded)"),
            "adapt": med(T, "Adapt (relation checks + AS.Adapt)"),
            "verify": med(T, "Verify (Pi.Verify)"),
            "proxyext": med(T, "ProxyExt (AS.Ext)"),
            "reqext": med(T, "ReqExt (2x PartDec + DecAggr + checks)"),
            "prove_req": nz["prove_req_s"], "verify_req": nz["verify_req_s"],
            "prove_advt": nz["prove_advt_s"], "verify_advt": nz["verify_advt_s"],
            "pi_req": st.mean(kib("pi_req_bytes")), "pi_req_sd": st.pstdev(kib("pi_req_bytes")),
            "pi_advt": st.mean(kib("pi_advt_bytes")), "pi_advt_sd": st.pstdev(kib("pi_advt_bytes")),
            "vk": S["vk_kib"], "sig": S["sig_kib"], "ct": S["ct_kib"], "pk": S["tdpke_pk_kib"],
            "req_wo": S["req_without_proof_kib"], "advt_wo": S["advt_without_proof_kib"],
            "wit": (B and (2 * (256 if p != "traccoon" else 512) * (8 if p != "traccoon" else 9)) / 8 / 1024),
        }
        n["req"] = n["req_wo"] + n["pi_req"]
        n["advt"] = n["advt_wo"] + n["pi_advt"]
        if p == "single":
            n["presign"] = med(T, "ProxySign (AS.PreSign; AdVerify excluded)")
            n["attempts"] = B["extra"]["presign_attempts_mean"]
        else:
            n["presign"] = find(T, "Distributed ProxySign")
            n["rounds"] = [med(T, f"  ShareProxySign_{i} per party per execution") for i in (1, 2, 3)]
            n["combine"] = med(T, "  ProxySignCombine per execution")
            n["attempts"] = B["extra"]["attempts_mean"]
            n["msg"] = [S["threshold_message_bytes_per_party"][f"round{i}"] / 1024 for i in (1, 2, 3)]
            n["N"], n["t"] = B["extra"]["N"], B["extra"]["t"]
        for tag, R in (("dep", E), ("fig1", F)):
            if R is None:
                continue
            TT = R["timings"]
            n[tag] = {
                "buyer": find(TT, "  buyer: own computation"),
                "seller": find(TT, "  seller: own computation"),
                "proxy": find(TT, "  each proxy: own computation") if p != "single"
                else find(TT, "  proxy: own computation"),
                "signing_lat": find(TT, "[proxies] signing phase latency") if p != "single"
                else find(TT, "[proxy] ProxySign"),
                "latency": find(TT, "Exchange latency"),
                "total": find(TT, "Exchange total computation"),
                "trials": R["trials"], "rtt": R["extra"]["rtt_ms"],
                "skip": R["extra"]["seller_skips_adverify"],
                "attempts": R["extra"].get("attempts_mean", 1),
            }
        N[p] = n
    return N


# ----------------------------------------------------------------------
def ms(x):
    """Milliseconds with a sensible number of digits and thin-space grouping."""
    if x < 10:
        return f"{x:.1f}"
    s = f"{x:,.0f}"
    return s.replace(",", "\\,")


def kb(x, d=2):
    return f"{x:.{d}f}"


def triple(vals, unit_ms=True):
    """'a | b | c unit' with a common unit (ms or s) for a figure label."""
    sep = "\\,$\\vert$\\,"
    if unit_ms and max(vals) >= 1000:
        return sep.join(f"{v / 1000:.2f}" for v in vals) + "\\,s"
    if unit_ms:
        return sep.join((f"{v:.1f}" if v < 10 else f"{v:.0f}") for v in vals) + "\\,ms"
    return sep.join(f"{v:.2f}" for v in vals) + "\\,KiB"


SETUP_SHORT = (
    "Intel Core Ultra~7 258V laptop (up to 4.8\\,GHz, Turbo Boost on, 32\\,GB RAM), {os_text}, "
    "Python {python}, NumPy {numpy}, LaZer \\texttt{{b958e24}}; single-threaded, pinned to one core")


def ms3(x):
    """Milliseconds: one decimal below 1000 ms, whole ms above, thin-space thousands."""
    if x < 1000:
        return f"{x:.1f}"
    return f"{x:,.0f}".replace(",", "\\,")


def algorithms_table_tex(N, sysinfo):
    """Table 1: one row per algorithm, time and output size per instantiation."""
    s, pn, tr = N["single"], N["pinoniot"], N["traccoon"]
    P = (s, pn, tr)
    w = STAT_WORD[STAT]
    sf = lambda x: "$\\mathsf{" + x + "}$"
    L = []
    L.append("% Generated by paper_tables.py from the measurements in results/ -- do not edit by hand.")
    L.append("% Requires \\usepackage{booktabs}.")
    L.append("\\begin{table*}[t]")
    L.append("\\centering\\small")
    L.append("\\caption{%s running time and output size of each LPAS algorithm "
             "(B = buyer, S = seller, P = proxy, A = anyone; threshold instantiations with $N=%d$, $t=%d$). "
             "Times are %ss over %d proofs (%d for TRaccoon) for the NIZK parts and over %d--%d runs "
             "for the rest. Indented rows are parts of the row above, in both time and size. Platform: %s.}"
             % (w.capitalize(), pn["N"], pn["t"], w, s["runs_nizk"], tr["runs_nizk"],
                tr["trials"], s["trials"], SETUP_SHORT.format(**sysinfo)))
    L.append("\\label{tab:lpas-algorithms}")
    L.append("\\begin{tabular*}{\\textwidth}{@{\\extracolsep{\\fill}}lcl rr rr rr@{}}")
    L.append("\\toprule")
    L.append(" & & & \\multicolumn{2}{c}{Single-proxy LPAS} & \\multicolumn{2}{c}{Pino--Niot TLPAS} "
             "& \\multicolumn{2}{c}{TRaccoon TLPAS} \\\\")
    L.append("\\cmidrule(lr){4-5}\\cmidrule(lr){6-7}\\cmidrule(l){8-9}")
    L.append("Algorithm & By & Output & ms & KiB & ms & KiB & ms & KiB \\\\")
    L.append("\\midrule")

    def row(name, who, out, times, sizes=None, sub=False):
        cells = []
        for i in range(3):
            t = times[i]
            z = None if sizes is None else sizes[i]
            cells += ["--" if t is None else ms3(t), "--" if z is None else kb(z)]
        if sub:
            name = "\\quad\\textit{" + name + "}"
        L.append(f"{name} & {who} & {out} & " + " & ".join(cells) + " \\\\")

    col = lambda key: [n[key] for n in P]
    proxy_sign = [s["presign"], pn["presign"] / pn["t"], tr["presign"] / tr["t"]]
    adapt = [n["preverify"] + n["adapt"] for n in P]
    row(sf("Setup"), "--", "$\\mathsf{vk}$", col("setup"), col("vk"))
    row(sf("ReqGen"), "B", "$\\mathsf{req}$", col("reqgen"), col("req"))
    row("of which proof", "", "$\\pi_{\\mathsf{req}}$", col("prove_req"), col("pi_req"), sub=True)
    row(sf("ReqVerify"), "S", "", col("reqverify"))
    row(sf("AdGen") + "$^{a}$", "S", "$\\mathsf{advt}$", col("adgen"), col("advt"))
    row("of which proof", "", "$\\pi_{\\mathsf{advt}}$", col("prove_advt"), col("pi_advt"), sub=True)
    row(sf("AdVerify"), "P", "", col("adverify"))
    row(sf("ProxySign") + "$^{b}$", "P", "$\\tilde\\sigma$", proxy_sign, col("sig"))
    row(sf("Adapt") + "$^{c}$", "S", "$\\sigma$", adapt, col("sig"))
    row("$\\Pi.\\mathsf{Verify}$", "A", "", col("verify"))
    row(sf("ProxyExt"), "P", "$\\mathsf{wit}'$", col("proxyext"), col("wit"))
    row(sf("ReqExt"), "B", "$\\mathsf{wit}$", col("reqext"), col("wit"))
    L.append("\\bottomrule")
    L.append("\\end{tabular*}")
    L.append("\\\\[3pt]")
    notes = (
        "$^{a}$Includes $\\mathsf{ReqVerify}$ (row above) and $\\mathsf{TDPKE.Enc}$, which takes %s\\,/\\,%s\\,/\\,%s\\,ms. "
        "$^{b}$Per proxy (the proxies run in parallel), including restarts: %.2f\\,/\\,%.2f\\,/\\,%.2f "
        "executions on average. The size is that of the output $\\tilde\\sigma$; in addition, each proxy sends "
        "%s\\,KiB (Pino--Niot) or %s\\,KiB (TRaccoon) to the other proxies over the three rounds of one execution. "
        "$^{c}$Includes $\\mathsf{ProxyPreVerify}$ without its call to $\\mathsf{AdVerify}$."
        % (ms3(s["enc"]), ms3(pn["enc"]), ms3(tr["enc"]), s["attempts"], pn["attempts"], tr["attempts"],
           kb(sum(pn["msg"])), kb(sum(tr["msg"]))))
    L.append("\\parbox{\\textwidth}{\\footnotesize " + notes + "}")
    L.append("\\end{table*}")
    L.append("")
    return "\n".join(L) + "\n"


def algorithms_table_onecol_tex(N, sysinfo):
    """Table 1 for one column: running times on top, output sizes below."""
    s, pn, tr = N["single"], N["pinoniot"], N["traccoon"]
    P = (s, pn, tr)
    w = STAT_WORD[STAT]
    sf = lambda x: "$\\mathsf{" + x + "}$"
    L = []
    L.append("% Generated by paper_tables.py from the measurements in results/ -- do not edit by hand.")
    L.append("% One-column version of Table 1.  Requires \\usepackage{booktabs}.")
    L.append("\\begin{table}[t]")
    L.append("\\centering\\footnotesize")
    L.append("\\caption{%s running time and output size of each LPAS algorithm "
             "(B = buyer, S = seller, P = proxy, A = anyone; threshold instantiations with $N=%d$, $t=%d$). "
             "Times are %ss over %d proofs (%d for TRaccoon) for the NIZK parts and over %d--%d runs "
             "for the rest. Indented rows are parts of the row above. Platform: %s.}"
             % (w.capitalize(), pn["N"], pn["t"], w, s["runs_nizk"], tr["runs_nizk"],
                tr["trials"], s["trials"], SETUP_SHORT.format(**sysinfo)))
    L.append("\\label{tab:lpas-algorithms}")
    L.append("\\begin{tabular*}{\\columnwidth}{@{\\extracolsep{\\fill}}lcrrr@{}}")
    L.append("\\toprule")
    L.append(" & By & Single & Pino--Niot & TRaccoon \\\\")
    L.append("\\midrule")
    L.append("\\multicolumn{5}{@{}l}{\\emph{Running time (ms)}} \\\\[1pt]")

    def row(name, who, vals, fmt, sub=False):
        if sub:
            name = "\\quad\\textit{" + name + "}"
        L.append(f"{name} & {who} & " + " & ".join("--" if v is None else fmt(v) for v in vals) + " \\\\")

    col = lambda key: [n[key] for n in P]
    row(sf("Setup"), "--", col("setup"), ms3)
    row(sf("ReqGen"), "B", col("reqgen"), ms3)
    row("of which proof", "", col("prove_req"), ms3, sub=True)
    row(sf("ReqVerify"), "S", col("reqverify"), ms3)
    row(sf("AdGen") + "$^{a}$", "S", col("adgen"), ms3)
    row("of which proof", "", col("prove_advt"), ms3, sub=True)
    row(sf("AdVerify"), "P", col("adverify"), ms3)
    row(sf("ProxySign") + "$^{b}$", "P", [s["presign"], pn["presign"] / pn["t"], tr["presign"] / tr["t"]], ms3)
    row(sf("Adapt") + "$^{c}$", "S", [n["preverify"] + n["adapt"] for n in P], ms3)
    row("$\\Pi.\\mathsf{Verify}$", "A", col("verify"), ms3)
    row(sf("ProxyExt"), "P", col("proxyext"), ms3)
    row(sf("ReqExt"), "B", col("reqext"), ms3)
    L.append("\\midrule")
    L.append("\\multicolumn{5}{@{}l}{\\emph{Output size (KiB)}} \\\\[1pt]")
    row("$\\mathsf{vk}$", "--", col("vk"), kb)
    row("$\\mathsf{req}$", "B", col("req"), kb)
    row("of which $\\pi_{\\mathsf{req}}$", "", col("pi_req"), kb, sub=True)
    row("$\\mathsf{advt}$", "S", col("advt"), kb)
    row("of which $\\pi_{\\mathsf{advt}}$", "", col("pi_advt"), kb, sub=True)
    row("$\\tilde\\sigma$ and $\\sigma$", "P, S", col("sig"), kb)
    row("$\\mathsf{wit}'$ and $\\mathsf{wit}$", "P, B", col("wit"), kb)
    row("messages per proxy$^{d}$", "P", [None, sum(pn["msg"]), sum(tr["msg"])], kb)
    L.append("\\bottomrule")
    L.append("\\end{tabular*}")
    L.append("\\\\[3pt]")
    notes = (
        "$^{a}$Includes $\\mathsf{ReqVerify}$ and $\\mathsf{TDPKE.Enc}$, which takes %s\\,/\\,%s\\,/\\,%s\\,ms. "
        "$^{b}$Per proxy (the proxies run in parallel), including restarts: %.2f\\,/\\,%.2f\\,/\\,%.2f "
        "executions on average. "
        "$^{c}$Includes $\\mathsf{ProxyPreVerify}$ without its call to $\\mathsf{AdVerify}$. "
        "$^{d}$Sent to the other proxies over the three rounds of one execution, in addition to $\\tilde\\sigma$."
        % (ms3(s["enc"]), ms3(pn["enc"]), ms3(tr["enc"]), s["attempts"], pn["attempts"], tr["attempts"]))
    L.append("\\parbox{\\columnwidth}{\\scriptsize " + notes + "}")
    L.append("\\end{table}")
    L.append("")
    return "\n".join(L) + "\n"


def tables_tex(N, sysinfo):
    s, pn, tr = N["single"], N["pinoniot"], N["traccoon"]
    L = [algorithms_table_tex(N, sysinfo)]
    # ---------------- end-to-end table ----------------
    d0 = s["dep"]
    L.append("\\begin{table*}[t]")
    L.append("\\centering\\small")
    L.append("\\caption{Complete exchanges (%s of %d exchanges; %d for TRaccoon), each with fresh keys "
             "and all checks and proofs of Figure~\\ref{fig:generic-pas-simple}. Every proxy is timed separately; "
             "the latency assumes that the proxies run in parallel on their own machines (per step the "
             "slowest proxy counts), the total computation sums all parties. \\emph{Deployment}: network "
             "round-trip time %.0f\\,ms per message exchange on the critical path, and the seller's "
             "$\\mathsf{Adapt}$ checks only $\\mathsf{AS.PreVerify}$ (it created $\\mathsf{advt}$ itself). "
             "\\emph{As written}: Figure~\\ref{fig:generic-pas-simple} unchanged (the seller re-runs "
             "$\\mathsf{AdVerify}$), no network delay. Same machine as Table~\\ref{tab:lpas-algorithms}.}"
             % (STAT_WORD[STAT], d0["trials"], tr["dep"]["trials"], d0["rtt"]))
    L.append("\\label{tab:lpas-end-to-end}")
    L.append("\\begin{tabular}{@{}lrrrrrr@{}}")
    L.append("\\toprule")
    L.append(" & \\multicolumn{3}{c}{Deployment (s)} & \\multicolumn{3}{c}{As written (s)} \\\\")
    L.append("\\cmidrule(lr){2-4}\\cmidrule(l){5-7}")
    L.append(" & Single & Pino--Niot & TRaccoon & Single & Pino--Niot & TRaccoon \\\\")
    L.append("\\midrule")

    def erow(name, key, bold=False):
        vals = [N[p][tag][key] / 1000 for tag in ("dep", "fig1") for p in PROFILES]
        cells = [(f"\\textbf{{{v:.2f}}}" if bold else f"{v:.2f}") for v in vals]
        L.append(f"{name} & " + " & ".join(cells) + " \\\\")

    erow("Buyer: own computation", "buyer")
    erow("Seller: own computation", "seller")
    erow("Each proxy: own computation", "proxy")
    erow("Signing phase, proxies in parallel", "signing_lat")
    erow("\\textbf{Exchange latency}", "latency", bold=True)
    erow("Total computation, all parties", "total")
    L.append("\\bottomrule")
    L.append("\\end{tabular}")
    L.append("\\end{table*}")
    return "\n".join(L) + "\n"


# ----------------------------------------------------------------------
def figure_tex(N):
    s, pn, tr = N["single"], N["pinoniot"], N["traccoon"]
    tri = lambda key: triple([s[key], pn[key], tr[key]])
    kib3 = lambda key: triple([s[key], pn[key], tr[key]], unit_ms=False)
    adapt = triple([s["preverify"] + s["adapt"], pn["preverify"] + pn["adapt"],
                    tr["preverify"] + tr["adapt"]])
    per_proxy = (f"{s['presign']:.1f}\\,ms\\,$\\vert$\\,"
                 f"{sum(pn['rounds']):.1f}\\,ms\\,$\\times$\\,{pn['attempts']:.1f} exec.\\,$\\vert$\\,"
                 f"{sum(tr['rounds']):.1f}\\,ms")
    msgs = (f"PN {'/'.join(f'{x:.2f}' for x in pn['msg'])}\\,$\\vert$\\,"
            f"TR {'/'.join(f'{x:.2f}' for x in tr['msg'])}")
    combine = f"{pn['combine']:.1f}\\,$\\vert$\\,{tr['combine']:.1f}\\,ms"
    lat_dep = triple([N[p]["dep"]["latency"] for p in PROFILES])
    lat_f1 = triple([N[p]["fig1"]["latency"] for p in PROFILES])
    rtt = s["dep"]["rtt"]
    # lifeline x positions (cm); the proxy-seller gap is the widest because the
    # pre-signing note sits there
    xB, xP, xS, xL = 1.0, 5.7, 12.5, 17.2
    y = 0.0

    def nxt(dy):
        nonlocal y
        y = round(y - dy, 3)
        return y

    head, body = [], []
    h, a = head.append, body.append
    h("% Generated by paper_tables.py -- requires \\usepackage{tikz} and \\usetikzlibrary{arrows.meta}")
    h("\\begin{figure*}[t]")
    h("\\centering")
    h("\\resizebox{\\textwidth}{!}{%")
    h("\\begin{tikzpicture}[font=\\scriptsize,")
    h("  msg/.style={-{Latex[length=2mm]},thick},")
    h("  rd/.style={-{Latex[length=2mm]},dashed},")
    h("  nz/.style={draw,fill=orange!25,minimum width=3mm,minimum height=4.6mm,inner sep=0pt},")
    h("  lt/.style={draw,fill=teal!18,minimum width=3mm,minimum height=4.6mm,inner sep=0pt},")
    h("  lab/.style={align=left,inner sep=1pt,fill=white},")
    h("  ml/.style={align=center,inner sep=1pt,fill=white,above},")
    h("  party/.style={draw,rounded corners=2pt,fill=gray!12,minimum width=27mm,minimum height=7mm,align=center}]")
    for x, nm in ((xB, "Buyer"), (xP, "Proxies\\\\[-1pt]{\\tiny 1, or $t$ of $N$}"), (xS, "Seller"),
                  (xL, "Bulletin board\\\\[-1pt]{\\tiny / ledger}")):
        a(f"\\node[party] at ({x},0) {{\\normalsize {nm}}};")
    sf = lambda name: f"$\\mathsf{{{name}}}$"
    # ---- offline: request and advertisement ----
    yr = nxt(0.95)
    a(f"\\node[nz] at ({xB},{yr}) {{}};")
    a(f"\\node[lab,anchor=west] at ({xB + 0.3},{yr}) {{{sf('ReqGen')}, proves $\\pi_{{\\mathsf{{req}}}}$\\quad {tri('reqgen')}}};")
    y1 = nxt(0.72)
    a(f"\\draw[msg] ({xB},{y1}) -- ({xL},{y1}) node[ml,pos=0.5] {{$\\mathsf{{req}}=(\\mathsf{{stmt}},\\mathsf{{pk}}_B,\\pi_{{\\mathsf{{req}}}})$\\quad {kib3('req')}}};")
    y2 = nxt(0.55)
    a(f"\\draw[msg] ({xB},{y2}) -- ({xP},{y2}) node[ml,pos=0.5] {{delegation: board reference}};")
    y3 = nxt(0.55)
    a(f"\\draw[rd] ({xL},{y3}) -- ({xS},{y3}) node[ml,pos=0.5] {{reads $\\mathsf{{req}}$}};")
    ya = nxt(0.72)
    a(f"\\node[nz,minimum height=6.4mm] at ({xS},{ya}) {{}};")
    a(f"\\node[lab,anchor=west] at ({xS + 0.3},{ya}) {{{sf('AdGen')}: {sf('ReqVerify')}, {sf('Enc')}$(\\mathsf{{wit}})$,\\\\ proves $\\pi_{{\\mathsf{{advt}}}}$\\quad {tri('adgen')}}};")
    y4 = nxt(0.85)
    a(f"\\draw[msg] ({xS},{y4}) -- ({xP},{y4}) node[ml,pos=0.5] {{$\\mathsf{{advt}}=(\\mathsf{{stmt}}',\\mathsf{{ct}},\\pi_{{\\mathsf{{advt}}}})$\\quad {kib3('advt')}}};")
    # ---- signing session ----
    yv = nxt(0.72)
    a(f"\\node[nz] at ({xP},{yv}) {{}};")
    a(f"\\node[lab,anchor=west] at ({xP + 0.3},{yv}) {{{sf('AdVerify')} (each proxy, in parallel)\\quad {tri('adverify')}}};")
    yp = nxt(0.95)
    a(f"\\node[lt,minimum height=11mm] at ({xP},{yp}) {{}};")
    a(f"\\node[lab,anchor=west] at ({xP + 0.3},{yp}) {{{sf('ProxySign')} on $\\mathsf{{stmt}}'$ (threshold: {sf('ShareProxySign')}$_{{1,2,3}}$ broadcast rounds)\\\\"
      f" per proxy: {per_proxy}\\\\"
      f" per-proxy messages, rounds 1/2/3 (KiB): {msgs}\\\\"
      f" {sf('ProxySignCombine')}: {combine}}};")
    y5 = nxt(1.05)
    a(f"\\draw[msg] ({xP},{y5}) -- ({xS},{y5}) node[ml,pos=0.5] {{pre-signature $\\tilde\\sigma$\\quad {kib3('sig')}}};")
    # ---- settlement ----
    yd = nxt(0.72)
    a(f"\\node[lt,minimum height=6.4mm] at ({xS},{yd}) {{}};")
    a(f"\\node[lab,anchor=west] at ({xS + 0.3},{yd}) {{{sf('Adapt')}: {sf('AS.PreVerify')}, $\\sigma\\gets\\tilde\\sigma+\\mathsf{{wit}}'$\\\\ {adapt}\\enspace(Fig.~\\ref{{fig:generic-pas-simple}}: $+${sf('AdVerify')})}};")
    y6 = nxt(0.72)
    a(f"\\draw[msg] ({xS},{y6}) -- ({xL},{y6}) node[ml,pos=0.5] {{$\\sigma$ (payment)\\quad {kib3('sig')}}};")
    yf = nxt(0.6)
    a(f"\\node[lt] at ({xL},{yf}) {{}};")
    a(f"\\node[lab,anchor=east] at ({xL - 0.3},{yf}) {{$\\Pi.\\mathsf{{Verify}}$\\quad {tri('verify')}}};")
    y7 = nxt(0.6)
    a(f"\\draw[rd] ({xL},{y7}) -- ({xP},{y7}) node[ml,pos=0.5] {{reads $\\sigma$}};")
    ye = nxt(0.6)
    a(f"\\node[lt] at ({xP},{ye}) {{}};")
    a(f"\\node[lab,anchor=west] at ({xP + 0.3},{ye}) {{{sf('ProxyExt')}$\\to\\mathsf{{wit}}'$\\quad {tri('proxyext')}}};")
    y8 = nxt(0.6)
    a(f"\\draw[msg] ({xP},{y8}) -- ({xB},{y8}) node[ml,pos=0.5] {{$\\mathsf{{wit}}'$\\quad {kib3('wit')}}};")
    yx = nxt(0.72)
    a(f"\\node[lt,minimum height=6.4mm] at ({xB},{yx}) {{}};")
    a(f"\\node[lab,anchor=west] at ({xB + 0.3},{yx}) {{{sf('ReqExt')}: $2\\times${sf('PartDec')}, {sf('DecAggr')}$\\to\\mathsf{{wit}}$\\\\ {tri('reqext')}}};")
    yend = nxt(0.55)
    # lifelines and phase separators first, so that the white label boxes cover them
    for x in (xB, xP, xS, xL):
        h(f"\\draw[gray!60] ({x},-0.36) -- ({x},{yend:.3f});")
    for yy, lab in (((y4 + yv) / 2 - 0.05, "signing session"), ((y5 + yd) / 2 - 0.05, "settlement")):
        h(f"\\draw[gray,densely dotted] ({xB - 0.9},{yy:.3f}) -- ({xL + 1.3},{yy:.3f});")
        h(f"\\node[gray,anchor=south east,font=\\tiny,inner sep=1pt] at ({xL + 1.3},{yy:.3f}) {{{lab}}};")
    h(f"\\node[gray,anchor=south east,font=\\tiny,inner sep=1pt] at ({xL + 1.3},{yr + 0.22:.3f}) {{offline}};")
    # legend and latency
    yl = yend - 0.45
    a(f"\\node[nz] at ({xB - 0.4},{yl:.3f}) {{}}; \\node[lab,anchor=west] at ({xB - 0.2},{yl:.3f}) {{NIZK proving/verification}};")
    a(f"\\node[lt] at ({xB + 3.4},{yl:.3f}) {{}}; \\node[lab,anchor=west] at ({xB + 3.6},{yl:.3f}) {{lattice operations}};")
    a(f"\\node[lab,anchor=west] at ({xB + 6.5},{yl:.3f}) {{values: single-proxy\\,$\\vert$\\,Pino--Niot (PN)\\,$\\vert$\\,TRaccoon (TR), "
      f"$N={pn['N']}$, $t={pn['t']}$; {STAT_WORD[STAT]} times, message sizes in KiB}};")
    yl2 = yl - 0.45
    a(f"\\node[lab,anchor=west] at ({xB - 0.55},{yl2:.3f}) {{\\textbf{{Exchange latency}} (proxies in parallel): "
      f"deployment (RTT {rtt:.0f}\\,ms, seller skips its own {sf('AdVerify')}) \\textbf{{{lat_dep}}};\\enspace "
      f"as in Fig.~\\ref{{fig:generic-pas-simple}}, no network delay {lat_f1}}};")
    out = head + body
    out.append("\\end{tikzpicture}}")
    out.append("\\caption{One LPAS exchange as a sequence diagram, annotated with the " + STAT_WORD[STAT] + " running time of every step "
               "and the size of every message for the three instantiations (same machine and runs as "
               "Tables~\\ref{tab:lpas-algorithms} and~\\ref{tab:lpas-end-to-end}). Orange steps contain a NIZK proof "
               "or its verification; in the threshold instantiations every proxy runs the orange "
               "$\\mathsf{AdVerify}$ step and the three pre-signing rounds on its own machine.}")
    out.append("\\label{fig:lpas-sequence}")
    out.append("\\end{figure*}")
    return "\n".join(out) + "\n"


def preview_tex():
    return r"""\documentclass[10pt]{article}
\usepackage[paperwidth=21cm,paperheight=29.7cm,textwidth=17.8cm,top=1.5cm,bottom=1.5cm]{geometry}
\usepackage{amsmath,amssymb,booktabs,tikz}
\usetikzlibrary{arrows.meta}
\setlength{\belowcaptionskip}{4pt}
% stand-in label for Figure 1 of the paper, so that the references resolve in this preview
\makeatletter\newlabel{fig:generic-pas-simple}{{1}{1}}\makeatother
\begin{document}
\input{lpas_tables}
\input{lpas_sequence}
\end{document}
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="wsl",
                    help="LPAS_HOST_LABEL of the measurement run (default: wsl, the paper's results)")
    ap.add_argument("--nizk-host", default="wsl",
                    help="NIZK runs to use if --host has none, e.g. after 'run_all.sh recorded'")
    ap.add_argument("--stat", default="mean", choices=["mean", "median"],
                    help="statistic for all times (default: mean)")
    a = ap.parse_args()
    global STAT
    STAT = a.stat
    D = load(a.host, a.nizk_host)
    N = numbers(D)
    sysd = D["single"]["bench"]["system"]
    plat = sysd["platform"]
    kernel = plat.split("-")[1] if "-" in plat else plat
    glibc = plat.split("glibc")[-1] if "glibc" in plat else "?"
    kshort = ".".join(kernel.split(".")[:2])
    osname = sysd.get("os") or DEFAULT_OS
    os_text = f"{osname} (WSL2, Linux {kshort})" if "WSL" in plat else f"{osname} (Linux {kshort})"
    info = {"kernel": kernel, "glibc": glibc, "python": sysd["python"], "numpy": sysd["numpy"],
            "os_text": os_text}
    out = os.path.join(HERE, "results", "paper")
    os.makedirs(out, exist_ok=True)
    written = ["lpas_table_algorithms.tex", "lpas_table_algorithms_onecol.tex"]
    with open(os.path.join(out, "lpas_table_algorithms.tex"), "w") as f:
        f.write(algorithms_table_tex(N, info))
    with open(os.path.join(out, "lpas_table_algorithms_onecol.tex"), "w") as f:
        f.write(algorithms_table_onecol_tex(N, info))
    if all("dep" in N[p] and "fig1" in N[p] for p in PROFILES):
        with open(os.path.join(out, "lpas_tables.tex"), "w") as f:
            f.write(tables_tex(N, info))
        with open(os.path.join(out, "lpas_sequence.tex"), "w") as f:
            f.write(figure_tex(N))
        with open(os.path.join(out, "preview.tex"), "w") as f:
            f.write(preview_tex())
        written += ["lpas_tables.tex", "lpas_sequence.tex", "preview.tex"]
    else:
        print("note: end-to-end results missing, so only Table 1 is written "
              "(the end-to-end table and the figure need both end-to-end scenarios)")
    with open(os.path.join(out, "numbers.json"), "w") as f:
        json.dump(N, f, indent=2)
    written.append("numbers.json")
    print("wrote", ", ".join(os.path.join("results/paper", x) for x in written))

if __name__ == "__main__":
    main()
