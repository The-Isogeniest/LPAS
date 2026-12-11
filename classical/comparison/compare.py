#!/usr/bin/env python3
"""Side-by-side time and size comparison: our classical instantiation vs TGT.

Reads
  results/bench_classical_<label>.json    (run_ours.sh)
  results/tgt_<label>/summary.csv          (run_tgt.sh: TGT's harness + their aggregate script)
  results/tgt_sizes.json                  (run_tgt.sh: sizes from TGT's library)
and writes results/compare_<label>.md, results/compare_<label>.tex (one-column
overview) and results/compare_<label>_paper.tex (the table in the paper's style).
With --template, only the paper table is written, with blank running times.

  python3 compare.py --label mine
"""
import argparse, csv, json, math, os, statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(HERE, "results")


def ms(x):
    """Milliseconds with three significant figures (whole ms from 100 ms)."""
    if x is None:
        return "--"
    if x >= 100:
        return f"{x:.0f}"
    if x == 0:
        return "0"
    d = max(0, 2 - math.floor(math.log10(x)))
    return f"{x:.{d}f}"


def mst(x):
    """As ms(), for the LaTeX table: values below 0.01 ms are shown as < 0.01."""
    return "$<$0.01" if x is not None and x < 0.01 else ms(x)


# TGT's Table 1 (ePrint 2026/395), in seconds, measured by the authors on an
# Apple M3 Max; reproduced here to check that their harness, run on this
# machine, gives the same picture.
TGT_PAPER = {
    (2, 3): (6.76e-5, 1.05e-4, 0.87, 3.4e-2, 6.7e-2, 1e-2, 3.11e-5),
    (3, 5): (4.96e-5, 7.69e-5, 0.97, 3.5e-2, 8.7e-2, 1e-2, 4.16e-5),
    (7, 10): (4.99e-5, 8.74e-5, 1.28, 3.5e-2, 0.16, 1e-2, 8.61e-5),
    (14, 20): (4.83e-5, 7.25e-5, 1.69, 3.5e-2, 0.29, 1e-2, 1.69e-4),
    (16, 30): (4.9e-5, 8.02e-5, 1.79, 3.4e-2, 0.32, 1e-2, 1.9e-4),
    (20, 30): (5.19e-5, 7.72e-5, 2.01, 3.5e-2, 0.39, 1e-2, 2.43e-4),
    (21, 40): (4.73e-5, 7.25e-5, 2.03, 3.5e-2, 0.41, 1e-2, 2.53e-4),
    (27, 40): (4.77e-5, 7.25e-5, 2.38, 3.5e-2, 0.52, 1e-2, 3.36e-4),
    (30, 40): (4.77e-5, 7.31e-5, 2.54, 3.5e-2, 0.58, 1e-2, 5.24e-4),
}
TGT_COLS = ("AdGen", "AdVerify", "ProxGen", "ProxGen_Compute", "Combine", "Adapt", "ReqExt")


def load_tgt(label):
    """TGT's own summary (their aggregate_benchmarks.py: mean over runs of the per-run means)."""
    path = os.path.join(R, f"tgt_{label}", "summary.csv")
    out = {}
    with open(path) as fh:
        for r in csv.DictReader(fh):
            out[(int(r["t"]), int(r["n"]))] = {k: int(v) / 1e6 for k, v in r.items() if k not in ("t", "n") and v}
    return out


# ---------------------------------------------------------------- paper table
# Output sizes with compact encodings (33-byte points, 32-byte scalars), from the
# constructions.  TGT: Fig. 4 of their paper with the parameters of their
# implementation (3072-bit Paillier modulus, 2047-bit ring-Pedersen modulus,
# l = 1024, epsilon = 300, 128-bit challenge for Pi^{log*}): Pi^{log*} has
# 1 313 B of commitment (S, A, Y, D) and 972 B of response (z1, z2, z3).
# Their code serialises it in more bytes (see tgt_sizes.json), and also sends a
# CWE ciphertext that is not part of the construction in their paper.
OUR_SIZES = {"vk": 33, "req": 130, "pi_req": 64, "advt": 2997, "pi_advt": 1908,
             "round1": 32, "round2": 33, "round3": 34, "presignature": 65, "signature": 65, "wit": 32}
TGT_COMPACT = {"vk": 33, "req": 33, "advt": 449, "pi_advt": 65, "paillier_ct": 768, "pi_log": 2285,
               "g_r": 33, "sparkle": 99, "proxy_output": 866, "signature": 65, "share": 34,
               "blinded_witness": 32}
PAPER_SETTING = (4, 8)  # t + 1 = 5 of n = 8 proxies active, as in the lattice measurements


def pt(x):
    """Running time for the paper table, in ms: blank if not measured yet."""
    if x is None:
        return ""
    if isinstance(x, str):
        return x
    if x >= 1000:
        return f"{x:,.0f}".replace(",", "\\,")
    if x >= 1:
        return f"{x:.1f}"
    if x >= 0.001:
        v = float(f"{x:.2g}")  # two significant figures, trailing zero kept
        return f"{v:.{1 - math.floor(math.log10(v))}f}"
    return "$<$0.001"


def paper_table(single=None, setup_ms=None, thr=None, tgt=None, osz=None, setting=PAPER_SETTING,
                cite="PAS", lattice_table="tab:lpas-sizes and implementation"):
    """LaTeX table in the style of the LPAS paper's measurement table, for one
    (t, n) setting: TGT vs ours.  Timing cells stay blank when results are missing."""
    osz = {**OUR_SIZES, **(osz or {})}
    T = TGT_COMPACT
    c = tuple(setting)
    k, n = c[0] + 1, c[1]
    s = (lambda key: single[key]) if single else (lambda key: None)
    tg = (lambda key: tgt[c][key]) if tgt and c in tgt else (lambda key: None)
    th = (lambda key: thr[c][key]["mean_ms"]) if thr and c in thr else (lambda key: None)
    g = lambda v: f"{v:,}".replace(",", "\\,")
    net = ""
    if tgt and c in tgt and "ProxGen" in tgt[c]:
        net = f" With local networking, TGT's $\\mathsf{{ProxGen}}$ takes {pt(tgt[c]['ProxGen'])}\\,ms."

    L = []
    a = L.append
    a("% Generated by comparison/compare.py.  Requires \\usepackage{booktabs}.")
    a("\\begin{table}[!htb]")
    a("\\centering\\scriptsize")
    a(f"\\caption{{Average running times and output sizes of TGT~\\cite{{PAS}} and of our classical "
      f"instantiation; $t={k}$ of $N={n}$ proxies take part.}}")
    a("\\label{tab:classical-tgt}")
    a("\\setlength{\\tabcolsep}{4pt}")
    a("\\begin{tabular*}{\\columnwidth}{@{\\extracolsep{\\fill}}lcrr@{}}")
    a("\\toprule")
    a("& By & Taylor \\emph{et al.}~\\cite{PAS} & Ours \\\\")
    a("\\midrule")
    a("\\multicolumn{4}{@{}l}{{Running time (ms)}} \\\\[1pt]")

    def row(name, by, t, o):
        a(f"{name} & {by} & {pt(t)} & {pt(o)} \\\\")

    NA = "$-$"
    row("$\\mathsf{Setup}$", NA, NA, setup_ms)
    row("$\\mathsf{ReqGen}$", "B", NA, s("ReqGen"))
    row("$\\mathsf{ReqVerify}$", "S", NA, s("ReqVerify"))
    row("$\\mathsf{AdGen}$$^{a}$", "S", tg("AdGen"), s("AdGen"))
    row("\\quad\\textit{of which proof}", "", "", s("NIZK.Prove R_advt"))
    row("$\\mathsf{AdVerify}$$^{a}$", "P", tg("AdVerify"), s("AdVerify"))
    row("$\\mathsf{ProxySign}$$^{b}$", "P", tg("ProxGen_Compute"), th("presign_per_proxy"))
    row("$\\mathsf{ProxySignCombine}$", "P", tg("Combine"), th("combine"))
    row("$\\mathsf{Adapt}$$^{c}$", "S", tg("Adapt"), s("Adapt"))
    row("$\\Pi.\\mathsf{Verify}$", "A", NA, s("Verify"))
    row("$\\mathsf{ProxyExt}$", "P", tg("ProxExt"), s("ProxyExt"))
    row("$\\mathsf{ReqExt}$", "B", tg("ReqExt"), s("ReqExt"))
    a("\\midrule")
    a("\\multicolumn{4}{@{}l}{{Output size (bytes)}} \\\\[1pt]")
    msg_tgt = T["sparkle"] + T["paillier_ct"] + T["pi_log"] + T["g_r"]
    msg_ours = osz["round1"] + osz["round2"] + osz["round3"]
    a(f"$\\mathsf{{vk}}$ & $-$ & {T['vk']} & {osz['vk']} \\\\")
    a(f"$\\mathsf{{req}}$ & B & {T['req']} & {osz['req']} \\\\")
    a(f"\\quad\\textit{{of which $\\pi_{{\\mathsf{{req}}}}$}} &  & $-$ & {osz['pi_req']} \\\\")
    a(f"$\\mathsf{{advt}}$ & S & {T['advt']} & {g(osz['advt'])} \\\\")
    a(f"\\quad\\textit{{of which $\\pi_{{\\mathsf{{advt}}}}$}} &  & {T['pi_advt']} & {g(osz['pi_advt'])} \\\\")
    a(f"Messages per proxy$^{{d}}$ & P & {g(msg_tgt)} & {msg_ours} \\\\")
    a(f"Proxy output$^{{e}}$ & P & {T['proxy_output']} & {osz['presignature']} \\\\")
    a(f"$\\sigma$ & S & {T['signature']} & {osz['signature']} \\\\")
    a(f"Sent to the buyer$^{{f}}$ & P & ${T['blinded_witness']}+{T['share']}t$ & {osz['wit']} \\\\")
    a("\\bottomrule")
    a("\\end{tabular*}")
    a("\\\\[3pt]")
    a("\\parbox{\\columnwidth}{\\footnotesize")
    a("$-$: none, or not timed by TGT's benchmark. TGT uses a 3072-bit Paillier modulus.")
    a("$^{a}$Ours includes $\\mathsf{ReqVerify}$.")
    a("$^{b}$Per proxy; TGT's excludes its key generation for the blinding factor, run for each exchange.")
    a("$^{c}$Without $\\mathsf{ProxyPreVerify}$.")
    a("$^{d}$To the other proxies, in one execution.")
    a("$^{e}$Ours: $\\tilde\\sigma$; TGT: $(R,c,\\tilde\\sigma)$.")
    a(f"$^{{f}}${T['blinded_witness'] + T['share'] * k}\\,B for $t={k}$.}}")
    a("\\end{table}")
    return "\n".join(L).replace("\\cite{PAS}", f"\\cite{{{cite}}}") + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default=os.environ.get("LPAS_HOST_LABEL", "host"))
    ap.add_argument("--cite", default="PAS", help="citation key of TGT's paper in the paper table")
    ap.add_argument("--setting", default=f"{PAPER_SETTING[0]},{PAPER_SETTING[1]}",
                    help="(t, n) of the paper table, with t + 1 proxies active (default 4,8: 5 of 8)")
    ap.add_argument("--template", action="store_true",
                    help="only write the paper table, with blank running times (results/table_template.tex)")
    a = ap.parse_args()
    setting = tuple(int(x) for x in a.setting.split(","))
    if a.template:
        tex = paper_table(setting=setting, cite=a.cite)
        os.makedirs(R, exist_ok=True)
        with open(os.path.join(R, "table_template.tex"), "w") as f:
            f.write(tex)
        print(tex)
        return
    ours = json.load(open(os.path.join(R, f"bench_classical_{a.label}.json")))
    tgt = load_tgt(a.label)
    tsz = json.load(open(os.path.join(R, "tgt_sizes.json")))
    single = {k: v["mean_ms"] for k, v in ours["single"].items()}
    osz = ours["sizes_bytes"]
    thr = {(r["t"], r["n"]): r for r in ours["threshold"]}
    configs = sorted(set(thr) & set(tgt))
    if not configs:
        raise SystemExit("no (t, n) measured by both")

    def tmean(fn):
        return st.mean(tgt[c][fn] for c in configs)

    md, tex = [], []
    md.append(f"# Classical setting: our construction vs TGT (`{a.label}`)\n")
    md.append(f"Ours: `classical/` ({ours['cpu']}). TGT: their code at commit e98b52a, measured with their "
              f"own harness `built/run_bench.sh`. Both on the same machine; (t, n) runs with t + 1 active "
              f"proxies, as in TGT's harness. Times are means in ms.\n")
    md.append("## Algorithms that do not depend on (t, n)\n")
    md.append("| algorithm | by | ours | TGT |\n|---|---|---:|---:|")
    fixed = [
        ("ReqGen", "buyer", single["ReqGen"], None),
        ("AdGen", "seller", single["AdGen"], tmean("AdGen")),
        ("AdVerify", "each proxy", single["AdVerify"], tmean("AdVerify")),
        ("Adapt (without PreVerify)", "seller", single["Adapt"], tmean("Adapt")),
        ("ProxExt", "proxies", single["ProxyExt"], tmean("ProxExt")),
    ]
    for name, by, o, t in fixed:
        md.append(f"| {name} | {by} | {ms(o)} | {ms(t)} |")
    md.append("\nTGT's ReqGen returns stmt, so it has no cost. Adapt is timed without PreVerify in both "
              "harnesses (TGT: Paillier decryption of r, then adaptation with wit + r).\n")
    md.append("## Per (t, n)\n")
    md.append("| (t, n) | active | pre-signing per proxy: ours | TGT ProxGen_c | Combine: ours | TGT | "
              "ReqExt: ours | TGT | TGT ProxGen with local networking | latency (compute): ours | TGT |")
    md.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    lat = {}
    for c in configs:
        o, t = thr[c], tgt[c]
        lo = (single["ReqGen"] + single["AdGen"] + o["adverify"]["mean_ms"] + o["presign_per_proxy"]["mean_ms"]
              + o["combine"]["mean_ms"] + single["Adapt"] + single["ProxyExt"] + single["ReqExt"])
        lt = (t["AdGen"] + t["AdVerify"] + t["ProxGen_Compute"] + t["Combine"] + t["Adapt"]
              + t["ProxExt"] + t["ReqExt"])
        lat[c] = (lo, lt)
        md.append(f"| ({c[0]}, {c[1]}) | {o['active']} | {ms(o['presign_per_proxy']['mean_ms'])} | "
                  f"{ms(t['ProxGen_Compute'])} | {ms(o['combine']['mean_ms'])} | {ms(t['Combine'])} | "
                  f"{ms(single['ReqExt'])} | {ms(t['ReqExt'])} | {ms(t['ProxGen'])} | {ms(lo)} | {ms(lt)} |")

    md.append("\nPer proxy: our pre-signing rounds 1-3 per proxy vs TGT's ProxGen_c (party 1's compute in "
              "algo_prox_gen: Sparkle rounds, Paillier encryption of r_i with its Pi_log* proof, CWE). "
              "TGT's ProxGen is their wall time with t + 1 threads and their local HTTP manager, including "
              "the staggered start of 50 ms per party in their harness; we have no counterpart. Latency is "
              "the sum over the critical path of the algorithms both harnesses time (one AdVerify and one "
              "proxy, as proxies run in parallel); PreVerify and Verify are left out of both.\n")
    md.append("## Sizes (bytes)\n")
    r_ours = osz["round1"] + osz["round2"] + osz["round3"]
    r_tgt = sum(tsz["round_bytes"])
    md.append("| object | ours | TGT |\n|---|---:|---:|")
    md.append(f"| request | {osz['req']} | {tsz['req']} |")
    md.append(f"| advertisement | {osz['advt']} | {tsz['advt']} |")
    md.append(f"| messages sent by each proxy | {r_ours} | {r_tgt} |")
    md.append(f"| proxy output to the seller | {osz['presignature']} | {tsz['proxy_output']} |")
    md.append(f"| signature (on chain) | {osz['signature']} | {tsz['signature']} |")
    md.append(f"| sent to the buyer | {osz['wit']} | {tsz['buyer_share']}·(t+1) + {tsz['blinded_witness']} |")
    md.append(f"\nTGT: Paillier modulus {tsz['paillier_modulus_bits']} bits; each proxy's round-4 message carries "
              f"a Paillier ciphertext ({tsz['paillier_ct']} B) and a Π_log* proof "
              f"({tsz['pi_log_commitment'] + tsz['pi_log_proof']} B) from paillier-zk, and a CWE ciphertext "
              f"({tsz['cwe']} B). TGT's per-exchange DKG for the blinding factor is excluded from their harness "
              f"and from this table. These are the sizes of TGT's implementation; the paper table "
              f"uses compact encodings, with which each proxy sends "
              f"{TGT_COMPACT['sparkle'] + TGT_COMPACT['paillier_ct'] + TGT_COMPACT['pi_log'] + TGT_COMPACT['g_r']} B "
              f"(Pi_log*: {TGT_COMPACT['pi_log']} B) and the CWE ciphertext, which is not part of the "
              f"construction in their paper, is left out.\n")
    md.append("| (t, n) | total per exchange: ours | TGT |\n|---|---:|---:|")
    comm = {}
    for c in configs:
        act = thr[c]["active"]
        co = osz["req"] + osz["advt"] + act * r_ours + osz["presignature"] + osz["signature"] + osz["wit"]
        ct = (tsz["req"] + tsz["advt"] + act * r_tgt + tsz["proxy_output"] + tsz["signature"]
              + act * tsz["buyer_share"] + tsz["blinded_witness"])
        comm[c] = (co, ct)
        md.append(f"| ({c[0]}, {c[1]}) | {co} | {ct} |")

    if any(c in TGT_PAPER for c in configs):
        md.append("\n## Check: TGT's harness on this machine vs their Table 1 (ms)\n")
        md.append("| (t, n) | " + " | ".join(f"{c}: here | paper" for c in TGT_COLS) + " |")
        md.append("|---|" + "---:|---:|" * len(TGT_COLS))
        for c in configs:
            if c in TGT_PAPER:
                cells = [f"{ms(tgt[c][k])} | {ms(v * 1000)}" for k, v in zip(TGT_COLS, TGT_PAPER[c])]
                md.append(f"| ({c[0]}, {c[1]}) | " + " | ".join(cells) + " |")
        md.append("\nTheir paper (Apple M3 Max, 16 cores) says t proxies participate; their harness "
                  "(`sparkle_test bench`) spawns parties 1..t+1, so the configuration (t, n) runs with t + 1 "
                  "proxies, and we do the same for ours.\n")

    # LaTeX: one table with times and communication per (t, n)
    tex.append("% Generated by comparison/compare.py.  Requires \\usepackage{booktabs}.")
    tex.append("\\begin{table}[t]\n\\centering\\footnotesize\\setlength{\\tabcolsep}{3pt}")
    tex.append("\\caption{Classical setting: our construction and the construction of Taylor et al., both "
               "measured on the same machine (times in ms, communication in KB; $t+1$ active proxies).}")
    tex.append("\\label{tab:classical-vs-tgt}")
    tex.append("\\begin{tabular*}{\\columnwidth}{@{\\extracolsep{\\fill}}lrrrrrrrr@{}}\n\\toprule")
    tex.append(" & \\multicolumn{2}{c}{per proxy} & \\multicolumn{2}{c}{Combine} & \\multicolumn{2}{c}{latency} "
               "& \\multicolumn{2}{c}{communication} \\\\")
    tex.append("\\cmidrule(lr){2-3}\\cmidrule(lr){4-5}\\cmidrule(lr){6-7}\\cmidrule(l){8-9}")
    tex.append("$(t,n)$ & ours & TGT & ours & TGT & ours & TGT & ours & TGT \\\\\n\\midrule")
    for c in configs:
        o, t = thr[c], tgt[c]
        tex.append(f"$({c[0]},{c[1]})$ & {mst(o['presign_per_proxy']['mean_ms'])} & {mst(t['ProxGen_Compute'])} & "
                   f"{mst(o['combine']['mean_ms'])} & {mst(t['Combine'])} & {mst(lat[c][0])} & {mst(lat[c][1])} & "
                   f"{comm[c][0]/1000:.1f} & {comm[c][1]/1000:.1f} \\\\")
    tex.append("\\midrule")
    tex.append(f"\\multicolumn{{9}}{{@{{}}p{{\\columnwidth}}@{{}}}}{{\\raggedright Independent of $(t,n)$, ours vs TGT: AdGen {mst(single['AdGen'])} vs {mst(tmean('AdGen'))}; "
               f"AdVerify {mst(single['AdVerify'])} vs {mst(tmean('AdVerify'))}; "
               f"Adapt {mst(single['Adapt'])} vs {mst(tmean('Adapt'))}; "
               f"advt {osz['advt']} vs {tsz['advt']} B}} \\\\")
    tex.append("\\bottomrule\n\\end{tabular*}\n\\end{table}")

    os.makedirs(R, exist_ok=True)
    paper = setting in thr and setting in tgt
    if paper:
        with open(os.path.join(R, f"compare_{a.label}_paper.tex"), "w") as f:
            f.write(paper_table(single, ours["setup"]["mean_ms"], thr, tgt, osz, setting=setting, cite=a.cite))
    with open(os.path.join(R, f"compare_{a.label}.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    with open(os.path.join(R, f"compare_{a.label}.tex"), "w") as f:
        f.write("\n".join(tex) + "\n")
    print("\n".join(md))
    print(f"\nwrote results/compare_{a.label}.md and compare_{a.label}.tex" +
          (f", and the paper table compare_{a.label}_paper.tex" if paper else
           f"; no paper table, as ({setting[0]}, {setting[1]}) was not measured (see --setting)"))


if __name__ == "__main__":
    main()
