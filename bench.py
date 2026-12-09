"""
Benchmark every LPAS / TLPAS algorithm and measure all object sizes.

    python3 bench.py --profile single   [--trials 50] [--nizk-trials 10]
    python3 bench.py --profile pinoniot --N 8 --t 5
    python3 bench.py --profile traccoon --N 8 --t 5
    python3 bench.py --all
    python3 bench.py --profile traccoon --mode real       # every proof with LaZer
    python3 bench.py --profile traccoon --mode recorded   # no proofs run, recorded NIZK numbers
    python3 bench.py --profile single --mode real --end-to-end --trials 10
                                       # complete exchanges with every check and real proofs

Modes:
  real      LaZer proofs for both relations of every profile (TRaccoon's
            advertisement proof needs about 10-12 GB of memory).
  recorded  the protocol runs with the reference stand-in; NIZK sizes and
            prove/verify times are taken from nizk_lazer/results/summary.json
            (written by nizk_lazer/measure_nizk.py), else LaZer's size estimate.
  auto      (default) LaZer where available, recorded values otherwise.

Two phases:
  A. NIZK-bearing steps (ReqGen, ReqVerify, AdGen, AdVerify) with the selected
     NIZK back end, `--nizk-trials` fresh executions.
  B. All lattice algorithms (KeyGen, Gen_R, TDPKE, ProxySign / distributed
     pre-signing, ProxyPreVerify, Adapt, Verify, ProxyExt, ReqExt),
     `--trials` fresh executions.  These steps take their inputs from TDPKE
     directly, the cost of AdVerify being reported separately in phase A.

Results are printed and written to results/bench_<profile>_<host>.{json,md}.
Proof sizes come from real LaZer proofs when the LaZer back end is active,
otherwise from the LaZer measurements/estimates recorded in nizk_lazer/results.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import statistics as stats
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import adaptor as AS            # noqa: E402
import signature as SIG         # noqa: E402
import tdpke as TD              # noqa: E402
import threshold as TH          # noqa: E402
from common import public_matrix   # noqa: E402
from encoding import encode_rq_vec, kib   # noqa: E402
from hashing import h256         # noqa: E402
from lpas import LPAS, Advertisement, Request   # noqa: E402
from params import PROFILES, get_params   # noqa: E402
from relation import gen_R      # noqa: E402

PAPER_TABLE4 = {   # KiB: |vk|, |pi_req|, |req|, |pi_advt|, |advt|, |sig|
    "single":   (2.14, 25.849, 32.099, 85.840, 120.215, 6.28),
    "pinoniot": (2.27, 26.079, 32.579, 85.913, 121.663, 6.53),
    "traccoon": (5.64, 43.585, 77.335, 187.164, 355.914, 30.47),
}


class Timer:
    def __init__(self):
        self.data = {}

    def add(self, key, dt):
        self.data.setdefault(key, []).append(dt)

    def run(self, key, f, *a, **kw):
        t0 = time.perf_counter()
        r = f(*a, **kw)
        self.add(key, time.perf_counter() - t0)
        return r

    def summary(self):
        out = {}
        for k, v in self.data.items():
            ms = [x * 1000 for x in v]
            out[k] = {"runs": len(ms), "mean_ms": stats.mean(ms), "median_ms": stats.median(ms),
                      "min_ms": min(ms), "max_ms": max(ms),
                      "stdev_ms": stats.pstdev(ms) if len(ms) > 1 else 0.0}
        return out


def system_info():
    info = {"host": os.environ.get("LPAS_HOST_LABEL") or socket.gethostname(),
            "platform": platform.platform(),
            "python": platform.python_version(), "numpy": np.__version__,
            "processor": platform.processor()}
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    info["cpu"] = line.split(":", 1)[1].strip()
                    break
        info["cores"] = os.cpu_count()
    except OSError:
        pass
    try:                                    # distribution, e.g. "Ubuntu 26.04 LTS"
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    info["os"] = line.split("=", 1)[1].strip().strip('"')
                    break
    except OSError:
        pass
    return info


def recorded_proof_sizes(profile: str):
    """LaZer proof sizes recorded in nizk_lazer/results/summary.json (KiB)."""
    path = os.path.join(HERE, "nizk_lazer", "results", "summary.json")
    try:
        with open(path) as f:
            data = json.load(f)
        return data.get(profile)
    except (OSError, ValueError):
        return None


# ----------------------------------------------------------------------
def phase_a(L: LPAS, pp, trials: int, T: Timer, sizes: dict):
    """NIZK-bearing steps, with the NIZK work separated from the lattice work."""
    from nizk import AdvtStatement, AdvtWitness
    p, nizk, ppE = L.p, L.nizk, pp.ppE
    for _ in range(trials):
        stmt, wit = L.gen_statement(pp)
        # ReqGen = TDPKE.LocalKeyGen + NIZK.Prove(R_req)
        t0 = time.perf_counter()
        pk_B, sk_B = TD.local_keygen(ppE, L.S)
        t1 = time.perf_counter()
        pi_req = nizk.prove_req(pp.crs, ppE, pk_B, sk_B)
        t2 = time.perf_counter()
        T.add("ReqGen (total)", t2 - t0)
        T.add("  ReqGen: TDPKE.LocalKeyGen", t1 - t0)
        T.add("  ReqGen: NIZK.Prove(R_req)", t2 - t1)
        req = Request(stmt, pk_B, pi_req)
        assert T.run("ReqVerify (NIZK.Verify(R_req))", L.req_verify, pp, req, stmt)
        # AdGen = ReqVerify + Gen_R + LocalPk + KeyAggr + Enc + NIZK.Prove(R_advt)
        t0 = time.perf_counter()
        assert L.req_verify(pp, req, req.stmt)
        t1 = time.perf_counter()
        stmt_p, wit_p = gen_R(ppE.pm, L.S)
        pk_S = TD.local_pk(ppE, wit_p)
        pk = TD.key_aggr(ppE, pk_B, pk_S)
        ct, rand = TD.enc(ppE, pk, wit, L.S, return_randomness=True)
        t2 = time.perf_counter()
        x = AdvtStatement(stmt, stmt_p, pk_B, pk_S, ct)
        pi_advt = nizk.prove_advt(pp.crs, ppE, x, AdvtWitness(wit, wit_p, rand))
        t3 = time.perf_counter()
        T.add("AdGen (total)", t3 - t0)
        T.add("  AdGen: ReqVerify", t1 - t0)
        T.add("  AdGen: Gen_R + LocalPk + KeyAggr + TDPKE.Enc", t2 - t1)
        T.add("  AdGen: NIZK.Prove(R_advt)", t3 - t2)
        advt = Advertisement(stmt_p, ct, pi_advt)
        assert T.run("AdVerify (NIZK.Verify(R_advt))", L.ad_verify, pp, req, advt)
        sizes.setdefault("pi_req", []).append(len(pi_req))
        sizes.setdefault("pi_advt", []).append(len(pi_advt))
        sizes["req_wo_proof"] = len(req.to_bytes(p)) - len(pi_req)
        sizes["advt_wo_proof"] = len(advt.to_bytes(p)) - len(pi_advt)


def make_advt_without_proof(L: LPAS, pp, stmt, wit):
    """(req, st_B, advt, st_advt) generated with TDPKE only (no proofs)."""
    pk_B, sk_B = TD.local_keygen(pp.ppE, L.S)
    stmt_p, wit_p = gen_R(pp.ppE.pm, L.S)
    pk = TD.key_aggr(pp.ppE, pk_B, stmt_p)
    ct = TD.enc(pp.ppE, pk, wit, L.S)
    return Request(stmt, pk_B, b""), sk_B, Advertisement(stmt_p, ct, b""), wit_p


def phase_b_single(L: LPAS, trials: int, T: Timer, sizes: dict):
    p = L.p
    msg = b"LPAS benchmark message"
    attempts = []
    for _ in range(trials):
        pp, sk = T.run("Setup (Pi.KeyGen + TDPKE.Setup + crs)", L.setup)
        stmt, wit = T.run("Gen_R", L.gen_statement, pp)
        req, sk_B, advt, wit_p = make_advt_without_proof(L, pp, stmt, wit)
        T.run("TDPKE.Enc", TD.enc, pp.ppE, TD.key_aggr(pp.ppE, req.pk_B, advt.pk_S), wit, L.S)
        st = {}
        pre = T.run("ProxySign (AS.PreSign; AdVerify excluded)", L.proxy_sign, pp, sk, msg, req,
                    advt, st, skip_adverify=True)
        attempts.append(st["attempts"])
        assert T.run("ProxyPreVerify (AS.PreVerify; AdVerify excluded)", L.proxy_pre_verify, pp,
                     msg, req, advt, pre, skip_adverify=True)
        sig = T.run("Adapt (relation checks + AS.Adapt)", L.adapt, pp, msg, req, advt, pre, wit,
                    wit_p, skip_checks=True)
        assert T.run("Verify (Pi.Verify)", L.verify, pp, msg, sig)
        wp = T.run("ProxyExt (AS.Ext)", L.proxy_ext, pp, sig, pre, advt)
        w = T.run("ReqExt (2x PartDec + DecAggr + checks)", L.req_ext, pp, wp, sk_B, stmt, advt)
        assert np.array_equal(w, wit)
        s2 = T.run("Pi.Sign (ordinary signature)", SIG.sign, p, pp.vk, sk, msg, L.S)
        sizes["vk"] = len(pp.vk.to_bytes(p))
        sizes["presig"] = len(pre.to_bytes(p))
        sizes["sig"] = len(sig.to_bytes(p))
        sizes["pk_B"] = len(encode_rq_vec(p, req.pk_B))
        sizes["ct"] = len(advt.ct.to_bytes(p))
        sizes["stmt"] = len(encode_rq_vec(p, stmt))
    return {"presign_attempts_mean": stats.mean(attempts)}


def phase_b_threshold(L: LPAS, trials: int, T: Timer, sizes: dict, N: int, t: int):
    p = L.p
    msg = b"LPAS benchmark message"
    info_all = {"attempts": [], "aborts": []}
    act = tuple(range(1, t + 1))
    for trial in range(trials):
        pp, states = T.run(f"Setup (TS.KeyGen N={N}, t={t} + TDPKE.Setup + crs)", L.setup, N, t)
        stmt, wit = T.run("Gen_R", L.gen_statement, pp)
        req, sk_B, advt, wit_p = make_advt_without_proof(L, pp, stmt, wit)
        # AdVerify is measured in phase A; mark this (proof-less) advertisement as verified
        L._adverify_cache[h256(b"LPAS/advt-cache", req.to_bytes(p), advt.to_bytes(p), b"")] = True
        tm = {}
        t0 = time.perf_counter()
        pre, info = L.proxy_threshold_sign(pp, states, act, msg, req, advt, timings=tm)
        T.add(f"Distributed ProxySign, {t} active proxies (all rounds, all parties, incl. restarts)",
              time.perf_counter() - t0)
        att = info["attempts"]
        for r in ("round1", "round2", "round3"):
            T.add(f"  ShareProxySign_{r[-1]} per party per execution", tm[r] / (att * t))
        T.add("  ProxySignCombine per execution", tm["combine"] / att)
        info_all["attempts"].append(att)
        info_all["aborts"].append(info["aborted_parties"])
        assert T.run("ProxyPreVerify (AS.PreVerify; AdVerify excluded)", L.proxy_pre_verify, pp,
                     msg, req, advt, pre, skip_adverify=True)
        sig = T.run("Adapt (relation checks + AS.Adapt)", L.adapt, pp, msg, req, advt, pre, wit,
                    wit_p, skip_checks=True)
        assert T.run("Verify (Pi.Verify)", L.verify, pp, msg, sig)
        wp = T.run("ProxyExt (AS.Ext)", L.proxy_ext, pp, sig, pre, advt)
        w = T.run("ReqExt (2x PartDec + DecAggr + checks)", L.req_ext, pp, wp, sk_B, stmt, advt)
        assert np.array_equal(w, wit)
        T.run("TDPKE.Enc", TD.enc, pp.ppE, TD.key_aggr(pp.ppE, req.pk_B, advt.pk_S), wit, L.S)
        sizes["vk"] = len(pp.vk.to_bytes(p))
        sizes["presig"] = len(pre.to_bytes(p))
        sizes["sig"] = len(sig.to_bytes(p))
        sizes["pk_B"] = len(encode_rq_vec(p, req.pk_B))
        sizes["ct"] = len(advt.ct.to_bytes(p))
        sizes["stmt"] = len(encode_rq_vec(p, stmt))
        sizes["msg_per_party"] = info["message_bytes"]
    return {"N": N, "t": t, "act": list(act),
            "attempts_mean": stats.mean(info_all["attempts"]),
            "attempts_max": max(info_all["attempts"]),
            "aborted_parties_total": sum(info_all["aborts"])}


# ----------------------------------------------------------------------
def run_profile(name: str, args) -> dict:
    p = get_params(name)
    mode = args.mode
    if mode == "real":
        os.environ["LPAS_TR_REAL_ADVT"] = "1"          # also the TRaccoon advertisement proof
        backend = "lazer"
    elif mode == "recorded":
        backend = "reference"
    else:
        backend = args.nizk
    L = LPAS(p, nizk=backend, seed=args.seed)
    real = getattr(L.nizk, "real", False)
    real_req = getattr(L.nizk, "real_req", False)
    real_advt = getattr(L.nizk, "real_advt", False)
    if mode == "real" and not real:
        raise SystemExit(f"--mode real: LaZer is not available for both relations of {p.name} "
                         f"({L.nizk.name}); build it (nizk_lazer/build_lazer.sh, and "
                         f"build_params.py advt_TR_params for TRaccoon)")
    print(f"\n=== profile {p.name}: n={p.n} (k,l)=({p.k},{p.l}) q={p.q}  NIZK: {L.nizk.name}",
          flush=True)
    T, sizes = Timer(), {}
    if p.is_threshold:
        pp, _ = L.setup(args.N or min(p.N_max, 5), args.t or 3)
    else:
        pp, _ = L.setup()
    phase_a(L, pp, args.nizk_trials, T, sizes)
    if p.is_threshold:
        N = args.N or 8
        t = args.t or 5
        extra = phase_b_threshold(L, args.trials, T, sizes, N, t)
    else:
        extra = phase_b_single(L, args.trials, T, sizes)

    # proof sizes: real LaZer proofs of this run where available, else recorded LaZer numbers
    rec = recorded_proof_sizes(p.name) or {}
    srcs = []
    if real_req:
        pi_req = stats.mean(sizes["pi_req"]) / 1024
        srcs.append(f"pi_req: real LaZer proofs, this run (mean of {len(sizes['pi_req'])})")
    else:
        pi_req = rec.get("pi_req_kib")
        srcs.append(f"pi_req: {rec.get('source_req', rec.get('source', 'not available'))}")
    if real_advt:
        pi_advt = stats.mean(sizes["pi_advt"]) / 1024
        srcs.append(f"pi_advt: real LaZer proofs, this run (mean of {len(sizes['pi_advt'])})")
    else:
        pi_advt = rec.get("pi_advt_kib")
        srcs.append(f"pi_advt: {rec.get('source_advt', rec.get('source', 'not available'))}")
    src = "; ".join(srcs)
    req_kib = kib(sizes["req_wo_proof"]) + (pi_req or 0)
    advt_kib = kib(sizes["advt_wo_proof"]) + (pi_advt or 0)
    size_table = {
        "vk_kib": kib(sizes["vk"]), "presig_kib": kib(sizes["presig"]), "sig_kib": kib(sizes["sig"]),
        "tdpke_pk_kib": kib(sizes["pk_B"]), "ct_kib": kib(sizes["ct"]),
        "req_without_proof_kib": kib(sizes["req_wo_proof"]),
        "advt_without_proof_kib": kib(sizes["advt_wo_proof"]),
        "pi_req_kib": pi_req, "pi_advt_kib": pi_advt, "req_kib": req_kib, "advt_kib": advt_kib,
        "proof_size_source": src,
    }
    if "msg_per_party" in sizes:
        size_table["threshold_message_bytes_per_party"] = sizes["msg_per_party"]
    timings = T.summary()
    substitute_recorded_timings(timings, rec, real_req, real_advt)
    res = {"profile": p.name, "mode": mode, "nizk_backend": L.nizk.name, "nizk_real": real,
           "nizk_real_req": real_req, "nizk_real_advt": real_advt,
           "timings": timings, "sizes": size_table, "extra": extra, "system": system_info(),
           "trials": args.trials, "nizk_trials": args.nizk_trials}
    print_report(res)
    return res


# ----------------------------------------------------------------------
# end-to-end: the complete protocol with real proofs in every trial
# ----------------------------------------------------------------------
LAT = "Exchange latency: critical path, proxies in parallel"
CPU = "Exchange total computation: all parties summed"


def _threshold_sign_per_proxy(L: LPAS, pp, states, act, msg, req, advt, rtt_s: float):
    """
    Distributed ProxySign with every proxy timed separately.  Returns
    (pre, info) where info holds per-proxy times, the signing-phase latency
    (proxies in parallel: max per step, summed over steps and executions)
    and the total computation of all proxies.
    """
    import threshold as TH
    tm = {i: {"adverify": 0.0, "r1": 0.0, "r2": 0.0, "r3": 0.0} for i in act}
    lat, attempts, combine = 0.0, 0, 0.0
    # every proxy verifies the advertisement itself (once per exchange)
    for i in act:
        t0 = time.perf_counter()
        assert L._ad_verify_cached(pp, req, advt, i)
        tm[i]["adverify"] = time.perf_counter() - t0
    lat += max(tm[i]["adverify"] for i in act)
    base = L.S.randbytes(16)
    while True:
        attempts += 1
        sid = h256(b"LPAS/PAS-sid", base, attempts.to_bytes(4, "little"))
        contribs, prev = [], None
        for r in (1, 2, 3):
            cur, step = {}, {}
            for i in act:
                t0 = time.perf_counter()
                cur[i] = L.share_proxy_sign(r, pp, states[i], sid, act, msg, req, advt, prev)
                step[i] = time.perf_counter() - t0
                tm[i][f"r{r}"] += step[i]
            lat += max(step.values()) + rtt_s          # one broadcast round
            contribs.append(cur)
            prev = cur
        t0 = time.perf_counter()
        pre = L.proxy_sign_combine(pp, sid, act, msg, req, advt, tuple(contribs))
        dt = time.perf_counter() - t0
        combine += dt
        lat += dt
        if pre is not None:
            break
    total = sum(sum(v.values()) for v in tm.values()) + combine
    return pre, {"per_proxy": tm, "latency": lat, "total": total, "attempts": attempts,
                 "combine": combine, "message_bytes": TH.message_sizes(L.p, *contribs)}


def run_end_to_end(name: str, args) -> dict:
    """
    Every trial runs one complete exchange as in Fig. 1, with every check the
    parties perform: ReqGen -> AdGen (with ReqVerify) -> ProxySign (with
    AdVerify by every proxy) -> Adapt (with ProxyPreVerify) -> Verify ->
    ProxyExt -> ReqExt.

    Each proxy is timed separately.  The headline number is the latency of
    the exchange along its critical path with the proxies working in
    parallel on their own machines (per step: the slowest proxy); the total
    computation of all parties is reported as a second number.  Network
    delay is not measured; --rtt-ms adds an assumed round-trip time per
    message exchange on the critical path.
    """
    p = get_params(name)
    if args.mode == "recorded":
        raise SystemExit("--end-to-end generates real proofs; use --mode real (or auto)")
    if args.mode == "real":
        os.environ["LPAS_TR_REAL_ADVT"] = "1"
        backend = "lazer"
    else:
        backend = args.nizk
    L = LPAS(p, nizk=backend, seed=args.seed, per_party_adverify=True)
    real = getattr(L.nizk, "real", False)
    real_req = getattr(L.nizk, "real_req", False)
    real_advt = getattr(L.nizk, "real_advt", False)
    if args.mode == "real" and not real:
        raise SystemExit(f"--mode real: LaZer is not available for both relations of {p.name} "
                         f"({L.nizk.name})")
    rtt = args.rtt_ms / 1000.0
    skip = args.seller_skips_adverify
    print(f"\n=== END-TO-END profile {p.name}: NIZK: {L.nizk.name}; assumed RTT {args.rtt_ms} ms; "
          f"seller's Adapt {'without' if skip else 'with'} AdVerify", flush=True)
    T, sizes = Timer(), {}
    msg = b"LPAS end-to-end benchmark message"
    N, t = args.N or 8, args.t or 5
    act = tuple(range(1, t + 1))
    attempts = []
    for trial in range(args.trials):
        if p.is_threshold:
            pp, states = T.run(f"Setup (TS.KeyGen N={N}, t={t}), one-time", L.setup, N, t)
        else:
            pp, sk = T.run("Setup (Pi.KeyGen), one-time", L.setup)
        stmt, wit = T.run("Gen_R (the statement/witness being sold), given", L.gen_statement, pp)
        lat = cpu = 0.0

        def step(label, f, *a, **kw):
            nonlocal lat, cpu
            t0 = time.perf_counter()
            r = f(*a, **kw)
            dt = time.perf_counter() - t0
            T.add(label, dt)
            lat += dt
            cpu += dt
            return r

        req, st_B = step("[buyer] ReqGen (incl. NIZK.Prove R_req)", L.req_gen, pp, stmt)
        lat += rtt                                    # board reference / request fetched
        advt, st_advt = step("[seller] AdGen (incl. ReqVerify and NIZK.Prove R_advt)",
                             L.ad_gen, pp, req, wit)
        lat += rtt                                    # advt sent to the proxies
        L._adverify_cache.clear()
        if p.is_threshold:
            pre, info = _threshold_sign_per_proxy(L, pp, states, act, msg, req, advt, rtt)
            per = info["per_proxy"]
            for key, label in (("adverify", "[each proxy] AdVerify"),
                               ("r1", "[each proxy] ShareProxySign_1 (all executions)"),
                               ("r2", "[each proxy] ShareProxySign_2 (all executions)"),
                               ("r3", "[each proxy] ShareProxySign_3 (all executions)")):
                vals = [per[i][key] for i in act]
                T.add(label + ", mean over proxies", stats.mean(vals))
                T.add(label + ", slowest proxy", max(vals))
            T.add("[each proxy] own total (AdVerify + its rounds), mean over proxies",
                  stats.mean(sum(per[i].values()) for i in act))
            T.add("[combiner] ProxySignCombine (all executions)", info["combine"])
            T.add("[proxies] signing phase latency (parallel, incl. RTT per round)", info["latency"])
            T.add("[proxies] signing phase total computation (all proxies)", info["total"])
            lat += info["latency"]
            cpu += info["total"]
            attempts.append(info["attempts"])
            sizes["msg_per_party"] = info["message_bytes"]
        else:
            pre = step("[proxy] ProxySign (incl. AdVerify)", L.proxy_sign, pp, sk, msg, req, advt)
        lat += rtt                                    # pre-signature to the seller
        sig = step("[seller] Adapt (incl. ProxyPreVerify" + (", AdVerify skipped)" if skip
                   else " with AdVerify)"), L.adapt, pp, msg, req, advt, pre, wit, st_advt,
                   skip_adverify=skip)
        assert step("[anyone] Verify final signature", L.verify, pp, msg, sig)
        wit_p = step("[buyer] ProxyExt", L.proxy_ext, pp, sig, pre, advt)
        rec = step("[buyer] ReqExt", L.req_ext, pp, wit_p, st_B, stmt, advt)
        assert rec is not None and np.array_equal(rec, wit)
        T.add(LAT, lat)
        T.add(CPU, cpu)
        last = lambda prefix: sum(v[-1] for k, v in T.data.items() if k.startswith(prefix))
        T.add("  buyer: own computation", last("[buyer]"))
        T.add("  seller: own computation", last("[seller]"))
        if p.is_threshold:
            T.add("  each proxy: own computation (mean)",
                  T.data["[each proxy] own total (AdVerify + its rounds), mean over proxies"][-1])
        else:
            T.add("  proxy: own computation", last("[proxy]"))
        sizes.setdefault("pi_req", []).append(len(req.pi_req))
        sizes.setdefault("pi_advt", []).append(len(advt.pi_advt))
        sizes["req"], sizes["advt"] = len(req.to_bytes(p)), len(advt.to_bytes(p))
        sizes["vk"], sizes["sig"] = len(pp.vk.to_bytes(p)), len(sig.to_bytes(p))
        sizes["pk_B"], sizes["ct"] = len(encode_rq_vec(p, req.pk_B)), len(advt.ct.to_bytes(p))
        print(f"  trial {trial + 1}/{args.trials}: latency {lat:.2f} s, "
              f"total computation {cpu:.2f} s", flush=True)
    kib_mean = lambda xs: stats.mean(xs) / 1024
    size_table = {
        "vk_kib": kib(sizes["vk"]), "sig_kib": kib(sizes["sig"]), "presig_kib": kib(sizes["sig"]),
        "tdpke_pk_kib": kib(sizes["pk_B"]), "ct_kib": kib(sizes["ct"]),
        "pi_req_kib": kib_mean(sizes["pi_req"]), "pi_advt_kib": kib_mean(sizes["pi_advt"]),
        "req_kib": kib(sizes["req"] - sizes["pi_req"][-1]) + kib_mean(sizes["pi_req"]),
        "advt_kib": kib(sizes["advt"] - sizes["pi_advt"][-1]) + kib_mean(sizes["pi_advt"]),
        "proof_size_source": ("real LaZer proofs, this run" if real else
                              f"this run; back end: {L.nizk.name} (stand-in proofs are not LaZer sizes)"),
    }
    if "msg_per_party" in sizes:
        size_table["threshold_message_bytes_per_party"] = sizes["msg_per_party"]
    extra = {"rtt_ms": args.rtt_ms, "seller_skips_adverify": skip}
    if p.is_threshold:
        extra.update({"N": N, "t": t, "act": list(act), "attempts_mean": stats.mean(attempts)})
    res = {"profile": p.name, "mode": args.mode, "end_to_end": True, "nizk_backend": L.nizk.name,
           "nizk_real": real, "nizk_real_req": real_req, "nizk_real_advt": real_advt,
           "timings": T.summary(), "sizes": size_table, "extra": extra, "system": system_info(),
           "trials": args.trials, "nizk_trials": args.trials}
    print_report(res)
    return res


def substitute_recorded_timings(T: dict, rec: dict, real_req: bool, real_advt: bool):
    """
    For a relation that ran with the reference stand-in, replace its NIZK
    timing rows by the prove/verify means recorded with measure_nizk.py
    (nizk_lazer/results/summary.json) and recompute the ReqGen/AdGen totals.
    Rows without recorded values keep the stand-in timing and stay marked.
    """
    def fixed(seconds, runs, host):
        ms = seconds * 1000
        return {"runs": runs, "mean_ms": ms, "median_ms": ms, "min_ms": ms, "max_ms": ms,
                "stdev_ms": 0.0, "recorded": f"mean of {runs} runs on {host}"}

    changed = False
    if not real_req and rec.get("prove_req_s") is not None:
        n, h = rec["runs_req"], rec["host_req"]
        T["  ReqGen: NIZK.Prove(R_req)"] = fixed(rec["prove_req_s"], n, h)
        T["ReqVerify (NIZK.Verify(R_req))"] = fixed(rec["verify_req_s"], n, h)
        T["  AdGen: ReqVerify"] = fixed(rec["verify_req_s"], n, h)
        T["ReqGen (total)"] = fixed(T["  ReqGen: TDPKE.LocalKeyGen"]["mean_ms"] / 1000
                                    + rec["prove_req_s"], n, h)
        changed = True
    if not real_advt and rec.get("prove_advt_s") is not None:
        n, h = rec["runs_advt"], rec["host_advt"]
        T["  AdGen: NIZK.Prove(R_advt)"] = fixed(rec["prove_advt_s"], n, h)
        T["AdVerify (NIZK.Verify(R_advt))"] = fixed(rec["verify_advt_s"], n, h)
        changed = True
    if changed:
        total = sum(T[k]["mean_ms"] for k in ("  AdGen: ReqVerify",
                                              "  AdGen: Gen_R + LocalPk + KeyAggr + TDPKE.Enc",
                                              "  AdGen: NIZK.Prove(R_advt)")) / 1000
        T["AdGen (total)"] = fixed(total, T["AdGen (total)"]["runs"], "this machine (sum of rows)")


def is_stand_in(res: dict, label: str) -> bool:
    """True for NIZK timing rows that were produced by the reference stand-in."""
    if res["timings"].get(label, {}).get("recorded"):
        return False
    if "NIZK" not in label:
        return False
    if "R_req" in label:
        return not res.get("nizk_real_req", res["nizk_real"])
    if "R_advt" in label:
        return not res.get("nizk_real_advt", res["nizk_real"])
    return not res["nizk_real"]


def print_report(res: dict):
    print(f"\n  {'algorithm':<72} {'mean ms':>10} {'median':>10} {'runs':>5}")
    for k, v in res["timings"].items():
        label = k
        if is_stand_in(res, k):
            label += "  [reference stand-in, not LaZer]"
        elif v.get("recorded"):
            label += "  [recorded]"
        print(f"  {label:<72} {v['mean_ms']:>10.2f} {v['median_ms']:>10.2f} {v['runs']:>5}")
    s = res["sizes"]
    paper = PAPER_TABLE4[res["profile"]]
    fmt = lambda x: "n/a" if x is None else f"{x:.3f}"
    print("\n  sizes (KiB)          measured      paper Table 4")
    for label, key, pv in (("|vk|", "vk_kib", paper[0]), ("|pi_req|", "pi_req_kib", paper[1]),
                           ("|req|", "req_kib", paper[2]), ("|pi_advt|", "pi_advt_kib", paper[3]),
                           ("|advt|", "advt_kib", paper[4]), ("|presig| = |sig|", "sig_kib", paper[5])):
        print(f"  {label:<20} {fmt(s[key]):>10}    {pv:>10.3f}")
    print(f"  TDPKE |pk| = {s['tdpke_pk_kib']:.3f} KiB, |ct| = {s['ct_kib']:.3f} KiB;"
          f" proof sizes: {s['proof_size_source']}")
    if "threshold_message_bytes_per_party" in s:
        print("  per-party broadcast bytes per round:", s["threshold_message_bytes_per_party"])
    print("  extra:", res["extra"])


def write_results(res: dict, outdir: str):
    os.makedirs(outdir, exist_ok=True)
    host = res["system"]["host"].split(".")[0]
    suffix = "_e2e" if res.get("end_to_end") else ""
    base = os.path.join(outdir, f"bench_{res['profile']}_{host}{suffix}")
    with open(base + ".json", "w") as f:
        json.dump(res, f, indent=2, default=float)
    with open(base + ".md", "w") as f:
        sysi = res["system"]
        f.write(f"# LPAS benchmark: profile `{res['profile']}`"
                + (" (end-to-end protocol, real proofs in every trial)" if res.get("end_to_end") else "")
                + "\n\n")
        f.write(f"Machine: {sysi.get('cpu', sysi.get('processor'))} ({sysi.get('cores')} cores), "
                f"{sysi['platform']}, Python {sysi['python']}, numpy {sysi['numpy']}  \n")
        f.write(f"Mode: {res.get('mode', 'auto')}; NIZK back end: {res['nizk_backend']}  \n")
        if res.get("end_to_end"):
            f.write(f"Trials: {res['trials']} complete exchanges. Every proxy is timed separately; "
                    f"the latency assumes the proxies run in parallel on their own machines (per "
                    f"step: the slowest proxy), with an assumed RTT of {res['extra']['rtt_ms']} ms "
                    f"per message exchange. The total computation sums all parties.\n\n")
        else:
            f.write(f"Trials: {res['trials']} (lattice algorithms), {res['nizk_trials']} (NIZK steps)\n\n")
        f.write("| algorithm | mean (ms) | median (ms) | min (ms) | max (ms) | runs |\n|---|---:|---:|---:|---:|---:|\n")
        for k, v in res["timings"].items():
            label = k + (" *(reference stand-in)*" if is_stand_in(res, k) else
                         f" *(recorded: {v['recorded']})*" if v.get("recorded") else "")
            label = label.replace("|", "\\|")
            f.write(f"| {label} | {v['mean_ms']:.2f} | {v['median_ms']:.2f} | {v['min_ms']:.2f} | "
                    f"{v['max_ms']:.2f} | {v['runs']} |\n")
        s = res["sizes"]
        paper = PAPER_TABLE4[res["profile"]]
        fmt = lambda x: "n/a" if x is None else f"{x:.3f}"
        f.write("\n| size (KiB) | measured | paper (Table 4) |\n|---|---:|---:|\n")
        for label, key, pv in (("vk", "vk_kib", paper[0]), ("pi_req", "pi_req_kib", paper[1]),
                               ("req", "req_kib", paper[2]), ("pi_advt", "pi_advt_kib", paper[3]),
                               ("advt", "advt_kib", paper[4]), ("pre-signature = signature", "sig_kib", paper[5]),
                               ("TDPKE pk", "tdpke_pk_kib", None), ("TDPKE ct", "ct_kib", None)):
            f.write(f"| {label} | {fmt(s[key])} | {'' if pv is None else f'{pv:.3f}'} |\n")
        f.write(f"\nProof sizes: {s['proof_size_source']}.  \n")
        if "threshold_message_bytes_per_party" in s:
            f.write(f"Per-party broadcast bytes per round: {s['threshold_message_bytes_per_party']}  \n")
        f.write(f"Other: {res['extra']}\n")
    print(f"\n  wrote {base}.json and {base}.md")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", default=None, help="single | pinoniot | traccoon")
    ap.add_argument("--all", action="store_true", help="run all three profiles")
    ap.add_argument("--trials", type=int, default=30)
    ap.add_argument("--nizk-trials", type=int, default=5)
    ap.add_argument("--mode", default="auto", choices=["auto", "real", "recorded"],
                    help="real: run LaZer for every proof (incl. the TRaccoon advertisement, "
                         "about 10-12 GB); recorded: run no proofs, take NIZK sizes and times "
                         "from nizk_lazer/results/summary.json; auto: LaZer where available")
    ap.add_argument("--nizk", default="auto", choices=["auto", "lazer", "reference"],
                    help="back end for --mode auto")
    ap.add_argument("--end-to-end", action="store_true",
                    help="run the complete protocol with real proofs in every trial "
                         "(--trials = number of exchanges); writes bench_<profile>_<host>_e2e.*")
    ap.add_argument("--rtt-ms", type=float, default=0.0,
                    help="end-to-end: assumed network round-trip time per message exchange")
    ap.add_argument("--seller-skips-adverify", action="store_true",
                    help="end-to-end: the seller's Adapt checks only AS.PreVerify (Fig. 1 also "
                         "re-runs AdVerify on the seller's own advertisement)")
    ap.add_argument("--N", type=int, default=None, help="number of proxies (threshold)")
    ap.add_argument("--t", type=int, default=None, help="threshold (= |act|)")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--out", default=os.path.join(HERE, "results"))
    args = ap.parse_args()
    names = list(PROFILES) if args.all else [get_params(args.profile).name]
    for name in names:
        res = run_end_to_end(name, args) if args.end_to_end else run_profile(name, args)
        write_results(res, args.out)


if __name__ == "__main__":
    main()
