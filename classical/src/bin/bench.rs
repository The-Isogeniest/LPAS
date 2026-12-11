//! Benchmark of the classical LPAS instantiation: time and output size of
//! every algorithm (single proxy), per-proxy costs of threshold pre-signing for
//! several (t, n), and the latency of a complete exchange with the proxies in
//! parallel.
//!
//!   cargo run --release --bin bench -- [--trials 200] [--presign-runs 50]
//!       [--configs 2,3,3,5,...] [--label laptop] [--out results]

use lpas_classical::adaptor;
use lpas_classical::bulletproofs;
use lpas_classical::group::*;
use lpas_classical::nizk;
use lpas_classical::pas;
use lpas_classical::tdpke;
use lpas_classical::threshold;
use std::fmt::Write as _;
use std::time::Instant;

#[derive(Clone, Default)]
struct Stat {
    xs: Vec<f64>, // milliseconds
}

impl Stat {
    fn push_ns(&mut self, ns: u128) {
        self.xs.push(ns as f64 / 1e6);
    }
    fn mean(&self) -> f64 {
        self.xs.iter().sum::<f64>() / self.xs.len().max(1) as f64
    }
    fn median(&self) -> f64 {
        let mut v = self.xs.clone();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        if v.is_empty() {
            return 0.0;
        }
        let k = v.len() / 2;
        if v.len() % 2 == 1 { v[k] } else { (v[k - 1] + v[k]) / 2.0 }
    }
    fn sd(&self) -> f64 {
        let m = self.mean();
        let n = self.xs.len();
        if n < 2 {
            return 0.0;
        }
        (self.xs.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (n - 1) as f64).sqrt()
    }
    fn json(&self) -> String {
        format!(
            "{{\"mean_ms\": {:.6}, \"median_ms\": {:.6}, \"sd_ms\": {:.6}, \"runs\": {}}}",
            self.mean(),
            self.median(),
            self.sd(),
            self.xs.len()
        )
    }
}

fn time<T>(f: impl FnOnce() -> T) -> (T, u128) {
    let t0 = Instant::now();
    let r = f();
    (r, t0.elapsed().as_nanos())
}

fn fmt_ms(x: f64) -> String {
    if x >= 100.0 {
        format!("{:.0}", x)
    } else if x >= 1.0 {
        format!("{:.2}", x)
    } else if x >= 0.01 {
        format!("{:.3}", x)
    } else {
        format!("{:.4}", x)
    }
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let trials: usize = arg(&args, "--trials").map(|s| s.parse().unwrap()).unwrap_or(200);
    let presign_runs: usize = arg(&args, "--presign-runs").map(|s| s.parse().unwrap()).unwrap_or(50);
    let label = arg(&args, "--label").unwrap_or_else(|| std::env::var("LPAS_HOST_LABEL").unwrap_or("host".into()));
    let out_dir = arg(&args, "--out").unwrap_or_else(|| "results".into());
    let configs: Vec<(usize, usize)> = arg(&args, "--configs")
        .map(|s| {
            let v: Vec<usize> = s.split(',').map(|x| x.trim().parse().unwrap()).collect();
            v.chunks(2).map(|c| (c[0], c[1])).collect()
        })
        .unwrap_or_else(|| {
            vec![(2, 3), (3, 5), (5, 8), (7, 10), (14, 20), (16, 30), (20, 30), (21, 40), (27, 40), (30, 40)]
        });
    // --active-plus-one: TGT's convention in their benchmark harness, where a
    // configuration (t, n) runs with t + 1 active proxies (threshold t + 1).
    let plus_one = args.iter().any(|a| a == "--active-plus-one");
    let msg = sha256(&[b"transaction paying the seller"]);

    eprintln!("classical LPAS benchmark: {trials} trials per algorithm, {presign_runs} pre-signing runs per (t,n)");

    // ---------------------------------------------------------- setup
    let mut s_setup = Stat::default();
    let mut pp = pas::setup(b"bench");
    for _ in 0..5 {
        let (p, ns) = time(|| pas::setup(b"bench"));
        s_setup.push_ns(ns);
        pp = p;
    }
    let (_, ns_table) = time(tdpke::precompute_dlog_table);

    // ---------------------------------------------------------- single proxy
    let names = [
        "KeyGen", "ReqGen", "ReqVerify", "AdGen", "TDPKE.Enc", "NIZK.Prove R_advt", "AdVerify",
        "NIZK.Verify R_advt", "ProxySign (PreSign)", "ProxyPreVerify", "Adapt", "Verify", "ProxyExt", "ReqExt",
        "Sigma prove", "Range prove", "Sigma verify", "Range verify",
    ];
    let mut st: Vec<Stat> = vec![Stat::default(); names.len()];
    let idx = |n: &str| names.iter().position(|x| *x == n).unwrap();
    let mut sizes_req = 0;
    let mut sizes_advt = 0;
    let mut sizes_pi_advt = 0;
    let mut sizes_sigma = 0;
    let mut sizes_range = 0;
    for _ in 0..trials {
        let ((sk, vk), ns) = time(adaptor::keygen);
        st[idx("KeyGen")].push_ns(ns);
        let wit = random_scalar();
        let stmt = mul_g(&wit);
        let ((req, bst), ns) = time(|| pas::req_gen(&pp, &stmt));
        st[idx("ReqGen")].push_ns(ns);
        let (ok, ns) = time(|| pas::req_verify(&pp, &req));
        assert!(ok);
        st[idx("ReqVerify")].push_ns(ns);
        let (adv, ns) = time(|| pas::ad_gen(&pp, &req, &wit).unwrap());
        st[idx("AdGen")].push_ns(ns);
        let (advt, sst) = adv;
        // components of AdGen, timed separately
        let pk = tdpke::key_aggr(&req.pk_b, &advt.stmt_p);
        let ((ct2, rnd2), ns) = time(|| tdpke::enc(&pk, &wit));
        st[idx("TDPKE.Enc")].push_ns(ns);
        let (pi2, ns) = time(|| nizk::prove_advt(&pp.crs, &stmt, &advt.stmt_p, &req.pk_b, &ct2, &sst.wit_p, &rnd2));
        st[idx("NIZK.Prove R_advt")].push_ns(ns);
        let (ok, ns) = time(|| nizk::verify_advt(&pp.crs, &stmt, &advt.stmt_p, &req.pk_b, &ct2, &pi2));
        assert!(ok);
        st[idx("NIZK.Verify R_advt")].push_ns(ns);
        // Sigma and range parts on their own
        {
            let mut tr = Transcript::new(b"bench-range");
            let (rp, ns) = time(|| {
                bulletproofs::prove(&pp.crs.bp, &mut tr, &g(), &pk, &ct2.c2, &rnd2.chunks, &rnd2.rho, tdpke::CHUNK_BITS)
            });
            st[idx("Range prove")].push_ns(ns);
            let mut tr = Transcript::new(b"bench-range");
            let (ok, ns) = time(|| bulletproofs::verify(&pp.crs.bp, &mut tr, &g(), &pk, &ct2.c2, &rp, tdpke::CHUNK_BITS));
            assert!(ok);
            st[idx("Range verify")].push_ns(ns);
            let p = st[idx("NIZK.Prove R_advt")].xs.last().copied().unwrap();
            let r = st[idx("Range prove")].xs.last().copied().unwrap();
            st[idx("Sigma prove")].xs.push((p - r).max(0.0));
            let v = st[idx("NIZK.Verify R_advt")].xs.last().copied().unwrap();
            let r = st[idx("Range verify")].xs.last().copied().unwrap();
            st[idx("Sigma verify")].xs.push((v - r).max(0.0));
        }
        let (ok, ns) = time(|| pas::ad_verify(&pp, &req, &advt));
        assert!(ok);
        st[idx("AdVerify")].push_ns(ns);
        let (pre, ns) = time(|| adaptor::pre_sign(&sk, &vk, &msg, &advt.stmt_p));
        st[idx("ProxySign (PreSign)")].push_ns(ns);
        let (ok, ns) = time(|| pas::proxy_pre_verify(&pp, &vk, &msg, &req, &advt, &pre, true));
        assert!(ok);
        st[idx("ProxyPreVerify")].push_ns(ns);
        let (sig, ns) = time(|| adaptor::adapt(&pre, &sst.wit_p));
        st[idx("Adapt")].push_ns(ns);
        let (ok, ns) = time(|| pas::verify(&vk, &msg, &sig));
        assert!(ok);
        st[idx("Verify")].push_ns(ns);
        let (wp, ns) = time(|| pas::proxy_ext(&advt, &pre, &sig).unwrap());
        st[idx("ProxyExt")].push_ns(ns);
        let (w2, ns) = time(|| pas::req_ext(&req, &bst, &advt, &wp));
        assert_eq!(w2, Some(wit));
        st[idx("ReqExt")].push_ns(ns);
        sizes_req = req.size_bytes();
        sizes_advt = advt.size_bytes();
        sizes_pi_advt = advt.pi_advt.size_bytes();
        sizes_sigma = advt.pi_advt.sigma_bytes();
        sizes_range = advt.pi_advt.range.size_bytes();
        assert_eq!(advt.pi_advt.to_bytes().len(), sizes_pi_advt);
    }

    // ---------------------------------------------------------- threshold
    struct TRes {
        t: usize,
        n: usize,
        active: usize,
        dkg: Stat,
        adverify: Stat,
        r1: Stat,
        r2: Stat,
        r3: Stat,
        per_proxy: Stat,
        combine: Stat,
        latency: Stat,
        total: Stat,
    }
    let mut tres: Vec<TRes> = Vec::new();
    let mean = |n: &str| st[idx(n)].mean();
    for &(t, n) in &configs {
        let active = if plus_one { t + 1 } else { t };
        eprintln!("  threshold (t, n) = ({t}, {n}), {active} active proxies");
        let mut r = TRes {
            t,
            n,
            active,
            dkg: Stat::default(),
            adverify: Stat::default(),
            r1: Stat::default(),
            r2: Stat::default(),
            r3: Stat::default(),
            per_proxy: Stat::default(),
            combine: Stat::default(),
            latency: Stat::default(),
            total: Stat::default(),
        };
        let dkg_runs = if n >= 30 { 2 } else { 5 };
        let mut keys = None;
        for _ in 0..dkg_runs {
            let (gk, shares, times) = threshold::dkg(active, n, b"bench-dkg");
            for x in times {
                r.dkg.push_ns(x);
            }
            keys = Some((gk, shares));
        }
        let (gk, shares) = keys.unwrap();
        let signers: Vec<u16> = (1..=active as u16).collect();
        // one advertisement for the AdVerify measurements of this configuration
        let wit = random_scalar();
        let stmt = mul_g(&wit);
        let (req, _) = pas::req_gen(&pp, &stmt);
        let (advt, _) = pas::ad_gen(&pp, &req, &wit).unwrap();
        for run in 0..presign_runs {
            let wit_p = random_scalar();
            let stmt_p = mul_g(&wit_p);
            let (pre, tm) = threshold::presign(&gk, &shares, &signers, &msg, &stmt_p).unwrap();
            assert!(adaptor::pre_verify(&gk.pk, &msg, &stmt_p, &pre));
            let mut max1 = 0u128;
            let mut max2 = 0u128;
            let mut max3 = 0u128;
            let mut sum_all = 0u128;
            for i in 0..active {
                r.r1.push_ns(tm.round1[i]);
                r.r2.push_ns(tm.round2[i]);
                r.r3.push_ns(tm.round3[i]);
                r.per_proxy.push_ns(tm.round1[i] + tm.round2[i] + tm.round3[i]);
                max1 = max1.max(tm.round1[i]);
                max2 = max2.max(tm.round2[i]);
                max3 = max3.max(tm.round3[i]);
                sum_all += tm.round1[i] + tm.round2[i] + tm.round3[i];
            }
            r.combine.push_ns(tm.combine);
            // AdVerify of every proxy: measured on a few runs (it does not depend on t)
            let mut max_adv = 0u128;
            let mut sum_adv = 0u128;
            let adv_reps = if run < 3 { active } else { 0 };
            for _ in 0..adv_reps {
                let (ok, ns) = time(|| pas::ad_verify(&pp, &req, &advt));
                assert!(ok);
                r.adverify.push_ns(ns);
                max_adv = max_adv.max(ns);
                sum_adv += ns;
            }
            if adv_reps == 0 {
                let a = (r.adverify.mean() * 1e6) as u128;
                max_adv = a;
                sum_adv = a * active as u128;
            }
            // complete exchange, compute only, proxies in parallel
            let ms = |x: f64| (x * 1e6) as u128;
            let buyer = ms(mean("ReqGen")) + ms(mean("ReqExt"));
            let seller = ms(mean("AdGen")) + ms(mean("ProxyPreVerify")) + ms(mean("Adapt"));
            let proxies_parallel = max_adv + max1 + max2 + max3 + tm.combine + ms(mean("ProxyExt"));
            let lat = buyer + seller + proxies_parallel + ms(mean("Verify"));
            r.latency.push_ns(lat);
            r.total.push_ns(buyer + seller + sum_adv + sum_all + tm.combine + ms(mean("ProxyExt")) + ms(mean("Verify")));
        }
        tres.push(r);
    }

    // ---------------------------------------------------------- report
    let host = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|c| c.lines().find(|l| l.starts_with("model name")).map(|l| l.split(':').nth(1).unwrap().trim().to_string()))
        .unwrap_or_else(|| "unknown CPU".into());
    let mut md = String::new();
    let _ = writeln!(md, "# Classical LPAS (secp256k1) — `{label}`\n");
    let _ = writeln!(md, "CPU: {host}; single-threaded; {trials} runs per algorithm, {presign_runs} pre-signing runs per (t, n). Times in ms (mean, median).\n");
    let _ = writeln!(md, "Setup (CRS: {} hash-to-curve generators): {} ms; buyer's one-time discrete-log table: {} ms.\n",
        2 * tdpke::CHUNK_BITS * tdpke::NUM_CHUNKS + 1, fmt_ms(s_setup.mean()), fmt_ms(ns_table as f64 / 1e6));
    let _ = writeln!(md, "## Single proxy: time per algorithm\n");
    let _ = writeln!(md, "| algorithm | by | mean | median | output | bytes |");
    let _ = writeln!(md, "|---|---|---:|---:|---|---:|");
    let rows: Vec<(&str, &str, &str, usize)> = vec![
        ("KeyGen", "proxy", "vk", POINT_BYTES),
        ("ReqGen", "buyer", "req", sizes_req),
        ("ReqVerify", "seller", "", 0),
        ("AdGen", "seller", "advt", sizes_advt),
        ("TDPKE.Enc", "seller", "ct", tdpke::Ciphertext::BYTES),
        ("NIZK.Prove R_advt", "seller", "pi_advt", sizes_pi_advt),
        ("Sigma prove", "seller", "Sigma part", sizes_sigma),
        ("Range prove", "seller", "range proof", sizes_range),
        ("AdVerify", "proxy", "", 0),
        ("NIZK.Verify R_advt", "proxy", "", 0),
        ("Sigma verify", "proxy", "", 0),
        ("Range verify", "proxy", "", 0),
        ("ProxySign (PreSign)", "proxy", "pre-signature", POINT_BYTES + SCALAR_BYTES),
        ("ProxyPreVerify", "seller", "", 0),
        ("Adapt", "seller", "signature", POINT_BYTES + SCALAR_BYTES),
        ("Verify", "anyone", "", 0),
        ("ProxyExt", "proxy", "wit'", SCALAR_BYTES),
        ("ReqExt", "buyer", "wit", SCALAR_BYTES),
    ];
    for (n, by, out, b) in &rows {
        let s = &st[idx(n)];
        let bytes = if *b > 0 { b.to_string() } else { "–".into() };
        let _ = writeln!(md, "| {n} | {by} | {} | {} | {out} | {bytes} |", fmt_ms(s.mean()), fmt_ms(s.median()));
    }
    let _ = writeln!(md, "\nReqGen includes NIZK.Prove R_req ({} B); AdGen includes ReqVerify, TDPKE.Enc and NIZK.Prove R_advt; AdVerify verifies pi_req and pi_advt; ProxyPreVerify and Adapt exclude AdVerify.\n", nizk::ReqProof::BYTES);
    let _ = writeln!(md, "## Threshold: per proxy (TGT's (t, n) settings and (5, 8))\n");
    let _ = writeln!(md, "| (t, n) | active | DKG per party | AdVerify | round 1 / 2 / 3 | pre-signing per proxy | Combine | exchange latency | total computation |");
    let _ = writeln!(md, "|---|---:|---:|---:|---|---:|---:|---:|---:|");
    for r in &tres {
        let _ = writeln!(md, "| ({}, {}) | {} | {} | {} | {} / {} / {} | {} | {} | {} | {} |",
            r.t, r.n, r.active, fmt_ms(r.dkg.mean()), fmt_ms(r.adverify.mean()), fmt_ms(r.r1.mean()), fmt_ms(r.r2.mean()),
            fmt_ms(r.r3.mean()), fmt_ms(r.per_proxy.mean()), fmt_ms(r.combine.mean()), fmt_ms(r.latency.mean()), fmt_ms(r.total.mean()));
    }
    let _ = writeln!(md, "\nMessages per proxy: round 1 {} B, round 2 {} B, round 3 {} B. Exchange latency: ReqGen + AdGen + slowest AdVerify + slowest proxy in each round + Combine + Adapt (with ProxyPreVerify) + Verify + ProxyExt + ReqExt, without network delay. Total computation: all parties summed.",
        threshold::ROUND1_BYTES, threshold::ROUND2_BYTES, threshold::ROUND3_BYTES);

    let mut js = String::new();
    let _ = write!(js, "{{\n  \"label\": \"{label}\",\n  \"cpu\": \"{host}\",\n  \"trials\": {trials},\n  \"presign_runs\": {presign_runs},\n");
    let _ = write!(js, "  \"setup\": {},\n  \"dlog_table_ms\": {:.3},\n  \"single\": {{\n", s_setup.json(), ns_table as f64 / 1e6);
    for (i, n) in names.iter().enumerate() {
        let _ = write!(js, "    \"{n}\": {}{}\n", st[i].json(), if i + 1 < names.len() { "," } else { "" });
    }
    let _ = write!(js, "  }},\n  \"sizes_bytes\": {{\"vk\": {}, \"pi_req\": {}, \"req\": {}, \"ct\": {}, \"pi_advt\": {}, \"pi_advt_sigma\": {}, \"pi_advt_range\": {}, \"advt\": {}, \"presignature\": {}, \"signature\": {}, \"wit\": {}, \"round1\": {}, \"round2\": {}, \"round3\": {}}},\n",
        POINT_BYTES, nizk::ReqProof::BYTES, sizes_req, tdpke::Ciphertext::BYTES, sizes_pi_advt, sizes_sigma, sizes_range, sizes_advt,
        POINT_BYTES + SCALAR_BYTES, POINT_BYTES + SCALAR_BYTES, SCALAR_BYTES, threshold::ROUND1_BYTES, threshold::ROUND2_BYTES, threshold::ROUND3_BYTES);
    let _ = write!(js, "  \"threshold\": [\n");
    for (k, r) in tres.iter().enumerate() {
        let _ = write!(js, "    {{\"t\": {}, \"n\": {}, \"active\": {}, \"dkg_per_party\": {}, \"adverify\": {}, \"round1\": {}, \"round2\": {}, \"round3\": {}, \"presign_per_proxy\": {}, \"combine\": {}, \"latency\": {}, \"total\": {}}}{}\n",
            r.t, r.n, r.active, r.dkg.json(), r.adverify.json(), r.r1.json(), r.r2.json(), r.r3.json(), r.per_proxy.json(), r.combine.json(), r.latency.json(), r.total.json(),
            if k + 1 < tres.len() { "," } else { "" });
    }
    let _ = write!(js, "  ]\n}}\n");

    std::fs::create_dir_all(&out_dir).unwrap();
    let mdp = format!("{out_dir}/bench_classical_{label}.md");
    let jsp = format!("{out_dir}/bench_classical_{label}.json");
    std::fs::write(&mdp, &md).unwrap();
    std::fs::write(&jsp, &js).unwrap();
    println!("{md}");
    eprintln!("wrote {mdp} and {jsp}");
}
