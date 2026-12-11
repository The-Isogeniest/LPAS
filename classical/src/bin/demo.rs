//! One complete exchange of the classical LPAS instantiation, printing every
//! object with its size.
//!
//!   cargo run --release --bin demo                 # single proxy
//!   cargo run --release --bin demo -- --t 5 --n 8  # threshold, 5 of 8 proxies

use lpas_classical::adaptor;
use lpas_classical::group::*;
use lpas_classical::pas;
use lpas_classical::threshold;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn show(name: &str, bytes: &[u8]) {
    let h = hex(bytes);
    let preview = if h.len() > 64 { format!("{}…{}", &h[..32], &h[h.len() - 16..]) } else { h };
    println!("  {name:<28} {:>6} B  {preview}", bytes.len());
}

fn arg(args: &[String], name: &str) -> Option<usize> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(|s| s.parse().unwrap())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let t = arg(&args, "--t");
    let n = arg(&args, "--n");
    let msg = sha256(&[b"transaction paying the seller"]);
    let pp = pas::setup(b"demo");

    // proxy key(s)
    let (vk, single_sk, tkeys) = match (t, n) {
        (Some(t), Some(n)) => {
            let (gk, shares, _) = threshold::dkg(t, n, b"demo-dkg");
            println!("Threshold LPAS: {t} of {n} proxies (PedPoP key generation)");
            (gk.pk, None, Some((gk, shares)))
        }
        _ => {
            let (sk, vk) = adaptor::keygen();
            println!("Single-proxy LPAS");
            (vk, Some(sk), None)
        }
    };
    show("vk", &point_to_bytes(&vk));

    // the seller's secret and the buyer's statement
    let wit = random_scalar();
    let stmt = mul_g(&wit);
    show("stmt (buyer wants wit)", &point_to_bytes(&stmt));

    println!("ReqGen (buyer)");
    let (req, bst) = pas::req_gen(&pp, &stmt);
    show("pk_B", &point_to_bytes(&req.pk_b));
    show("pi_req", &req.pi_req.to_bytes());
    println!("  req = (stmt, pk_B, pi_req)       {:>6} B", req.size_bytes());

    println!("AdGen (seller)");
    let (advt, sst) = pas::ad_gen(&pp, &req, &wit).expect("AdGen");
    show("stmt' (= pk_S)", &point_to_bytes(&advt.stmt_p));
    show("ct (16 ElGamal chunks)", &advt.ct.to_bytes());
    show("pi_advt", &advt.pi_advt.to_bytes());
    println!("    of which Sigma part {} B, range proof {} B", advt.pi_advt.sigma_bytes(), advt.pi_advt.range.size_bytes());
    println!("  advt = (stmt', ct, pi_advt)      {:>6} B", advt.size_bytes());

    println!("AdVerify (each proxy): {}", pas::ad_verify(&pp, &req, &advt));

    println!("ProxySign");
    let pre = match (&single_sk, &tkeys) {
        (Some(sk), _) => pas::proxy_sign(&pp, sk, &vk, &req, &advt, &msg).expect("ProxySign"),
        (_, Some((gk, shares))) => {
            let signers: Vec<u16> = (1..=gk.t as u16).collect();
            let (pre, _, _) =
                pas::threshold_proxy_sign(&pp, gk, shares, &signers, &req, &advt, &msg).expect("ProxySign");
            println!("  signers {:?}; per proxy: round 1 {} B, round 2 {} B, round 3 {} B",
                signers, threshold::ROUND1_BYTES, threshold::ROUND2_BYTES, threshold::ROUND3_BYTES);
            pre
        }
        _ => unreachable!(),
    };
    show("pre-signature", &pre.to_bytes());

    println!("Adapt (seller)");
    let sig = pas::adapt(&pp, &vk, &msg, &req, &advt, &pre, &sst, true).expect("Adapt");
    show("signature (payment)", &sig.to_bytes());
    println!("Verify: {}", pas::verify(&vk, &msg, &sig));

    println!("ProxyExt (proxies)");
    let wit_p = pas::proxy_ext(&advt, &pre, &sig).expect("ProxyExt");
    show("wit'", &scalar_to_bytes(&wit_p));

    println!("ReqExt (buyer)");
    let got = pas::req_ext(&req, &bst, &advt, &wit_p).expect("ReqExt");
    show("wit (recovered)", &scalar_to_bytes(&got));
    println!("recovered witness matches: {}", got == wit);
}
