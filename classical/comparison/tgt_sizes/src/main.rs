//! Sizes (bytes) of the objects of TGT's PAS construction, obtained by running
//! their own code: the Paillier key and advertisement of `ad_gen`, and one
//! proxy's round-4 payload of `algo_prox_gen` (Paillier encryption of the
//! blinding share with its Pi_log* proof from paillier-zk, and the CWE
//! ciphertext).  Curve points count 33 bytes and scalars 32 bytes, as for our
//! construction; the bincode lengths of their structs are reported as well.
//! Proof sizes are the largest of 20 runs.
//!
//!   cargo run --release -- --keystore ../tgt/pas-rust/built/paillier_keystore.json --out ../results/tgt_sizes.json

use k256::elliptic_curve::Field;
use k256::{ProjectivePoint, Scalar};
use rand_core::OsRng;
use sparkle_algo as tgt;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let keystore = arg(&args, "--keystore").unwrap_or_else(|| "../tgt/pas-rust/built/paillier_keystore.json".into());
    let out = arg(&args, "--out").unwrap_or_else(|| "../results/tgt_sizes.json".into());

    let sk: tgt::PaillierSk = serde_json::from_str(&std::fs::read_to_string(&keystore).expect("keystore")).expect("json");
    let pk: tgt::PaillierPk = sk.encryption_key().clone();
    let n_bits = pk.n().significant_bits() as usize;
    let n_bytes = (n_bits + 7) / 8;
    let aux = tgt::load_pzk_aux().unwrap();
    let sec = tgt::load_security_params().unwrap();

    // AdGen
    let wit = Scalar::random(&mut OsRng);
    let stmt = tgt::SecpPoint(ProjectivePoint::GENERATOR * wit);
    let ad = tgt::ad_gen::<tgt::Secp256k1Curve, _>(&stmt, &wit, &sk, &mut OsRng).unwrap();
    let advt_bincode = bincode::serialize(&ad.advt).unwrap().len();

    // one proxy's round-4 payload: Paillier encryption of r_i with Pi_log*, and CWE.
    // The serialised proof varies by a few bytes between runs (big integers have
    // variable length), so take the largest of SAMPLES runs.
    const SAMPLES: usize = 20;
    let (mut commit, mut proof, mut pve_bincode) = (0usize, 0usize, 0usize);
    let mut r_bytes = [0u8; 32];
    for _ in 0..SAMPLES {
        let r_i = Scalar::random(&mut OsRng);
        r_bytes = r_i.to_bytes().into();
        let ct = tgt::pve_encrypt_link_secp(&aux, &sec, &pk, &r_bytes).unwrap();
        commit = commit.max(ct.zk_commitment.as_ref().unwrap().len());
        proof = proof.max(ct.zk_proof.as_ref().unwrap().len());
        pve_bincode = pve_bincode.max(bincode::serialize(&ct).unwrap().len());
    }
    let vk = tgt::SecpPoint(ProjectivePoint::GENERATOR * Scalar::random(&mut OsRng));
    let msg = [7u8; 32];
    let cwe = tgt::cwe_encrypt::<tgt::Secp256k1Curve>(&vk, &msg, &stmt, &r_bytes).unwrap();
    let cwe_bytes = 33 + cwe.c2.len();

    let paillier_ct = 2 * n_bytes;
    let pve = paillier_ct + commit + proof + 4;
    let round4 = 33 + pve + msg.len() + cwe_bytes; // g^{r_i}, PVE, binding (message), CWE
    let rounds = [2usize, 32, 33, round4, 34]; // signer id, commitment, nonce, round 4, (index, z_i)

    let json = format!(
        "{{\n  \"paillier_modulus_bits\": {n_bits},\n  \"req\": 33,\n  \"advt\": {},\n  \"advt_bincode\": {advt_bincode},\n  \
         \"paillier_ct\": {paillier_ct},\n  \"pi_log_commitment\": {commit},\n  \"pi_log_proof\": {proof},\n  \"pve\": {pve},\n  \
         \"pve_bincode\": {pve_bincode},\n  \"cwe\": {cwe_bytes},\n  \"round_bytes\": [{}, {}, {}, {}, {}],\n  \
         \"proxy_output\": {},\n  \"signature\": 65,\n  \"buyer_share\": 34,\n  \"blinded_witness\": 32\n}}\n",
        n_bytes + 33 + 32,
        rounds[0], rounds[1], rounds[2], rounds[3], rounds[4],
        33 + paillier_ct + 65
    );
    if let Some(dir) = std::path::Path::new(&out).parent() {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(&out, &json).unwrap();
    print!("{json}");
    eprintln!("wrote {out}");
}
