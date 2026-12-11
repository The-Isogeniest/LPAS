//! NIZK arguments of knowledge for the request and advertisement relations,
//! made non-interactive with Fiat–Shamir.
//!
//! R_req  = {(pk_B, sk_B) : pk_B = g^{sk_B}}                       (Schnorr)
//! R_advt = {((stmt, stmt', pk_B, ct), (wit, wit')) :
//!            stmt = g^wit, stmt' = g^{wit'},
//!            ct = Enc(pk_B + stmt', wit)}
//!
//! pi_advt = (Sigma-protocol, aggregated range proof):
//!   Sigma proves knowledge of wit', of the chunk openings (m_j, rho_j) with
//!     c_{j,1} = g^{rho_j},  c_{j,2} = g^{m_j} + pk * rho_j,
//!   and that  stmt = g^{sum_j 2^{16 j} m_j}  and  stmt' = g^{wit'};
//!   the range proof shows m_j in [0, 2^16) for the openings of c_{j,2} with
//!   respect to (g, pk).  As the seller does not know log_g(pk) (pk contains
//!   the buyer's key), the Pedersen openings in both proofs coincide.

use crate::bulletproofs::{self, BpGens, RangeProof};
use crate::group::*;
use crate::tdpke::{Ciphertext, EncRandomness, CHUNK_BITS, NUM_CHUNKS};
use k256::Scalar;

const DOMAIN: &[u8] = b"LPAS-classical-v1";

/// Common reference string: a context string bound into every proof and the
/// hash-derived Bulletproofs generators (transparent setup).
pub struct Crs {
    pub context: Vec<u8>,
    pub bp: BpGens,
}

impl Crs {
    pub fn new(context: &[u8]) -> Self {
        Crs { context: context.to_vec(), bp: BpGens::new(CHUNK_BITS * NUM_CHUNKS) }
    }
}

// ----------------------------------------------------------------- R_req

#[derive(Clone, Debug)]
pub struct ReqProof {
    pub e: Scalar,
    pub z: Scalar,
}

impl ReqProof {
    pub const BYTES: usize = 2 * SCALAR_BYTES;
    pub fn to_bytes(&self) -> Vec<u8> {
        [scalar_to_bytes(&self.e), scalar_to_bytes(&self.z)].concat()
    }
}

fn req_challenge(crs: &Crs, stmt: &Point, pk_b: &Point, t: &Point) -> Scalar {
    let mut tr = Transcript::new(DOMAIN);
    tr.append(b"crs", &crs.context);
    tr.append(b"relation", b"R_req");
    tr.append_point(b"stmt", stmt);
    tr.append_point(b"pk_B", pk_b);
    tr.append_point(b"T", t);
    tr.challenge(b"e")
}

/// The request statement stmt is bound into the challenge (it is public).
pub fn prove_req(crs: &Crs, stmt: &Point, pk_b: &Point, sk_b: &Scalar) -> ReqProof {
    let a = random_scalar();
    let t = mul_g(&a);
    let e = req_challenge(crs, stmt, pk_b, &t);
    ReqProof { e, z: a + e * sk_b }
}

pub fn verify_req(crs: &Crs, stmt: &Point, pk_b: &Point, pi: &ReqProof) -> bool {
    let t = lincomb(&g(), &pi.z, pk_b, &(-pi.e));
    req_challenge(crs, stmt, pk_b, &t) == pi.e
}

// ---------------------------------------------------------------- R_advt

#[derive(Clone, Debug)]
pub struct AdvtProof {
    pub e: Scalar,
    pub z_wit_p: Scalar,
    pub z_rho: Vec<Scalar>,
    pub z_m: Vec<Scalar>,
    pub range: RangeProof,
}

impl AdvtProof {
    pub fn sigma_bytes(&self) -> usize {
        (2 + 2 * NUM_CHUNKS) * SCALAR_BYTES
    }
    pub fn size_bytes(&self) -> usize {
        self.sigma_bytes() + self.range.size_bytes()
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.size_bytes());
        v.extend_from_slice(&scalar_to_bytes(&self.e));
        v.extend_from_slice(&scalar_to_bytes(&self.z_wit_p));
        for s in self.z_rho.iter().chain(&self.z_m) {
            v.extend_from_slice(&scalar_to_bytes(s));
        }
        v.extend_from_slice(&self.range.to_bytes());
        v
    }
}

fn pow2_weights() -> Vec<Scalar> {
    (0..NUM_CHUNKS)
        .map(|j| {
            // 2^{16 j} as a scalar
            let mut b = [0u8; 32];
            let bit = CHUNK_BITS * j;
            b[31 - bit / 8] = 1u8 << (bit % 8);
            scalar_from_bytes_reduced(&b)
        })
        .collect()
}

fn advt_transcript(crs: &Crs, stmt: &Point, stmt_p: &Point, pk_b: &Point, ct: &Ciphertext) -> Transcript {
    let mut tr = Transcript::new(DOMAIN);
    tr.append(b"crs", &crs.context);
    tr.append(b"relation", b"R_advt");
    tr.append_point(b"stmt", stmt);
    tr.append_point(b"stmt'", stmt_p);
    tr.append_point(b"pk_B", pk_b);
    tr.append(b"ct", &ct.to_bytes());
    tr
}

#[allow(clippy::too_many_arguments)]
fn sigma_challenge(
    base: &Transcript,
    t_wit_p: &Point,
    t1: &[Point],
    t2: &[Point],
    t_stmt: &Point,
) -> Scalar {
    let mut tr = base.clone();
    tr.append(b"part", b"sigma");
    tr.append_point(b"T'", t_wit_p);
    for (a, b) in t1.iter().zip(t2) {
        tr.append_point(b"T1", a);
        tr.append_point(b"T2", b);
    }
    tr.append_point(b"Ts", t_stmt);
    tr.challenge(b"e")
}

pub fn prove_advt(
    crs: &Crs,
    stmt: &Point,
    stmt_p: &Point,
    pk_b: &Point,
    ct: &Ciphertext,
    wit_p: &Scalar,
    rnd: &EncRandomness,
) -> AdvtProof {
    let pk = *pk_b + stmt_p;
    let base = advt_transcript(crs, stmt, stmt_p, pk_b, ct);
    let w = pow2_weights();
    // Sigma-protocol commitments
    let a_wit_p = random_scalar();
    let a_rho: Vec<Scalar> = (0..NUM_CHUNKS).map(|_| random_scalar()).collect();
    let a_m: Vec<Scalar> = (0..NUM_CHUNKS).map(|_| random_scalar()).collect();
    let t_wit_p = mul_g(&a_wit_p);
    let t1: Vec<Point> = a_rho.iter().map(mul_g).collect();
    let t2: Vec<Point> = (0..NUM_CHUNKS).map(|j| lincomb(&g(), &a_m[j], &pk, &a_rho[j])).collect();
    let t_stmt = mul_g(&inner_product(&w, &a_m));
    let e = sigma_challenge(&base, &t_wit_p, &t1, &t2, &t_stmt);
    let m_sc: Vec<Scalar> = rnd.chunks.iter().map(|m| scalar_from_u64(*m)).collect();
    let z_wit_p = a_wit_p + e * wit_p;
    let z_rho = (0..NUM_CHUNKS).map(|j| a_rho[j] + e * rnd.rho[j]).collect();
    let z_m = (0..NUM_CHUNKS).map(|j| a_m[j] + e * m_sc[j]).collect();
    // range proof for the chunk commitments c_{j,2} with bases (g, pk)
    let mut tr = base.clone();
    tr.append(b"part", b"range");
    let range = bulletproofs::prove(&crs.bp, &mut tr, &g(), &pk, &ct.c2, &rnd.chunks, &rnd.rho, CHUNK_BITS);
    AdvtProof { e, z_wit_p, z_rho, z_m, range }
}

pub fn verify_advt(
    crs: &Crs,
    stmt: &Point,
    stmt_p: &Point,
    pk_b: &Point,
    ct: &Ciphertext,
    pi: &AdvtProof,
) -> bool {
    if ct.c1.len() != NUM_CHUNKS || ct.c2.len() != NUM_CHUNKS || pi.z_rho.len() != NUM_CHUNKS || pi.z_m.len() != NUM_CHUNKS {
        return false;
    }
    let pk = *pk_b + stmt_p;
    let base = advt_transcript(crs, stmt, stmt_p, pk_b, ct);
    let w = pow2_weights();
    let e = pi.e;
    let t_wit_p = lincomb(&g(), &pi.z_wit_p, stmt_p, &(-e));
    let t1: Vec<Point> = (0..NUM_CHUNKS).map(|j| lincomb(&g(), &pi.z_rho[j], &ct.c1[j], &(-e))).collect();
    let t2: Vec<Point> = (0..NUM_CHUNKS)
        .map(|j| lincomb(&g(), &pi.z_m[j], &pk, &pi.z_rho[j]) - ct.c2[j] * e)
        .collect();
    let t_stmt = lincomb(&g(), &inner_product(&w, &pi.z_m), stmt, &(-e));
    if sigma_challenge(&base, &t_wit_p, &t1, &t2, &t_stmt) != e {
        return false;
    }
    let mut tr = base.clone();
    tr.append(b"part", b"range");
    bulletproofs::verify(&crs.bp, &mut tr, &g(), &pk, &ct.c2, &pi.range, CHUNK_BITS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tdpke;

    #[test]
    fn req_proof() {
        let crs = Crs::new(b"test");
        let stmt = mul_g(&random_scalar());
        let (pk, sk) = tdpke::local_keygen();
        let pi = prove_req(&crs, &stmt, &pk, &sk);
        assert!(verify_req(&crs, &stmt, &pk, &pi));
        assert!(!verify_req(&crs, &mul_g(&random_scalar()), &pk, &pi));
        assert_eq!(pi.to_bytes().len(), ReqProof::BYTES);
    }

    #[test]
    fn advt_proof_and_tampering() {
        let crs = Crs::new(b"test");
        let wit = random_scalar();
        let stmt = mul_g(&wit);
        let (pk_b, _sk_b) = tdpke::local_keygen();
        let wit_p = random_scalar();
        let stmt_p = mul_g(&wit_p);
        let pk = tdpke::key_aggr(&pk_b, &stmt_p);
        let (ct, rnd) = tdpke::enc(&pk, &wit);
        let pi = prove_advt(&crs, &stmt, &stmt_p, &pk_b, &ct, &wit_p, &rnd);
        assert!(verify_advt(&crs, &stmt, &stmt_p, &pk_b, &ct, &pi));
        assert_eq!(pi.to_bytes().len(), pi.size_bytes());
        // wrong buyer statement
        assert!(!verify_advt(&crs, &mul_g(&random_scalar()), &stmt_p, &pk_b, &ct, &pi));
        // c_{j,1} shifted so that chunk j no longer decrypts
        let mut bad = ct.clone();
        bad.c1[5] += g();
        assert!(!verify_advt(&crs, &stmt, &stmt_p, &pk_b, &bad, &pi));
        // c_{j,2} shifted (different / out-of-range chunk)
        let mut bad = ct.clone();
        bad.c2[0] += g() * scalar_from_u64(1 << 16);
        assert!(!verify_advt(&crs, &stmt, &stmt_p, &pk_b, &bad, &pi));
        // another seller statement
        assert!(!verify_advt(&crs, &stmt, &mul_g(&random_scalar()), &pk_b, &ct, &pi));
    }

    #[test]
    fn out_of_range_chunks_are_rejected() {
        // A cheating seller encodes wit with one chunk outside [0, 2^16): the
        // Sigma part can be made consistent, but no range proof exists.  We
        // build the honest proof for an in-range encoding and then swap in the
        // out-of-range ciphertext, which must fail.
        let crs = Crs::new(b"test");
        let wit = random_scalar();
        let stmt = mul_g(&wit);
        let (pk_b, _) = tdpke::local_keygen();
        let wit_p = random_scalar();
        let stmt_p = mul_g(&wit_p);
        let pk = tdpke::key_aggr(&pk_b, &stmt_p);
        let (ct, rnd) = tdpke::enc(&pk, &wit);
        let pi = prove_advt(&crs, &stmt, &stmt_p, &pk_b, &ct, &wit_p, &rnd);
        // move 1 from chunk 1 into chunk 0 as 2^16: same sum, chunk 0 out of range
        let mut bad = ct.clone();
        bad.c2[0] += g() * scalar_from_u64(1 << 16);
        bad.c2[1] -= g();
        assert!(!verify_advt(&crs, &stmt, &stmt_p, &pk_b, &bad, &pi));
    }
}
