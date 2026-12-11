//! The generic (threshold) PAS construction of the LPAS paper (Fig. 1),
//! instantiated with classical primitives:
//!
//! * relation R: discrete log on secp256k1 (stmt = g^wit);
//! * (T)AS: Schnorr adaptor signature / Sparkle threshold Schnorr adaptor
//!   signature (as in TGT's pas-rust), BIP-340 challenge;
//! * TDPKE: 2-of-2 ElGamal with chunked messages (DDH);
//! * NIZKAoK: Schnorr PoK (R_req), Sigma-protocol + Bulletproofs (R_advt).
//!
//! advt = (stmt', ct, pi_advt), with pk_S = stmt' by compatibility.

use crate::adaptor::{self, PreSignature, Signature};
use crate::group::*;
use crate::nizk::{self, AdvtProof, Crs, ReqProof};
use crate::tdpke::{self, Ciphertext};
use crate::threshold::{self, GroupKey, KeyShare, PresignTimes};
use k256::Scalar;

pub struct PublicParams {
    pub crs: Crs,
}

#[derive(Clone, Debug)]
pub struct Request {
    pub stmt: Point,
    pub pk_b: Point,
    pub pi_req: ReqProof,
}

pub struct BuyerState {
    pub sk_b: Scalar,
}

#[derive(Clone, Debug)]
pub struct Advertisement {
    pub stmt_p: Point,
    pub ct: Ciphertext,
    pub pi_advt: AdvtProof,
}

pub struct SellerState {
    pub wit_p: Scalar,
}

impl Request {
    pub fn size_bytes(&self) -> usize {
        2 * POINT_BYTES + ReqProof::BYTES
    }
}

impl Advertisement {
    pub fn size_bytes(&self) -> usize {
        POINT_BYTES + Ciphertext::BYTES + self.pi_advt.size_bytes()
    }
}

/// Setup: CRS (context and hash-derived generators).
pub fn setup(context: &[u8]) -> PublicParams {
    PublicParams { crs: Crs::new(context) }
}

/// ReqGen(stmt): the buyer's TDPKE key share with a proof of knowledge.
pub fn req_gen(pp: &PublicParams, stmt: &Point) -> (Request, BuyerState) {
    let (pk_b, sk_b) = tdpke::local_keygen();
    let pi_req = nizk::prove_req(&pp.crs, stmt, &pk_b, &sk_b);
    (Request { stmt: *stmt, pk_b, pi_req }, BuyerState { sk_b })
}

pub fn req_verify(pp: &PublicParams, req: &Request) -> bool {
    nizk::verify_req(&pp.crs, &req.stmt, &req.pk_b, &req.pi_req)
}

/// AdGen(req, wit): fresh (stmt', wit'), ct = Enc(pk_B + stmt', wit), pi_advt.
pub fn ad_gen(pp: &PublicParams, req: &Request, wit: &Scalar) -> Option<(Advertisement, SellerState)> {
    if !req_verify(pp, req) || mul_g(wit) != req.stmt {
        return None;
    }
    let wit_p = random_scalar(); // Gen_R
    let stmt_p = tdpke::local_pk(&wit_p); // = g^{wit'}
    let pk = tdpke::key_aggr(&req.pk_b, &stmt_p);
    let (ct, rnd) = tdpke::enc(&pk, wit);
    let pi_advt = nizk::prove_advt(&pp.crs, &req.stmt, &stmt_p, &req.pk_b, &ct, &wit_p, &rnd);
    Some((Advertisement { stmt_p, ct, pi_advt }, SellerState { wit_p }))
}

/// AdVerify(req, advt): checks pi_req and pi_advt.
pub fn ad_verify(pp: &PublicParams, req: &Request, advt: &Advertisement) -> bool {
    req_verify(pp, req)
        && nizk::verify_advt(&pp.crs, &req.stmt, &advt.stmt_p, &req.pk_b, &advt.ct, &advt.pi_advt)
}

/// ProxySign, single proxy: AdVerify, then AS.PreSign on stmt'.
pub fn proxy_sign(
    pp: &PublicParams,
    sk: &Scalar,
    vk: &Point,
    req: &Request,
    advt: &Advertisement,
    msg: &[u8],
) -> Option<PreSignature> {
    if !ad_verify(pp, req, advt) {
        return None;
    }
    Some(adaptor::pre_sign(sk, vk, msg, &advt.stmt_p))
}

/// ProxySign, threshold: every active proxy runs AdVerify (timed per proxy),
/// then the three ShareProxySign rounds and ProxySignCombine.
pub fn threshold_proxy_sign(
    pp: &PublicParams,
    gk: &GroupKey,
    shares: &[KeyShare],
    signers: &[u16],
    req: &Request,
    advt: &Advertisement,
    msg: &[u8],
) -> Option<(PreSignature, Vec<u128>, PresignTimes)> {
    let mut adverify = Vec::with_capacity(signers.len());
    for _ in signers {
        let t0 = std::time::Instant::now();
        if !ad_verify(pp, req, advt) {
            return None;
        }
        adverify.push(t0.elapsed().as_nanos());
    }
    let (pre, tm) = threshold::presign(gk, shares, signers, msg, &advt.stmt_p)?;
    Some((pre, adverify, tm))
}

/// ProxyPreVerify(vk, m, req, advt, sigma~).  Fig. 1 also runs AdVerify here;
/// a seller checking its own advertisement may skip it.
pub fn proxy_pre_verify(
    pp: &PublicParams,
    vk: &Point,
    msg: &[u8],
    req: &Request,
    advt: &Advertisement,
    pre: &PreSignature,
    skip_adverify: bool,
) -> bool {
    (skip_adverify || ad_verify(pp, req, advt)) && adaptor::pre_verify(vk, msg, &advt.stmt_p, pre)
}

/// Adapt(sigma~, wit'): ProxyPreVerify, then AS.Adapt.
#[allow(clippy::too_many_arguments)]
pub fn adapt(
    pp: &PublicParams,
    vk: &Point,
    msg: &[u8],
    req: &Request,
    advt: &Advertisement,
    pre: &PreSignature,
    st: &SellerState,
    skip_adverify: bool,
) -> Option<Signature> {
    proxy_pre_verify(pp, vk, msg, req, advt, pre, skip_adverify).then(|| adaptor::adapt(pre, &st.wit_p))
}

pub fn verify(vk: &Point, msg: &[u8], sig: &Signature) -> bool {
    adaptor::verify(vk, msg, sig)
}

/// ProxyExt(sigma~, sigma, stmt') -> wit'
pub fn proxy_ext(advt: &Advertisement, pre: &PreSignature, sig: &Signature) -> Option<Scalar> {
    adaptor::extract(pre, sig, &advt.stmt_p)
}

/// ReqExt(sk_B, wit', ct): both partial decryptions and DecAggr.
pub fn req_ext(req: &Request, st: &BuyerState, advt: &Advertisement, wit_p: &Scalar) -> Option<Scalar> {
    let d_b = tdpke::part_dec(&st.sk_b, &advt.ct);
    let d_s = tdpke::part_dec(wit_p, &advt.ct);
    let wit = tdpke::dec_aggr(&advt.ct, &d_b, &d_s)?;
    (mul_g(&wit) == req.stmt).then_some(wit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_proxy_exchange() {
        let pp = setup(b"test");
        let (sk, vk) = adaptor::keygen();
        let wit = random_scalar();
        let stmt = mul_g(&wit);
        let msg = b"tx: pay the seller";
        let (req, bst) = req_gen(&pp, &stmt);
        assert!(req_verify(&pp, &req));
        let (advt, sst) = ad_gen(&pp, &req, &wit).unwrap();
        assert!(ad_verify(&pp, &req, &advt));
        let pre = proxy_sign(&pp, &sk, &vk, &req, &advt, msg).unwrap();
        let sig = adapt(&pp, &vk, msg, &req, &advt, &pre, &sst, false).unwrap();
        assert!(verify(&vk, msg, &sig));
        let wit_p = proxy_ext(&advt, &pre, &sig).unwrap();
        assert_eq!(req_ext(&req, &bst, &advt, &wit_p), Some(wit));
    }

    #[test]
    fn threshold_exchange() {
        let pp = setup(b"test");
        let (gk, shares, _) = threshold::dkg(5, 8, b"test-dkg");
        let wit = random_scalar();
        let stmt = mul_g(&wit);
        let msg = b"tx";
        let (req, bst) = req_gen(&pp, &stmt);
        let (advt, sst) = ad_gen(&pp, &req, &wit).unwrap();
        let signers = [2u16, 3, 5, 7, 8];
        let (pre, adv_t, _) = threshold_proxy_sign(&pp, &gk, &shares, &signers, &req, &advt, msg).unwrap();
        assert_eq!(adv_t.len(), 5);
        let sig = adapt(&pp, &gk.pk, msg, &req, &advt, &pre, &sst, true).unwrap();
        assert!(verify(&gk.pk, msg, &sig));
        let wit_p = proxy_ext(&advt, &pre, &sig).unwrap();
        assert_eq!(req_ext(&req, &bst, &advt, &wit_p), Some(wit));
    }

    #[test]
    fn wrong_witness_or_request_rejected() {
        let pp = setup(b"test");
        let wit = random_scalar();
        let stmt = mul_g(&wit);
        let (req, _) = req_gen(&pp, &stmt);
        assert!(ad_gen(&pp, &req, &random_scalar()).is_none());
        let mut bad = req.clone();
        bad.pk_b += g();
        assert!(!req_verify(&pp, &bad));
        // an advertisement for another request is rejected
        let (advt, _) = ad_gen(&pp, &req, &wit).unwrap();
        let (req2, _) = req_gen(&pp, &stmt);
        assert!(!ad_verify(&pp, &req2, &advt));
    }
}
