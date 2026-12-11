//! Schnorr signatures and Schnorr adaptor signatures over secp256k1 with the
//! BIP-340 challenge of TGT's `pas-rust` implementation.
//!
//! Signature sigma = (R, s) with g^s = R + c*P, c = H_BIP340(R.x, P.x, m).
//! Pre-signature for statement Y: sigma~ = (R', z) with R' = R + Y and
//! g^z + Y = R' + c*P; Adapt gives s = z + y, Ext gives y = s - z.
//! (As in TGT's generic code, full points are used; Bitcoin's x-only keys and
//! even-y nonces are not enforced here.)

use crate::group::*;
use k256::Scalar;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Signature {
    pub r: Point,
    pub s: Scalar,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PreSignature {
    pub r_prime: Point,
    pub z: Scalar,
}

impl Signature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = point_to_bytes(&self.r).to_vec();
        v.extend_from_slice(&scalar_to_bytes(&self.s));
        v
    }
}

impl PreSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = point_to_bytes(&self.r_prime).to_vec();
        v.extend_from_slice(&scalar_to_bytes(&self.z));
        v
    }
}

pub fn keygen() -> (Scalar, Point) {
    let sk = random_scalar();
    (sk, mul_g(&sk))
}

pub fn sign(sk: &Scalar, pk: &Point, msg: &[u8]) -> Signature {
    let k = random_scalar();
    let r = mul_g(&k);
    let c = bip340_challenge(msg, pk, &r);
    Signature { r, s: k + c * sk }
}

pub fn verify(pk: &Point, msg: &[u8], sig: &Signature) -> bool {
    let c = bip340_challenge(msg, pk, &sig.r);
    mul_g(&sig.s) == sig.r + *pk * c
}

/// AS.PreSign(sk, m, Y)
pub fn pre_sign(sk: &Scalar, pk: &Point, msg: &[u8], stmt: &Point) -> PreSignature {
    let k = random_scalar();
    let r_prime = mul_g(&k) + stmt;
    let c = bip340_challenge(msg, pk, &r_prime);
    PreSignature { r_prime, z: k + c * sk }
}

/// AS.PreVerify(P, m, Y, sigma~)
pub fn pre_verify(pk: &Point, msg: &[u8], stmt: &Point, pre: &PreSignature) -> bool {
    let c = bip340_challenge(msg, pk, &pre.r_prime);
    mul_g(&pre.z) + stmt == pre.r_prime + *pk * c
}

/// AS.Adapt(sigma~, y)
pub fn adapt(pre: &PreSignature, wit: &Scalar) -> Signature {
    Signature { r: pre.r_prime, s: pre.z + wit }
}

/// AS.Ext(sigma~, sigma, Y): returns y with g^y = Y, or None.
pub fn extract(pre: &PreSignature, sig: &Signature, stmt: &Point) -> Option<Scalar> {
    if sig.r != pre.r_prime {
        return None;
    }
    let y = sig.s - pre.z;
    (mul_g(&y) == *stmt).then_some(y)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptor_roundtrip() {
        let (sk, pk) = keygen();
        let y = random_scalar();
        let stmt = mul_g(&y);
        let m = b"pay the seller";
        let pre = pre_sign(&sk, &pk, m, &stmt);
        assert!(pre_verify(&pk, m, &stmt, &pre));
        assert!(!pre_verify(&pk, b"other", &stmt, &pre));
        let sig = adapt(&pre, &y);
        assert!(verify(&pk, m, &sig));
        assert_eq!(extract(&pre, &sig, &stmt), Some(y));
        let plain = sign(&sk, &pk, m);
        assert!(verify(&pk, m, &plain));
    }
}
