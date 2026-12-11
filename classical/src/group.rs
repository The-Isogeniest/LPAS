//! secp256k1 helpers: encoding, hashing, multi-scalar multiplication and a
//! Fiat–Shamir transcript.

use k256::elliptic_curve::group::GroupEncoding;
use k256::elliptic_curve::hash2curve::{ExpandMsgXmd, GroupDigest};
use k256::elliptic_curve::ops::{LinearCombination, MulByGenerator, Reduce};
use k256::elliptic_curve::{Field, PrimeField};
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar, Secp256k1, U256};
use rand_core::{CryptoRng, OsRng, RngCore};
use sha2::{Digest, Sha256};

pub type Point = ProjectivePoint;

pub const POINT_BYTES: usize = 33;
pub const SCALAR_BYTES: usize = 32;

pub fn g() -> Point {
    ProjectivePoint::GENERATOR
}

/// g * s using k256's precomputed generator tables.
pub fn mul_g(s: &Scalar) -> Point {
    ProjectivePoint::mul_by_generator(s)
}

/// a*P + b*Q (Shamir's trick).
pub fn lincomb(p: &Point, a: &Scalar, q: &Point, b: &Scalar) -> Point {
    ProjectivePoint::lincomb(p, a, q, b)
}

pub fn random_scalar() -> Scalar {
    Scalar::random(&mut OsRng)
}

pub fn random_scalar_with<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    Scalar::random(rng)
}

pub fn scalar_from_u64(x: u64) -> Scalar {
    Scalar::from(x)
}

/// Reduce 32 bytes (big endian) modulo the group order.
pub fn scalar_from_bytes_reduced(bytes: &[u8; 32]) -> Scalar {
    <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(*bytes))
}

pub fn scalar_to_bytes(s: &Scalar) -> [u8; 32] {
    s.to_repr().into()
}

pub fn scalar_from_bytes(bytes: &[u8]) -> Option<Scalar> {
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Option::from(Scalar::from_repr(FieldBytes::from(arr)))
}

/// Compressed SEC1 encoding (33 bytes; the identity encodes as 33 zero bytes).
pub fn point_to_bytes(p: &Point) -> [u8; 33] {
    let b = p.to_affine().to_bytes();
    let mut out = [0u8; 33];
    out.copy_from_slice(&b);
    out
}

pub fn point_from_bytes(bytes: &[u8]) -> Option<Point> {
    if bytes.len() != 33 {
        return None;
    }
    let mut arr = <AffinePoint as GroupEncoding>::Repr::default();
    arr.copy_from_slice(bytes);
    Option::<AffinePoint>::from(AffinePoint::from_bytes(&arr)).map(Point::from)
}

/// Hash to the curve (RFC 9380, secp256k1_XMD:SHA-256_SSWU_RO_), used to derive
/// generators with unknown discrete logarithms.
pub fn hash_to_point(dst: &[u8], msg: &[u8]) -> Point {
    Secp256k1::hash_from_bytes::<ExpandMsgXmd<Sha256>>(&[msg], &[dst]).expect("hash to curve")
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// BIP-340 style challenge used by TGT's implementation:
/// c = H_tag("BIP0340/challenge", R.x || P.x || m) reduced mod q.
pub fn bip340_challenge(msg: &[u8], public: &Point, nonce: &Point) -> Scalar {
    let tag = sha256(&[b"BIP0340/challenge"]);
    let rx = point_to_bytes(nonce);
    let px = point_to_bytes(public);
    let d = sha256(&[&tag, &tag, &rx[1..], &px[1..], msg]);
    scalar_from_bytes_reduced(&d)
}

/// Multi-scalar multiplication sum_i s_i * P_i (Pippenger bucket method).
pub fn msm(points: &[Point], scalars: &[Scalar]) -> Point {
    assert_eq!(points.len(), scalars.len());
    let n = points.len();
    if n == 0 {
        return Point::IDENTITY;
    }
    if n < 8 {
        return points
            .iter()
            .zip(scalars)
            .fold(Point::IDENTITY, |acc, (p, s)| acc + *p * s);
    }
    let c: usize = if n < 32 {
        3
    } else {
        ((usize::BITS - n.leading_zeros()) as usize).saturating_sub(3).clamp(4, 10)
    };
    let bytes: Vec<[u8; 32]> = scalars.iter().map(scalar_to_bytes).collect();
    // window value of `c` bits starting at bit `start` (little-endian bit index)
    let window = |b: &[u8; 32], start: usize| -> usize {
        let mut v = 0usize;
        for k in 0..c {
            let bit = start + k;
            if bit >= 256 {
                break;
            }
            let byte = b[31 - bit / 8];
            if (byte >> (bit % 8)) & 1 == 1 {
                v |= 1 << k;
            }
        }
        v
    };
    let num_windows = (256 + c - 1) / c;
    let mut total = Point::IDENTITY;
    for w in (0..num_windows).rev() {
        for _ in 0..c {
            total = total.double();
        }
        let mut buckets = vec![Point::IDENTITY; (1 << c) - 1];
        for i in 0..n {
            let v = window(&bytes[i], w * c);
            if v != 0 {
                buckets[v - 1] += points[i];
            }
        }
        let mut running = Point::IDENTITY;
        let mut sum = Point::IDENTITY;
        for b in buckets.into_iter().rev() {
            running += b;
            sum += running;
        }
        total += sum;
    }
    total
}

pub fn inner_product(a: &[Scalar], b: &[Scalar]) -> Scalar {
    a.iter().zip(b).fold(Scalar::ZERO, |acc, (x, y)| acc + x * y)
}

/// Fiat–Shamir transcript over SHA-256 with length-prefixed, labelled messages.
#[derive(Clone)]
pub struct Transcript {
    state: Sha256,
}

impl Transcript {
    pub fn new(label: &[u8]) -> Self {
        let mut t = Transcript { state: Sha256::new() };
        t.append(b"dom-sep", label);
        t
    }

    pub fn append(&mut self, label: &[u8], data: &[u8]) {
        self.state.update((label.len() as u32).to_le_bytes());
        self.state.update(label);
        self.state.update((data.len() as u64).to_le_bytes());
        self.state.update(data);
    }

    pub fn append_point(&mut self, label: &[u8], p: &Point) {
        self.append(label, &point_to_bytes(p));
    }

    pub fn append_scalar(&mut self, label: &[u8], s: &Scalar) {
        self.append(label, &scalar_to_bytes(s));
    }

    pub fn append_u64(&mut self, label: &[u8], x: u64) {
        self.append(label, &x.to_le_bytes());
    }

    pub fn challenge(&mut self, label: &[u8]) -> Scalar {
        let mut h = self.state.clone();
        h.update(b"challenge");
        h.update(label);
        let d: [u8; 32] = h.finalize().into();
        self.append(b"challenge-output", &d);
        let c = scalar_from_bytes_reduced(&d);
        if bool::from(c.is_zero()) {
            // probability 2^-256; re-derive deterministically
            return self.challenge(label);
        }
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msm_matches_naive() {
        for n in [1usize, 5, 9, 40, 300] {
            let pts: Vec<Point> = (0..n).map(|_| mul_g(&random_scalar())).collect();
            let sc: Vec<Scalar> = (0..n).map(|_| random_scalar()).collect();
            let naive = pts.iter().zip(&sc).fold(Point::IDENTITY, |a, (p, s)| a + *p * s);
            assert_eq!(msm(&pts, &sc), naive);
        }
    }

    #[test]
    fn point_roundtrip() {
        let p = mul_g(&random_scalar());
        assert_eq!(point_from_bytes(&point_to_bytes(&p)).unwrap(), p);
        let s = random_scalar();
        assert_eq!(scalar_from_bytes(&scalar_to_bytes(&s)).unwrap(), s);
    }
}
