//! 2-out-of-2 threshold-decryption PKE from DDH: ElGamal on secp256k1 with
//! additive key shares and a chunked message.
//!
//!   LocalKeyGen: x <- Z_q, pk_i = g^x            (LocalPk(x) = g^x)
//!   KeyAggr:     pk = pk_1 + pk_2
//!   Enc(pk, w):  w = sum_j 2^{16 j} m_j with m_j in [0, 2^16), j = 0..15,
//!                c_j = (g^{rho_j}, g^{m_j} + pk * rho_j)
//!   PartDec:     delta_{i,j} = sk_i * c_{j,1}
//!   DecAggr:     g^{m_j} = c_{j,2} - delta_{1,j} - delta_{2,j}, small discrete
//!                log by baby-step giant-step, then w = sum_j 2^{16 j} m_j mod q.
//!
//! Compatibility with the DLog relation holds exactly: a relation witness
//! wit' (uniform in Z_q) is a local secret key and LocalPk(wit') = g^{wit'} = stmt'.

use crate::group::*;
use k256::Scalar;
use std::collections::HashMap;
use std::sync::OnceLock;

pub const CHUNK_BITS: usize = 16;
pub const NUM_CHUNKS: usize = 16; // 16 x 16 = 256 bits

#[derive(Clone, Debug, PartialEq)]
pub struct Ciphertext {
    pub c1: Vec<Point>,
    pub c2: Vec<Point>,
}

pub struct EncRandomness {
    pub chunks: Vec<u64>,
    pub rho: Vec<Scalar>,
}

impl Ciphertext {
    pub const BYTES: usize = 2 * NUM_CHUNKS * POINT_BYTES;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(Self::BYTES);
        for p in self.c1.iter().chain(self.c2.iter()) {
            v.extend_from_slice(&point_to_bytes(p));
        }
        v
    }
}

pub fn local_keygen() -> (Point, Scalar) {
    let x = random_scalar();
    (mul_g(&x), x)
}

pub fn local_pk(sk: &Scalar) -> Point {
    mul_g(sk)
}

pub fn key_aggr(pk1: &Point, pk2: &Point) -> Point {
    *pk1 + pk2
}

/// 16-bit chunks of the 256-bit big-endian encoding of w, least significant first.
pub fn chunks_of(w: &Scalar) -> Vec<u64> {
    let b = scalar_to_bytes(w);
    (0..NUM_CHUNKS)
        .map(|j| {
            let hi = b[31 - 2 * j - 1] as u64;
            let lo = b[31 - 2 * j] as u64;
            (hi << 8) | lo
        })
        .collect()
}

pub fn scalar_from_chunks(chunks: &[u64]) -> Scalar {
    let mut b = [0u8; 32];
    for (j, &m) in chunks.iter().enumerate() {
        b[31 - 2 * j] = (m & 0xff) as u8;
        b[31 - 2 * j - 1] = ((m >> 8) & 0xff) as u8;
    }
    scalar_from_bytes_reduced(&b)
}

pub fn enc(pk: &Point, w: &Scalar) -> (Ciphertext, EncRandomness) {
    let chunks = chunks_of(w);
    let rho: Vec<Scalar> = (0..NUM_CHUNKS).map(|_| random_scalar()).collect();
    let c1 = rho.iter().map(mul_g).collect();
    let c2 = chunks
        .iter()
        .zip(&rho)
        .map(|(m, r)| mul_g(&scalar_from_u64(*m)) + *pk * r)
        .collect();
    (Ciphertext { c1, c2 }, EncRandomness { chunks, rho })
}

pub fn part_dec(sk: &Scalar, ct: &Ciphertext) -> Vec<Point> {
    ct.c1.iter().map(|c| *c * sk).collect()
}

// baby-step giant-step for exponents in [0, 2^16): 2^12 baby steps, 2^4 giant steps
const BABY_BITS: usize = 12;

fn baby_table() -> &'static HashMap<[u8; 33], u64> {
    static TABLE: OnceLock<HashMap<[u8; 33], u64>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut m = HashMap::with_capacity(1 << BABY_BITS);
        let mut p = Point::IDENTITY;
        for i in 0..(1u64 << BABY_BITS) {
            m.insert(point_to_bytes(&p), i);
            p += g();
        }
        m
    })
}

/// Build the discrete-log table once (one-time precomputation of the buyer).
pub fn precompute_dlog_table() {
    let _ = baby_table();
}

fn small_dlog(target: &Point) -> Option<u64> {
    let table = baby_table();
    let giant = mul_g(&scalar_from_u64(1u64 << BABY_BITS));
    let mut cur = *target;
    for i in 0..(1u64 << (CHUNK_BITS - BABY_BITS)) {
        if let Some(&b) = table.get(&point_to_bytes(&cur)) {
            return Some((i << BABY_BITS) + b);
        }
        cur -= giant;
    }
    None
}

pub fn dec_aggr(ct: &Ciphertext, d1: &[Point], d2: &[Point]) -> Option<Scalar> {
    let mut chunks = Vec::with_capacity(NUM_CHUNKS);
    for j in 0..NUM_CHUNKS {
        let gm = ct.c2[j] - d1[j] - d2[j];
        chunks.push(small_dlog(&gm)?);
    }
    Some(scalar_from_chunks(&chunks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_roundtrip() {
        for _ in 0..20 {
            let w = random_scalar();
            assert_eq!(scalar_from_chunks(&chunks_of(&w)), w);
        }
    }

    #[test]
    fn two_of_two_decryption() {
        let (pk1, sk1) = local_keygen();
        let (pk2, sk2) = local_keygen();
        let pk = key_aggr(&pk1, &pk2);
        let w = random_scalar();
        let (ct, _) = enc(&pk, &w);
        let d1 = part_dec(&sk1, &ct);
        let d2 = part_dec(&sk2, &ct);
        assert_eq!(dec_aggr(&ct, &d1, &d2), Some(w));
        // one share alone does not decrypt
        let zero = vec![Point::IDENTITY; NUM_CHUNKS];
        assert_ne!(dec_aggr(&ct, &d1, &zero), Some(w));
    }
}
