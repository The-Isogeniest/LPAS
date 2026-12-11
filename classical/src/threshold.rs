//! (t, N) threshold Schnorr adaptor signatures, ported from TGT's `pas-rust`
//! (a fork of the Sparkle threshold Schnorr implementation), without the
//! blinding factor and Paillier encryption of their PAS construction.
//!
//! * KeyGen: Pedersen DKG with proofs of possession (PedPoP), as in pas-rust:
//!   each party deals a degree-(t-1) Shamir sharing with Feldman commitments
//!   and a Schnorr proof of knowledge of its constant term.
//! * Pre-signing for a statement Y and a signer set S (|S| >= t), 3 rounds:
//!   1. commit:  k_i <- Z_q, R_i = g^k_i, com_i = H(m, S, R_i, Y)
//!   2. reveal:  R_i
//!   3. respond: check all com_j, R' = sum R_j + Y, c = H_BIP340(R'.x, P.x, m),
//!               z_i = k_i + c * lambda_i * x_i
//!   Combine: z = sum z_i, sigma~ = (R', z).  Each partial z_i is also checked
//!   against the public share X_i (identifiable abort).
//!
//! Every party is an in-process object, so the time each proxy spends can be
//! measured separately; the messages are the byte strings that would be sent.

use crate::adaptor::PreSignature;
use crate::group::*;
use k256::Scalar;

#[derive(Clone, Debug)]
pub struct KeyShare {
    pub index: u16, // 1-based party index
    pub x: Scalar,  // secret share
}

#[derive(Clone, Debug)]
pub struct GroupKey {
    pub t: usize,
    pub n: usize,
    pub pk: Point,              // vk
    pub public_shares: Vec<Point>, // X_i = g^{x_i}, index i-1
}

fn eval_poly(coeffs: &[Scalar], x: u64) -> Scalar {
    let xs = scalar_from_u64(x);
    coeffs.iter().rev().fold(Scalar::ZERO, |acc, c| acc * xs + c)
}

fn eval_commitments(com: &[Point], x: u64) -> Point {
    let xs = scalar_from_u64(x);
    com.iter().rev().fold(Point::IDENTITY, |acc, c| acc * xs + c)
}

fn dkg_challenge(index: u16, context: &[u8], public: &Point, commitment: &Point) -> Scalar {
    let d = sha256(&[
        &point_to_bytes(commitment),
        &point_to_bytes(public),
        index.to_string().as_bytes(),
        context,
    ]);
    scalar_from_bytes_reduced(&d)
}

/// Messages a dealer broadcasts in the DKG.
pub struct DkgBroadcast {
    pub index: u16,
    pub commitments: Vec<Point>,
    pub pop: (Point, Scalar),
}

/// PedPoP distributed key generation among n parties with threshold t.
/// Returns the group key, the secret shares and the total time of every party (ns).
pub fn dkg(t: usize, n: usize, context: &[u8]) -> (GroupKey, Vec<KeyShare>, Vec<u128>) {
    assert!(t >= 1 && t <= n);
    let mut times = vec![0u128; n];
    let mut polys = Vec::with_capacity(n);
    let mut bcast = Vec::with_capacity(n);
    for i in 0..n {
        let t0 = std::time::Instant::now();
        let coeffs: Vec<Scalar> = (0..t).map(|_| random_scalar()).collect();
        let commitments: Vec<Point> = coeffs.iter().map(mul_g).collect();
        let k = random_scalar();
        let r = mul_g(&k);
        let c = dkg_challenge((i + 1) as u16, context, &commitments[0], &r);
        let pop = (r, k + c * coeffs[0]);
        times[i] += t0.elapsed().as_nanos();
        polys.push(coeffs);
        bcast.push(DkgBroadcast { index: (i + 1) as u16, commitments, pop });
    }
    let mut shares = Vec::with_capacity(n);
    for j in 0..n {
        let t0 = std::time::Instant::now();
        let mut x = Scalar::ZERO;
        for (i, b) in bcast.iter().enumerate() {
            // proof of possession of the constant term
            let (r, z) = b.pop;
            let c = dkg_challenge(b.index, context, &b.commitments[0], &r);
            assert!(mul_g(&z) == r + b.commitments[0] * c, "invalid PoP");
            // share from dealer i (sent privately), checked against the commitments
            let sh = eval_poly(&polys[i], (j + 1) as u64);
            assert!(mul_g(&sh) == eval_commitments(&b.commitments, (j + 1) as u64), "invalid share");
            x += sh;
        }
        times[j] += t0.elapsed().as_nanos();
        shares.push(KeyShare { index: (j + 1) as u16, x });
    }
    let pk = bcast.iter().fold(Point::IDENTITY, |acc, b| acc + b.commitments[0]);
    let public_shares: Vec<Point> = (1..=n as u64)
        .map(|j| bcast.iter().fold(Point::IDENTITY, |acc, b| acc + eval_commitments(&b.commitments, j)))
        .collect();
    (GroupKey { t, n, pk, public_shares }, shares, times)
}

pub fn lagrange_at_zero(index: u16, signers: &[u16]) -> Scalar {
    let mut num = Scalar::ONE;
    let mut den = Scalar::ONE;
    let xi = scalar_from_u64(index as u64);
    for &j in signers {
        if j == index {
            continue;
        }
        let xj = scalar_from_u64(j as u64);
        num *= xj;
        den *= xj - xi;
    }
    num * den.invert().unwrap()
}

fn signers_bytes(signers: &[u16]) -> Vec<u8> {
    signers.iter().flat_map(|s| s.to_be_bytes()).collect()
}

fn commitment_hash(msg: &[u8], signers: &[u16], nonce: &Point, stmt: &Point) -> [u8; 32] {
    sha256(&[msg, &signers_bytes(signers), &point_to_bytes(nonce), &point_to_bytes(stmt)])
}

/// State of one proxy during distributed pre-signing.
pub struct SignerSession {
    pub share: KeyShare,
    signers: Vec<u16>,
    msg: Vec<u8>,
    stmt: Point,
    k: Scalar,
    r: Point,
}

#[derive(Clone, Debug)]
pub struct Round3Msg {
    pub index: u16,
    pub z: Scalar,
}

pub const ROUND1_BYTES: usize = 32; // com_i
pub const ROUND2_BYTES: usize = POINT_BYTES; // R_i
pub const ROUND3_BYTES: usize = 2 + SCALAR_BYTES; // (i, z_i)

impl SignerSession {
    /// Round 1 (ShareProxySign_1): sample the nonce and commit to it.
    pub fn round1(share: &KeyShare, signers: &[u16], msg: &[u8], stmt: &Point) -> (Self, [u8; 32]) {
        let k = random_scalar();
        let r = mul_g(&k);
        let com = commitment_hash(msg, signers, &r, stmt);
        (
            SignerSession { share: share.clone(), signers: signers.to_vec(), msg: msg.to_vec(), stmt: *stmt, k, r },
            com,
        )
    }

    /// Round 2 (ShareProxySign_2): reveal the nonce.
    pub fn round2(&self) -> Point {
        self.r
    }

    /// Round 3 (ShareProxySign_3): check the commitments and answer.
    pub fn round3(&self, vk: &Point, coms: &[[u8; 32]], nonces: &[Point]) -> Option<Round3Msg> {
        for (com, r) in coms.iter().zip(nonces) {
            if commitment_hash(&self.msg, &self.signers, r, &self.stmt) != *com {
                return None;
            }
        }
        let r_prime = nonces.iter().fold(Point::IDENTITY, |a, r| a + r) + self.stmt;
        let c = bip340_challenge(&self.msg, vk, &r_prime);
        let lambda = lagrange_at_zero(self.share.index, &self.signers);
        Some(Round3Msg { index: self.share.index, z: self.k + c * lambda * self.share.x })
    }
}

/// ProxySignCombine: aggregate the responses, checking each against X_i.
pub fn combine(
    gk: &GroupKey,
    msg: &[u8],
    stmt: &Point,
    signers: &[u16],
    nonces: &[Point],
    responses: &[Round3Msg],
) -> Option<PreSignature> {
    let r_prime = nonces.iter().fold(Point::IDENTITY, |a, r| a + r) + stmt;
    let c = bip340_challenge(msg, &gk.pk, &r_prime);
    let mut z = Scalar::ZERO;
    for (resp, r_i) in responses.iter().zip(nonces) {
        let lambda = lagrange_at_zero(resp.index, signers);
        let x_i = gk.public_shares[(resp.index - 1) as usize];
        if mul_g(&resp.z) != lincomb(r_i, &Scalar::ONE, &x_i, &(c * lambda)) {
            return None;
        }
        z += resp.z;
    }
    let pre = PreSignature { r_prime, z };
    crate::adaptor::pre_verify(&gk.pk, msg, stmt, &pre).then_some(pre)
}

/// Per-proxy timings (ns) of one distributed pre-signing run.
#[derive(Clone, Debug, Default)]
pub struct PresignTimes {
    pub round1: Vec<u128>,
    pub round2: Vec<u128>,
    pub round3: Vec<u128>,
    pub combine: u128,
}

/// Run the three rounds among `signers` (1-based indices) in process.
pub fn presign(
    gk: &GroupKey,
    shares: &[KeyShare],
    signers: &[u16],
    msg: &[u8],
    stmt: &Point,
) -> Option<(PreSignature, PresignTimes)> {
    let mut tm = PresignTimes::default();
    let mut sessions = Vec::with_capacity(signers.len());
    let mut coms = Vec::with_capacity(signers.len());
    for &i in signers {
        let t0 = std::time::Instant::now();
        let (s, com) = SignerSession::round1(&shares[(i - 1) as usize], signers, msg, stmt);
        tm.round1.push(t0.elapsed().as_nanos());
        sessions.push(s);
        coms.push(com);
    }
    let mut nonces = Vec::with_capacity(signers.len());
    for s in &sessions {
        let t0 = std::time::Instant::now();
        nonces.push(s.round2());
        tm.round2.push(t0.elapsed().as_nanos());
    }
    let mut responses = Vec::with_capacity(signers.len());
    for s in &sessions {
        let t0 = std::time::Instant::now();
        let r = s.round3(&gk.pk, &coms, &nonces)?;
        tm.round3.push(t0.elapsed().as_nanos());
        responses.push(r);
    }
    let t0 = std::time::Instant::now();
    let pre = combine(gk, msg, stmt, signers, &nonces, &responses)?;
    tm.combine = t0.elapsed().as_nanos();
    Some((pre, tm))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adaptor;

    #[test]
    fn threshold_presign_adapt_extract() {
        for &(t, n) in &[(2usize, 3usize), (3, 5), (5, 8)] {
            let (gk, shares, _) = dkg(t, n, b"test");
            // any t signers reconstruct the same key
            let signers: Vec<u16> = (1..=t as u16).collect();
            let sk: Scalar = signers
                .iter()
                .map(|&i| lagrange_at_zero(i, &signers) * shares[(i - 1) as usize].x)
                .fold(Scalar::ZERO, |a, b| a + b);
            assert_eq!(mul_g(&sk), gk.pk);
            let y = random_scalar();
            let stmt = mul_g(&y);
            let other: Vec<u16> = ((n - t + 1) as u16..=n as u16).collect();
            let (pre, _) = presign(&gk, &shares, &other, b"tx", &stmt).unwrap();
            assert!(adaptor::pre_verify(&gk.pk, b"tx", &stmt, &pre));
            let sig = adaptor::adapt(&pre, &y);
            assert!(adaptor::verify(&gk.pk, b"tx", &sig));
            assert_eq!(adaptor::extract(&pre, &sig, &stmt), Some(y));
        }
    }

    #[test]
    fn bad_partial_is_rejected() {
        let (gk, shares, _) = dkg(2, 3, b"test");
        let signers = [1u16, 2];
        let stmt = mul_g(&random_scalar());
        let (s1, c1) = SignerSession::round1(&shares[0], &signers, b"m", &stmt);
        let (s2, c2) = SignerSession::round1(&shares[1], &signers, b"m", &stmt);
        let nonces = [s1.round2(), s2.round2()];
        let coms = [c1, c2];
        let r1 = s1.round3(&gk.pk, &coms, &nonces).unwrap();
        let mut r2 = s2.round3(&gk.pk, &coms, &nonces).unwrap();
        r2.z += Scalar::ONE;
        assert!(combine(&gk, b"m", &stmt, &signers, &nonces, &[r1, r2]).is_none());
        // a nonce that does not match its commitment is caught in round 3
        let bad_nonces = [nonces[0] + g(), nonces[1]];
        assert!(s2.round3(&gk.pk, &coms, &bad_nonces).is_none());
    }
}
