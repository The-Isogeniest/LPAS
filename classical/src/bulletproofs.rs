//! Aggregated Bulletproofs range proof (Bünz et al., S&P 2018) over secp256k1,
//! following the structure of the dalek implementation.
//!
//! Proves that m Pedersen commitments V_j = v_j * B + gamma_j * B~ open to
//! values v_j in [0, 2^n).  In LPAS the commitments are the second ElGamal
//! components c_{j,2} = g^{m_j} + pk * rho_j, with B = g and B~ = pk (the
//! aggregated TDPKE key, whose discrete logarithm the seller does not know).

use crate::group::*;
use k256::Scalar;

/// Vector generators G_i, H_i and the inner-product base U, derived by
/// hashing to the curve (no trusted setup).
pub struct BpGens {
    pub g_vec: Vec<Point>,
    pub h_vec: Vec<Point>,
    pub u: Point,
}

const DST: &[u8] = b"LPAS-classical-v1/bulletproofs-gens";

impl BpGens {
    pub fn new(capacity: usize) -> Self {
        let g_vec = (0..capacity).map(|i| hash_to_point(DST, format!("G{i}").as_bytes())).collect();
        let h_vec = (0..capacity).map(|i| hash_to_point(DST, format!("H{i}").as_bytes())).collect();
        let u = hash_to_point(DST, b"U");
        BpGens { g_vec, h_vec, u }
    }
}

#[derive(Clone, Debug)]
pub struct InnerProductProof {
    pub l_vec: Vec<Point>,
    pub r_vec: Vec<Point>,
    pub a: Scalar,
    pub b: Scalar,
}

#[derive(Clone, Debug)]
pub struct RangeProof {
    pub a: Point,
    pub s: Point,
    pub t1: Point,
    pub t2: Point,
    pub tau_x: Scalar,
    pub mu: Scalar,
    pub t_hat: Scalar,
    pub ipp: InnerProductProof,
}

impl RangeProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for p in [&self.a, &self.s, &self.t1, &self.t2] {
            v.extend_from_slice(&point_to_bytes(p));
        }
        for s in [&self.tau_x, &self.mu, &self.t_hat] {
            v.extend_from_slice(&scalar_to_bytes(s));
        }
        for (l, r) in self.ipp.l_vec.iter().zip(&self.ipp.r_vec) {
            v.extend_from_slice(&point_to_bytes(l));
            v.extend_from_slice(&point_to_bytes(r));
        }
        v.extend_from_slice(&scalar_to_bytes(&self.ipp.a));
        v.extend_from_slice(&scalar_to_bytes(&self.ipp.b));
        v
    }

    pub fn size_bytes(&self) -> usize {
        (4 + 2 * self.ipp.l_vec.len()) * POINT_BYTES + 5 * SCALAR_BYTES
    }
}

fn powers(x: &Scalar, n: usize) -> Vec<Scalar> {
    let mut v = Vec::with_capacity(n);
    let mut cur = Scalar::ONE;
    for _ in 0..n {
        v.push(cur);
        cur *= x;
    }
    v
}

fn delta(n: usize, m: usize, y: &Scalar, z: &Scalar) -> Scalar {
    let sum_y = powers(y, n * m).iter().fold(Scalar::ZERO, |a, b| a + b);
    let sum_2 = scalar_from_u64(((1u128 << n) - 1) as u64);
    let zz = z * z;
    let mut sum_z = Scalar::ZERO;
    let mut zj = zz * z; // z^3
    for _ in 0..m {
        sum_z += zj;
        zj *= z;
    }
    (*z - zz) * sum_y - sum_z * sum_2
}

fn transcript_header(t: &mut Transcript, n: usize, m: usize, b: &Point, b_blind: &Point, commitments: &[Point]) {
    t.append(b"proto", b"rangeproof-aggregated");
    t.append_u64(b"n", n as u64);
    t.append_u64(b"m", m as u64);
    t.append_point(b"B", b);
    t.append_point(b"B_blind", b_blind);
    for v in commitments {
        t.append_point(b"V", v);
    }
}

/// Prove that `commitments[j] = values[j]*B + blindings[j]*B~` with values in [0, 2^n).
pub fn prove(
    gens: &BpGens,
    transcript: &mut Transcript,
    b: &Point,
    b_blind: &Point,
    commitments: &[Point],
    values: &[u64],
    blindings: &[Scalar],
    n: usize,
) -> RangeProof {
    let m = values.len();
    let nm = n * m;
    assert!(nm.is_power_of_two() && gens.g_vec.len() >= nm);
    assert!(n <= 63 && values.iter().all(|v| *v < (1u64 << n)));
    transcript_header(transcript, n, m, b, b_blind, commitments);

    let g_vec = &gens.g_vec[..nm];
    let h_vec = &gens.h_vec[..nm];

    // bit vectors a_L, a_R = a_L - 1
    let mut a_l = vec![Scalar::ZERO; nm];
    let mut a_r = vec![Scalar::ZERO; nm];
    let mut a_point = Point::IDENTITY;
    for j in 0..m {
        for i in 0..n {
            let idx = j * n + i;
            if (values[j] >> i) & 1 == 1 {
                a_l[idx] = Scalar::ONE;
                a_point += g_vec[idx];
            } else {
                a_r[idx] = -Scalar::ONE;
                a_point -= h_vec[idx];
            }
        }
    }
    let alpha = random_scalar();
    let a_commit = a_point + *b_blind * alpha;

    let s_l: Vec<Scalar> = (0..nm).map(|_| random_scalar()).collect();
    let s_r: Vec<Scalar> = (0..nm).map(|_| random_scalar()).collect();
    let rho = random_scalar();
    let mut pts = Vec::with_capacity(2 * nm + 1);
    let mut scs = Vec::with_capacity(2 * nm + 1);
    pts.push(*b_blind);
    scs.push(rho);
    pts.extend_from_slice(g_vec);
    scs.extend_from_slice(&s_l);
    pts.extend_from_slice(h_vec);
    scs.extend_from_slice(&s_r);
    let s_commit = msm(&pts, &scs);

    transcript.append_point(b"A", &a_commit);
    transcript.append_point(b"S", &s_commit);
    let y = transcript.challenge(b"y");
    let z = transcript.challenge(b"z");
    let zz = z * z;

    let y_pow = powers(&y, nm);
    let two_pow = powers(&scalar_from_u64(2), n);
    let z_pow = powers(&z, m);
    let mut l0 = vec![Scalar::ZERO; nm];
    let mut r0 = vec![Scalar::ZERO; nm];
    let mut r1 = vec![Scalar::ZERO; nm];
    for idx in 0..nm {
        let (j, i) = (idx / n, idx % n);
        l0[idx] = a_l[idx] - z;
        r0[idx] = y_pow[idx] * (a_r[idx] + z) + zz * z_pow[j] * two_pow[i];
        r1[idx] = y_pow[idx] * s_r[idx];
    }
    let t1 = inner_product(&l0, &r1) + inner_product(&s_l, &r0);
    let t2 = inner_product(&s_l, &r1);
    let tau1 = random_scalar();
    let tau2 = random_scalar();
    let t1_commit = lincomb(b, &t1, b_blind, &tau1);
    let t2_commit = lincomb(b, &t2, b_blind, &tau2);
    transcript.append_point(b"T1", &t1_commit);
    transcript.append_point(b"T2", &t2_commit);
    let x = transcript.challenge(b"x");

    let mut tau_x = tau2 * x * x + tau1 * x;
    for j in 0..m {
        tau_x += zz * z_pow[j] * blindings[j];
    }
    let mu = alpha + rho * x;
    let l: Vec<Scalar> = (0..nm).map(|i| l0[i] + s_l[i] * x).collect();
    let r: Vec<Scalar> = (0..nm).map(|i| r0[i] + r1[i] * x).collect();
    let t_hat = inner_product(&l, &r);
    transcript.append_scalar(b"t_hat", &t_hat);
    transcript.append_scalar(b"tau_x", &tau_x);
    transcript.append_scalar(b"mu", &mu);
    let w = transcript.challenge(b"w");
    let q = gens.u * w;

    let y_inv = y.invert().unwrap();
    let h_factors = powers(&y_inv, nm);
    let ipp = ipa_prove(transcript, &q, &h_factors, g_vec.to_vec(), h_vec.to_vec(), l, r);

    RangeProof { a: a_commit, s: s_commit, t1: t1_commit, t2: t2_commit, tau_x, mu, t_hat, ipp }
}

/// Inner-product argument for P = <a, G> + <b, H'> + <a, b> Q with H'_i = h_factors[i] * H_i.
fn ipa_prove(
    transcript: &mut Transcript,
    q: &Point,
    h_factors: &[Scalar],
    mut g: Vec<Point>,
    mut h: Vec<Point>,
    mut a: Vec<Scalar>,
    mut b: Vec<Scalar>,
) -> InnerProductProof {
    let mut n = g.len();
    let lg_n = n.trailing_zeros() as usize;
    let mut l_vec = Vec::with_capacity(lg_n);
    let mut r_vec = Vec::with_capacity(lg_n);
    // the factors are applied in the first round only
    let mut factors: Option<&[Scalar]> = Some(h_factors);
    while n > 1 {
        n /= 2;
        let (a_lo, a_hi) = a.split_at(n);
        let (b_lo, b_hi) = b.split_at(n);
        let (g_lo, g_hi) = g.split_at(n);
        let (h_lo, h_hi) = h.split_at(n);
        let c_l = inner_product(a_lo, b_hi);
        let c_r = inner_product(a_hi, b_lo);
        let hf = |i: usize| factors.map(|f| f[i]).unwrap_or(Scalar::ONE);

        let mut pts = Vec::with_capacity(2 * n + 1);
        let mut scs = Vec::with_capacity(2 * n + 1);
        pts.extend_from_slice(g_hi);
        scs.extend_from_slice(a_lo);
        pts.extend_from_slice(h_lo);
        scs.extend((0..n).map(|i| b_hi[i] * hf(i)));
        pts.push(*q);
        scs.push(c_l);
        let l_pt = msm(&pts, &scs);

        pts.clear();
        scs.clear();
        pts.extend_from_slice(g_lo);
        scs.extend_from_slice(a_hi);
        pts.extend_from_slice(h_hi);
        scs.extend((0..n).map(|i| b_lo[i] * hf(n + i)));
        pts.push(*q);
        scs.push(c_r);
        let r_pt = msm(&pts, &scs);

        transcript.append_point(b"L", &l_pt);
        transcript.append_point(b"R", &r_pt);
        let u = transcript.challenge(b"u");
        let u_inv = u.invert().unwrap();
        l_vec.push(l_pt);
        r_vec.push(r_pt);

        let mut a_new = Vec::with_capacity(n);
        let mut b_new = Vec::with_capacity(n);
        let mut g_new = Vec::with_capacity(n);
        let mut h_new = Vec::with_capacity(n);
        for i in 0..n {
            a_new.push(a_lo[i] * u + a_hi[i] * u_inv);
            b_new.push(b_lo[i] * u_inv + b_hi[i] * u);
            g_new.push(lincomb(&g_lo[i], &u_inv, &g_hi[i], &u));
            h_new.push(lincomb(&h_lo[i], &(u * hf(i)), &h_hi[i], &(u_inv * hf(n + i))));
        }
        a = a_new;
        b = b_new;
        g = g_new;
        h = h_new;
        factors = None;
    }
    InnerProductProof { l_vec, r_vec, a: a[0], b: b[0] }
}

/// Verify an aggregated range proof against the commitments.
pub fn verify(
    gens: &BpGens,
    transcript: &mut Transcript,
    b: &Point,
    b_blind: &Point,
    commitments: &[Point],
    proof: &RangeProof,
    n: usize,
) -> bool {
    let m = commitments.len();
    let nm = n * m;
    if !nm.is_power_of_two() || gens.g_vec.len() < nm {
        return false;
    }
    let lg_n = nm.trailing_zeros() as usize;
    if proof.ipp.l_vec.len() != lg_n || proof.ipp.r_vec.len() != lg_n {
        return false;
    }
    transcript_header(transcript, n, m, b, b_blind, commitments);
    transcript.append_point(b"A", &proof.a);
    transcript.append_point(b"S", &proof.s);
    let y = transcript.challenge(b"y");
    let z = transcript.challenge(b"z");
    transcript.append_point(b"T1", &proof.t1);
    transcript.append_point(b"T2", &proof.t2);
    let x = transcript.challenge(b"x");
    transcript.append_scalar(b"t_hat", &proof.t_hat);
    transcript.append_scalar(b"tau_x", &proof.tau_x);
    transcript.append_scalar(b"mu", &proof.mu);
    let w = transcript.challenge(b"w");

    // inner-product challenges and the s vector
    let mut u_sq = Vec::with_capacity(lg_n);
    let mut u_inv_sq = Vec::with_capacity(lg_n);
    let mut all_inv = Scalar::ONE;
    for (l, r) in proof.ipp.l_vec.iter().zip(&proof.ipp.r_vec) {
        transcript.append_point(b"L", l);
        transcript.append_point(b"R", r);
        let u = transcript.challenge(b"u");
        let u_inv = u.invert().unwrap();
        u_sq.push(u * u);
        u_inv_sq.push(u_inv * u_inv);
        all_inv *= u_inv;
    }
    let mut s = Vec::with_capacity(nm);
    s.push(all_inv);
    for i in 1..nm {
        let lg_i = (usize::BITS - 1 - i.leading_zeros()) as usize;
        let k = 1usize << lg_i;
        s.push(s[i - k] * u_sq[lg_n - 1 - lg_i]);
    }

    let a = proof.ipp.a;
    let bb = proof.ipp.b;
    let c = random_scalar(); // batches the two verification equations
    let zz = z * z;
    let y_inv = y.invert().unwrap();
    let y_inv_pow = powers(&y_inv, nm);
    let two_pow = powers(&scalar_from_u64(2), n);
    let z_pow = powers(&z, m);

    let total = 4 + 2 * lg_n + 3 + 2 * nm + m;
    let mut pts = Vec::with_capacity(total);
    let mut scs = Vec::with_capacity(total);
    pts.push(proof.a);
    scs.push(Scalar::ONE);
    pts.push(proof.s);
    scs.push(x);
    pts.push(proof.t1);
    scs.push(c * x);
    pts.push(proof.t2);
    scs.push(c * x * x);
    for k in 0..lg_n {
        pts.push(proof.ipp.l_vec[k]);
        scs.push(u_sq[k]);
        pts.push(proof.ipp.r_vec[k]);
        scs.push(u_inv_sq[k]);
    }
    pts.push(*b_blind);
    scs.push(-proof.mu - c * proof.tau_x);
    pts.push(*b);
    scs.push(c * (delta(n, m, &y, &z) - proof.t_hat));
    pts.push(gens.u);
    scs.push(w * (proof.t_hat - a * bb));
    for i in 0..nm {
        pts.push(gens.g_vec[i]);
        scs.push(-z - a * s[i]);
    }
    for i in 0..nm {
        let (j, k) = (i / n, i % n);
        pts.push(gens.h_vec[i]);
        scs.push(z + y_inv_pow[i] * (zz * z_pow[j] * two_pow[k] - bb * s[nm - 1 - i]));
    }
    for j in 0..m {
        pts.push(commitments[j]);
        scs.push(c * zz * z_pow[j]);
    }
    msm(&pts, &scs) == Point::IDENTITY
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(m: usize, n: usize) -> (BpGens, Point, Vec<u64>, Vec<Scalar>, Vec<Point>) {
        let gens = BpGens::new(n * m);
        let b_blind = hash_to_point(b"test", b"blind");
        let values: Vec<u64> = (0..m).map(|j| (j as u64 * 7919 + 13) % (1 << n)).collect();
        let blind: Vec<Scalar> = (0..m).map(|_| random_scalar()).collect();
        let coms = values
            .iter()
            .zip(&blind)
            .map(|(v, r)| lincomb(&g(), &scalar_from_u64(*v), &b_blind, r))
            .collect();
        (gens, b_blind, values, blind, coms)
    }

    #[test]
    fn honest_proofs_verify() {
        for &(m, n) in &[(1usize, 8usize), (2, 16), (16, 16)] {
            let (gens, bb, values, blind, coms) = setup(m, n);
            let mut tp = Transcript::new(b"t");
            let proof = prove(&gens, &mut tp, &g(), &bb, &coms, &values, &blind, n);
            let mut tv = Transcript::new(b"t");
            assert!(verify(&gens, &mut tv, &g(), &bb, &coms, &proof, n));
            assert_eq!(proof.to_bytes().len(), proof.size_bytes());
        }
    }

    #[test]
    fn tampering_is_detected() {
        let (gens, bb, values, blind, mut coms) = setup(16, 16);
        let mut tp = Transcript::new(b"t");
        let proof = prove(&gens, &mut tp, &g(), &bb, &coms, &values, &blind, 16);
        // wrong transcript label
        let mut tv = Transcript::new(b"other");
        assert!(!verify(&gens, &mut tv, &g(), &bb, &coms, &proof, 16));
        // modified proof
        let mut bad = proof.clone();
        bad.t_hat += Scalar::ONE;
        let mut tv = Transcript::new(b"t");
        assert!(!verify(&gens, &mut tv, &g(), &bb, &coms, &bad, 16));
        // a commitment to a different (out-of-range) value
        coms[3] += g() * scalar_from_u64(1 << 20);
        let mut tv = Transcript::new(b"t");
        assert!(!verify(&gens, &mut tv, &g(), &bb, &coms, &proof, 16));
    }
}
