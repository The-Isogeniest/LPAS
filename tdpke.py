"""
Module-LWE 2-out-of-2 threshold-decryption public-key encryption TDPKE
(Fig. 12, Appendix E), instantiated as in Section 7 with q_E = q and
A_E = A-bar derived from the signature scheme's public seed.

    sk_i = (s_i, eta_i) in T^l x T^k,    pk_i = A_E s_i + eta_i
    pk   = pk_1 + pk_2
    Enc(pk, m in T^mu):  Y <- T^{k x mu}, E1 <- T^{l x mu}, e2 <- T^mu
                         C1 = A_E^T Y + E1,  c2 = Y^T b + e2 + Delta m
    PartDec(sk_i, ct):   delta_i = C1^T s_i
    DecAggr:             m = Decode(c2 - delta_1 - delta_2)

Shapes: secret keys are arrays (l+k, n) = (s, eta) -- the same layout as a
relation witness, so wit' is directly a local secret key.  The ciphertext
stores C1 column-wise as an array (mu, l, n) and c2 as (mu, n).
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from common import PublicMatrix, Sampler, public_matrix
from encoding import bits_q, decode_rq_vec, encode_rq_vec
from params import Params


@dataclass(frozen=True)
class PPE:
    """Public parameters pp_E = (seed_E, q_E, k, l); here seed_E = vk.seed, q_E = q."""
    p: Params
    seed: bytes

    @property
    def pm(self) -> PublicMatrix:
        return public_matrix(self.p, self.seed)


@dataclass
class Ciphertext:
    C1: np.ndarray       # (mu, l, n), column j of C1 in R_q^{l x mu}
    c2: np.ndarray       # (mu, n)

    def to_bytes(self, p: Params) -> bytes:
        return encode_rq_vec(p, self.C1.reshape(-1, p.n)) + encode_rq_vec(p, self.c2)

    @staticmethod
    def from_bytes(p: Params, data: bytes) -> "Ciphertext":
        n1 = p.mu * p.l
        b1 = (n1 * p.n * bits_q(p) + 7) // 8
        C1 = decode_rq_vec(p, data[:b1], n1).reshape(p.mu, p.l, p.n)
        c2 = decode_rq_vec(p, data[b1:], p.mu)
        return Ciphertext(C1, c2)


@dataclass
class EncRandomness:
    Y: np.ndarray        # (mu, k, n), column j of Y in T^{k x mu}
    E1: np.ndarray       # (mu, l, n)
    e2: np.ndarray       # (mu, n)


def setup(p: Params, seed: bytes) -> PPE:
    """Setup: A_E := ExpandA(seed) with seed the public seed of vk (Section 7)."""
    return PPE(p, seed)


def local_pk(pp: PPE, sk: np.ndarray) -> np.ndarray:
    """LocalPk: b_i = A_E s_i + eta_i."""
    return pp.pm.A_mul(sk)


def local_keygen(pp: PPE, S: Sampler):
    """LocalKeyGen: s_i <- T^l, eta_i <- T^k."""
    p = pp.p
    sk = S.ternary(p.l + p.k, p.n)
    return local_pk(pp, sk), sk


def key_aggr(pp: PPE, pk1: np.ndarray, pk2: np.ndarray) -> np.ndarray:
    """KeyAggr: b = b_1 + b_2."""
    return np.mod(pk1 + pk2, pp.p.q)


def enc(pp: PPE, pk: np.ndarray, m: np.ndarray, S: Sampler, return_randomness: bool = False):
    """Enc (Fig. 12) of m in T^mu (array (mu, n))."""
    p, pm = pp.p, pp.pm
    ring = pm.ring
    Y = S.ternary(p.mu, p.k, p.n)
    E1 = S.ternary(p.mu, p.l, p.n)
    e2 = S.ternary(p.mu, p.n)
    C1 = np.stack([np.mod(pm.AbarT_mul(Y[j]) + E1[j], p.q) for j in range(p.mu)])
    c2 = np.mod(ring.matvec(Y, pk) + e2 + p.delta * m, p.q)
    ct = Ciphertext(C1, c2)
    return (ct, EncRandomness(Y, E1, e2)) if return_randomness else ct


def part_dec(pp: PPE, pk: np.ndarray, sk: np.ndarray, ct: Ciphertext) -> np.ndarray:
    """PartDec: delta_i = C1^T s_i (only the s-part of sk_i = (s_i, eta_i) is used)."""
    p = pp.p
    return pp.pm.ring.matvec(ct.C1, sk[:p.l])


def dec_aggr(pp: PPE, pk: np.ndarray, ct: Ciphertext, delta1: np.ndarray,
             delta2: np.ndarray) -> np.ndarray:
    """DecAggr: decode every coefficient of c2 - delta_1 - delta_2 to {-1, 0, 1}."""
    p = pp.p
    v = pp.pm.ring.center(ct.c2 - delta1 - delta2)
    return np.rint(v / p.delta).clip(-1, 1).astype(np.int64)
