"""
Fiat-Shamir-with-aborts signature scheme Pi = (KeyGen, Sign, Verify),
Fig. 4 of the paper (adapted from Pino-Niot [17, Fig. 4]).

    vk = (seed, b = round(A s, nu_b)),   A = [A-bar | I_k],  s ternary
    Sign:   y <- D_{sigma_w}^{n(l+k)},  w = round(A y, nu_w),  c = H(vk, msg, w)
            z = Rej(c s, ..., M_s; y),  h = w - round(A z - 2^nu_b c b, nu_w)
    Verify: w = round(A z - 2^nu_b c b, nu_w) + h,
            c == H(vk, msg, w)  and  ||z||_2 + ||2^nu_w h mod q||_2 <= B_sign

The helpers `commit_round`, `hash_challenge` and `norm_check` are shared with
the adaptor and threshold modules.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

import numpy as np

from common import PublicMatrix, Sampler, public_matrix, rej
from encoding import decode_sig, encode_sig, encode_vk, pack_uint
from hashing import challenge
from params import MAX_REJ_TRIES, SEED_BYTES, Params
from ring import l2, round_nu


@dataclass(frozen=True)
class VerificationKey:
    seed: bytes
    b: np.ndarray            # (k, n), entries in [0, q_b)

    def to_bytes(self, p: Params) -> bytes:
        return encode_vk(p, self.seed, self.b)


@dataclass
class Signature:
    """A signature or pre-signature (c, z, h); h is centered mod q_w."""
    c: np.ndarray            # (n,) challenge in C
    z: np.ndarray            # (l+k, n) response (exact integers)
    h: np.ndarray            # (k, n) hint, entries in {-1, 0, 1}

    def to_bytes(self, p: Params) -> bytes:
        return encode_sig(p, self.c, self.z, self.h)

    @staticmethod
    def from_bytes(p: Params, data: bytes) -> "Signature":
        return Signature(*decode_sig(p, data))


# ----------------------------------------------------------------------
# shared helpers
# ----------------------------------------------------------------------
def hash_challenge(p: Params, vk: VerificationKey, msg: bytes, w: np.ndarray) -> np.ndarray:
    """c = H(vk, msg, w) with w in R_{q_w}^k."""
    w_bytes = pack_uint(np.mod(w, p.q_w), (p.q_w - 1).bit_length())
    data = vk.to_bytes(p) + len(msg).to_bytes(8, "little") + msg + w_bytes
    return challenge(data, p.n, p.omega)


def commit_round(p: Params, pm: PublicMatrix, vk: VerificationKey, c: np.ndarray,
                 z: np.ndarray, stmt: Optional[np.ndarray] = None) -> np.ndarray:
    """round(A z - 2^nu_b c b (+ stmt), nu_w) in R_{q_w}^k."""
    ring = pm.ring
    cb = ring.sparse_mul(c, vk.b, modq=False)          # |c b| <= omega q_b
    v = pm.A_mul(z) - np.mod(cb * (1 << p.nu_b), p.q)
    if stmt is not None:
        v = v + stmt
    return round_nu(np.mod(v, p.q), p.nu_w, p.q)


def center_qw(p: Params, h: np.ndarray) -> np.ndarray:
    h = np.mod(h, p.q_w)
    return np.where(h > p.q_w // 2, h - p.q_w, h)


def hint_norm(p: Params, h: np.ndarray) -> float:
    """||2^nu_w h mod q||_2 for h centered mod q_w."""
    v = np.mod(h.astype(np.int64) * (1 << p.nu_w), p.q)
    v = np.where(v > p.q // 2, v - p.q, v)
    return l2(v)


def norm_check(p: Params, z: np.ndarray, h: np.ndarray, bound: float) -> bool:
    return l2(z) + hint_norm(p, h) <= bound


# ----------------------------------------------------------------------
# Pi = (KeyGen, Sign, Verify)
# ----------------------------------------------------------------------
def keygen(p: Params, S: Sampler):
    """KeyGen (Fig. 4): seed, s <- ternary^{l+k}, b = round(A s, nu_b)."""
    seed = S.randbytes(SEED_BYTES)
    pm = public_matrix(p, seed)
    s = S.ternary(p.l + p.k, p.n)
    b = round_nu(pm.A_mul(s), p.nu_b, p.q)
    return VerificationKey(seed, b), s


def sign(p: Params, vk: VerificationKey, sk: np.ndarray, msg: bytes, S: Sampler,
         stats: Optional[dict] = None) -> Signature:
    """Sign (Fig. 4), repeated until the rejection step accepts."""
    pm = public_matrix(p, vk.seed)
    sigma = p.sigma_w
    for attempt in range(1, MAX_REJ_TRIES + 1):
        y = S.gaussian(sigma, p.l + p.k, p.n)
        w = round_nu(pm.A_mul(y), p.nu_w, p.q)
        c = hash_challenge(p, vk, msg, w)
        z = rej(S, pm.ring.sparse_mul(c, sk, modq=False), y, sigma, p.M_s)
        if z is None:
            continue
        h = center_qw(p, w - commit_round(p, pm, vk, c, z))
        if not norm_check(p, z, h, p.B_sign):      # never triggered in practice
            continue
        if stats is not None:
            stats["attempts"] = attempt
        return Signature(c, z, h)
    raise RuntimeError("signing failed: too many rejections")


def verify(p: Params, vk: VerificationKey, msg: bytes, sig: Signature) -> bool:
    """Verify (Fig. 4)."""
    pm = public_matrix(p, vk.seed)
    if sig.z.shape != (p.l + p.k, p.n) or np.max(np.abs(sig.h)) > 1:
        return False
    if not norm_check(p, sig.z, sig.h, p.B_sign):
        return False
    w = np.mod(commit_round(p, pm, vk, sig.c, sig.z) + sig.h, p.q_w)
    return bool(np.array_equal(hash_challenge(p, vk, msg, w), sig.c))
