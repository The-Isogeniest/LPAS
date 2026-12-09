"""
Lattice-based adaptor signature AS_{Pi,R} = (PreSign, PreVerify, Adapt, Ext),
Fig. 5 of the paper.

    PreSign:   y <- D_{sigma~_w},  w = round(A y + stmt, nu_w),  c = H(vk, msg, w)
               z~ = Rej(c s, ..., M_ps; y),
               h = w - round(A z~ - 2^nu_b c b + stmt, nu_w),
               abort if ||z~||_2 + ||2^nu_w h mod q||_2 > B_presign
    PreVerify: w = round(A z~ - 2^nu_b c b + stmt, nu_w) + h,
               c == H(vk, msg, w) and norm <= B_presign
    Adapt:     z = z~ + wit
    Ext:       wit_1 = Center_q(z_1 - z~_1), wit_2 = Center_q(stmt - A-bar wit_1),
               output wit if (stmt, wit) in R
"""
from __future__ import annotations

from typing import Optional

import numpy as np

from common import Sampler, public_matrix, rej
from params import MAX_REJ_TRIES, Params
from relation import in_R
from ring import round_nu
from signature import (Signature, VerificationKey, center_qw, commit_round,
                       hash_challenge, norm_check)


def finish_presignature(p: Params, vk: VerificationKey, msg: bytes, stmt: np.ndarray,
                        w: np.ndarray, z_tilde: np.ndarray) -> Signature:
    """Common tail of PreSign / PreSignCombine: c = H(vk,msg,w) and the hint."""
    pm = public_matrix(p, vk.seed)
    c = hash_challenge(p, vk, msg, w)
    h = center_qw(p, w - commit_round(p, pm, vk, c, z_tilde, stmt))
    return Signature(c, z_tilde, h)


def presign(p: Params, vk: VerificationKey, sk: np.ndarray, msg: bytes, stmt: np.ndarray,
            S: Sampler, stats: Optional[dict] = None) -> Signature:
    """PreSign (Fig. 5), restarted on abort."""
    pm = public_matrix(p, vk.seed)
    sigma = p.sigma_w_tilde
    for attempt in range(1, MAX_REJ_TRIES + 1):
        y = S.gaussian(sigma, p.l + p.k, p.n)
        w = round_nu(np.mod(pm.A_mul(y) + stmt, p.q), p.nu_w, p.q)
        c = hash_challenge(p, vk, msg, w)
        z_t = rej(S, pm.ring.sparse_mul(c, sk, modq=False), y, sigma, p.M_ps)
        if z_t is None:
            continue
        h = center_qw(p, w - commit_round(p, pm, vk, c, z_t, stmt))
        if not norm_check(p, z_t, h, p.B_presign):
            continue
        if stats is not None:
            stats["attempts"] = attempt
        return Signature(c, z_t, h)
    raise RuntimeError("pre-signing failed: too many rejections")


def preverify(p: Params, vk: VerificationKey, msg: bytes, stmt: np.ndarray,
              pre: Signature) -> bool:
    """PreVerify (Fig. 5)."""
    pm = public_matrix(p, vk.seed)
    if pre is None or pre.z.shape != (p.l + p.k, p.n) or np.max(np.abs(pre.h)) > 1:
        return False
    if not norm_check(p, pre.z, pre.h, p.B_presign):
        return False
    w = np.mod(commit_round(p, pm, vk, pre.c, pre.z, stmt) + pre.h, p.q_w)
    return bool(np.array_equal(hash_challenge(p, vk, msg, w), pre.c))


def adapt(p: Params, vk: VerificationKey, pre: Signature, wit: np.ndarray) -> Signature:
    """Adapt (Fig. 5): z = z~ + wit."""
    return Signature(pre.c.copy(), pre.z + wit, pre.h.copy())


def ext(p: Params, vk: VerificationKey, pre: Signature, sig: Signature,
        stmt: np.ndarray) -> Optional[np.ndarray]:
    """Ext (Fig. 5): recover wit from (pre-signature, signature)."""
    if not np.array_equal(pre.c, sig.c):
        return None
    pm = public_matrix(p, vk.seed)
    ring = pm.ring
    wit1 = ring.center(sig.z[:p.l] - pre.z[:p.l])
    wit2 = ring.center(stmt - pm.Abar_mul(wit1))
    wit = np.concatenate([wit1, wit2]).astype(np.int64)
    return wit if in_R(pm, stmt, wit) else None
