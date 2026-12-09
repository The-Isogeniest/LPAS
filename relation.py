"""
Hard relation R (Section 6.1):

    R = { (stmt, wit) : wit = (wit_1, wit_2) in T^l x T^k,
                        stmt = A-bar wit_1 + wit_2 = A wit  (mod q) }

with T the ternary polynomials.  Gen_R samples wit_1, wit_2 uniformly
ternary.  A witness is stored as one array of shape (l+k, n), i.e. the
concatenation (wit_1, wit_2); this is also a local TDPKE secret key
(s, eta) and a TDPKE message in T^mu (mu = k + l).
"""
from __future__ import annotations

import numpy as np

from common import PublicMatrix, Sampler


def gen_R(pm: PublicMatrix, S: Sampler):
    """Gen_R: (stmt, wit) with wit uniformly ternary and stmt = A wit mod q."""
    p = pm.p
    wit = S.ternary(p.l + p.k, p.n)
    return pm.A_mul(wit), wit


def in_R(pm: PublicMatrix, stmt: np.ndarray, wit) -> bool:
    """Decide (stmt, wit) in R."""
    p = pm.p
    if wit is None:
        return False
    wit = np.asarray(wit)
    if wit.shape != (p.l + p.k, p.n) or np.max(np.abs(wit)) > 1:
        return False
    return bool(np.array_equal(pm.A_mul(wit), np.mod(stmt, p.q)))
