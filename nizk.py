"""
NIZKAoK for the request and advertisement relations (Section 3):

  R_req  = { (pk_B, sk_B) : sk_B in SK_loc, pk_B = LocalPk(pp_E, sk_B) }
  R_advt = { ((stmt, stmt', pk_B, pk_S, ct), (wit, wit')) :
               (stmt, wit) in R, (stmt', wit') in R, pk_S = LocalPk(pp_E, wit'),
               ct = Enc(pp_E, pk_B + pk_S, wit) }       (encryption randomness implicit)

Two back ends implement the same interface:

* LazerNIZK  (nizk_lazer/lazer_backend.py): real lattice-based proofs with the
  LaZer library [Lyubashevsky et al.], witnesses wit, wit' and sk_B binarized
  as b1 - b2 with b1, b2 in {0,1}, encryption randomness with l2 bounds.
  Both relations for the single-proxy and Pino-Niot parameters; R_req for
  TRaccoon (its R_advt proof exceeds the memory of the test machines, so it
  falls back to the stand-in).
* ReferenceNIZK: a witness-revealing stand-in (NOT zero-knowledge) that lets
  the verifier check the relation directly.  It is used automatically when
  LaZer is not installed.  Size tables always report LaZer proof sizes
  (measured or LaZer's estimate), never the size of this stand-in.
"""
from __future__ import annotations

import os
import sys
import warnings
from dataclasses import dataclass
from typing import Optional

import numpy as np

import tdpke as TD
from common import Sampler
from encoding import pack_signed, unpack_signed
from params import Params
from relation import in_R

HERE = os.path.dirname(os.path.abspath(__file__))


@dataclass
class AdvtStatement:
    stmt: np.ndarray
    stmt_p: np.ndarray       # stmt'
    pk_B: np.ndarray
    pk_S: np.ndarray         # = stmt' in the concrete instantiation
    ct: TD.Ciphertext


@dataclass
class AdvtWitness:
    wit: np.ndarray
    wit_p: np.ndarray        # wit'
    rand: TD.EncRandomness   # implicit witness (encryption randomness)


# ----------------------------------------------------------------------
# relation checks (used by the prover as a precondition and by the reference verifier)
# ----------------------------------------------------------------------
def _ternary(x) -> bool:
    return np.size(x) == 0 or np.max(np.abs(x)) <= 1


def check_req(pp: TD.PPE, pk_B, sk_B) -> bool:
    p = pp.p
    return (sk_B is not None and sk_B.shape == (p.l + p.k, p.n) and _ternary(sk_B)
            and np.array_equal(TD.local_pk(pp, sk_B), np.mod(pk_B, p.q)))


def check_advt(pp: TD.PPE, x: AdvtStatement, w: AdvtWitness) -> bool:
    p, pm = pp.p, pp.pm
    if not (in_R(pm, x.stmt, w.wit) and in_R(pm, x.stmt_p, w.wit_p)):
        return False
    if not np.array_equal(TD.local_pk(pp, w.wit_p), np.mod(x.pk_S, p.q)):
        return False
    r = w.rand
    if r.Y.shape != (p.mu, p.k, p.n) or r.E1.shape != (p.mu, p.l, p.n) or r.e2.shape != (p.mu, p.n):
        return False
    if not (_ternary(r.Y) and _ternary(r.E1) and _ternary(r.e2)):
        return False
    pk = TD.key_aggr(pp, x.pk_B, x.pk_S)
    ring = pm.ring
    C1 = np.stack([np.mod(pm.AbarT_mul(r.Y[j]) + r.E1[j], p.q) for j in range(p.mu)])
    c2 = np.mod(ring.matvec(r.Y, pk) + r.e2 + p.delta * w.wit, p.q)
    return bool(np.array_equal(C1, x.ct.C1) and np.array_equal(c2, x.ct.c2))


# ----------------------------------------------------------------------
# reference back end (witness revealing, not zero-knowledge)
# ----------------------------------------------------------------------
class ReferenceNIZK:
    name = "reference (witness-revealing, NOT zero-knowledge)"
    real = real_req = real_advt = False

    def __init__(self, p: Params):
        self.p = p

    def setup(self, S: Sampler) -> bytes:
        return S.randbytes(32)

    def _ser(self, arrays) -> bytes:
        return b"".join(pack_signed(a, 2) for a in arrays)

    def prove_req(self, crs, pp, pk_B, sk_B) -> bytes:
        if not check_req(pp, pk_B, sk_B):
            raise ValueError("R_req not satisfied")
        return b"REFREQ" + self._ser([sk_B])

    def verify_req(self, crs, pp, pk_B, pi) -> bool:
        p = self.p
        if not pi.startswith(b"REFREQ"):
            return False
        sk = unpack_signed(pi[6:], (p.l + p.k) * p.n, 2).reshape(p.l + p.k, p.n)
        return check_req(pp, pk_B, sk)

    def prove_advt(self, crs, pp, x: AdvtStatement, w: AdvtWitness) -> bytes:
        if not check_advt(pp, x, w):
            raise ValueError("R_advt not satisfied")
        r = w.rand
        return b"REFADV" + self._ser([w.wit, w.wit_p, r.Y, r.E1, r.e2])

    def verify_advt(self, crs, pp, x: AdvtStatement, pi) -> bool:
        p = self.p
        if not pi.startswith(b"REFADV"):
            return False
        sizes = [(p.l + p.k) * p.n] * 2 + [p.mu * p.k * p.n, p.mu * p.l * p.n, p.mu * p.n]
        vals = unpack_signed(pi[6:], sum(sizes), 2)
        parts, off = [], 0
        for s in sizes:
            parts.append(vals[off:off + s])
            off += s
        wit = parts[0].reshape(p.l + p.k, p.n)
        wit_p = parts[1].reshape(p.l + p.k, p.n)
        rand = TD.EncRandomness(parts[2].reshape(p.mu, p.k, p.n),
                                parts[3].reshape(p.mu, p.l, p.n), parts[4].reshape(p.mu, p.n))
        return check_advt(pp, x, AdvtWitness(wit, wit_p, rand))


# ----------------------------------------------------------------------
# back-end selection
# ----------------------------------------------------------------------
def get_nizk(p: Params, backend: str = "auto"):
    """
    backend: 'auto' (LaZer when available, else reference), 'lazer' or 'reference'.
    """
    if backend not in ("auto", "lazer", "reference"):
        raise ValueError("backend must be auto, lazer or reference")
    if backend != "reference" and p.lazer_req:
        try:
            sys.path.insert(0, os.path.join(HERE, "nizk_lazer"))
            from lazer_backend import LazerNIZK
            return LazerNIZK(p)
        except Exception as exc:          # ImportError, missing build, ...
            if backend == "lazer":
                raise RuntimeError(f"LaZer back end unavailable: {exc}") from exc
            warnings.warn(f"LaZer not available ({exc}); using the reference NIZK stand-in")
    elif backend == "lazer":
        raise RuntimeError(f"no LaZer parameters for profile {p.name!r}")
    return ReferenceNIZK(p)
