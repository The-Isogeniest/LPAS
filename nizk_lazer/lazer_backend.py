"""
LaZer back end for the LPAS request and advertisement proofs.

Both relations are expressed as one linear system  A w + t = 0  over
R_q = Z_q[x]/(x^n+1) (the LaZer "lin" proof interface), with norm
constraints per witness block (see specs/ and gen_specs.py):

Request (pi_req), statement pk_B, witness sk_B = (s_B, eta_B) in T^{l+k}
    sk_B = b1 - b2 with b1, b2 binary;  a zero dummy block carries the l2
    constraint LaZer needs.
    rows:    A-bar (b1_s - b2_s) + (b1_eta - b2_eta) - pk_B = 0           (k rows)
    columns: b1 (l+k) | b2 (l+k) | dummy (1)

Advertisement (pi_advt), statement (stmt, stmt', pk_B, pk_S = stmt', ct = (C1, c2))
    witness: wit = wb1 - wb2, wit' = pb1 - pb2 (binary blocks),
             Y (k mu), E1 (l mu), e2 (mu) with l2 bounds sqrt(n * dim)
    rows:    A wit - stmt = 0                                              (k)
             A wit' - stmt' = 0                                            (k)
             A-bar^T Y_j + E1_j - C1_j = 0            for j < mu           (l mu)
             (pk_B + pk_S)^T Y_j + e2_j + Delta wit_j - c2_j = 0           (mu)
    columns: wb1 | wb2 | pb1 | pb2 (mu each) | Y (k per column j) | E1 (l per j) | e2 (mu)

The proof-system parameters (nizk_lazer/params/*.h) were generated with
LaZer's scripts/lin-codegen.sage from specs/*.py.
"""
from __future__ import annotations

import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(HERE, "build")


sys.path.insert(0, HERE)
from lazer_path import locate_lazer  # noqa: E402

LAZER_DIR = locate_lazer()


def _preload_shared_libraries():
    """Make LaZer's shared libraries resolvable without LD_LIBRARY_PATH."""
    import ctypes
    for name in ("libhexl_wrapper.so", "liblazer.so", "libhash.so",
                 "liblabrador32.so", "liblabrador36.so", "liblabrador38.so"):
        path = os.path.join(LAZER_DIR, name)
        if os.path.exists(path):
            try:
                ctypes.CDLL(path, mode=ctypes.RTLD_GLOBAL)
            except OSError:
                pass


_preload_shared_libraries()
for d in (os.path.join(LAZER_DIR, "python"), BUILD):
    if d not in sys.path:
        sys.path.insert(0, d)

from lazer import (VerificationError, lin_prover_state_t,  # noqa: E402
                   lin_verifier_state_t, poly_t, polymat_t, polyring_t, polyvec_t)


def _available_gib() -> float:
    """MemAvailable + SwapFree in GiB (Linux), or infinity if unknown."""
    try:
        info = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                info[k] = int(v.split()[0])
        return (info.get("MemAvailable", 0) + info.get("SwapFree", 0)) / 2 ** 20
    except (OSError, ValueError):
        return float("inf")


def _warn_if_low_memory(profile: str, need_gib: float = 12.0):
    have = _available_gib()
    if have < need_gib:
        import warnings
        warnings.warn(f"real R_advt proofs for {profile} need roughly 8-12 GiB of memory; "
                      f"only {have:.1f} GiB (RAM + swap) is available, the prover may be killed")


def _load_params(name: str):
    try:
        mod = __import__(f"_{name}_cffi")
    except ImportError as exc:
        raise ImportError(f"proof parameters {name} not built "
                          f"(run python3 nizk_lazer/build_params.py): {exc}") from exc
    return mod.lib.get_params("param")


class LazerNIZK:
    """
    Real LaZer proofs.  If a profile has no LaZer parameters for R_advt
    (TRaccoon: the prover exceeds the available memory), R_advt falls back to
    the reference stand-in and `real_advt` is False.
    """

    def __init__(self, p):
        if not p.lazer_req:
            raise ImportError(f"no LaZer proof parameters for profile {p.name}")
        self.p = p
        self.R = polyring_t(p.n, p.q)
        self.params_req = _load_params(p.lazer_req)
        self.params_advt = _load_params(p.lazer_advt) if p.lazer_advt else None
        if self.params_advt is None and p.lazer_advt_large \
                and os.environ.get("LPAS_TR_REAL_ADVT") == "1":
            try:
                self.params_advt = _load_params(p.lazer_advt_large)
                _warn_if_low_memory(p.name)
            except ImportError:
                import warnings
                warnings.warn(f"LPAS_TR_REAL_ADVT=1 but {p.lazer_advt_large} is not built: run "
                              f"python3 nizk_lazer/build_params.py {p.lazer_advt_large}")
        self.real_req = True
        self.real_advt = self.params_advt is not None
        self.real = self.real_req and self.real_advt
        if self.real_advt:
            self.name = "LaZer (lin proofs, binarized ternary witnesses)"
        else:
            from nizk import ReferenceNIZK
            self._ref = ReferenceNIZK(p)
            self.name = ("LaZer for R_req; reference stand-in (NOT zero-knowledge) for R_advt")
        self._abar_cache = {}
        self._one = self._poly(np.eye(1, p.n, 0, dtype=np.int64)[0])
        self._mone = self._poly(-np.eye(1, p.n, 0, dtype=np.int64)[0])
        self._delta = self._poly(p.delta * np.eye(1, p.n, 0, dtype=np.int64)[0])
        self._mdelta = self._poly(-p.delta * np.eye(1, p.n, 0, dtype=np.int64)[0])

    # ------------------------------------------------------------------
    def _poly(self, arr):
        q = self.p.q
        a = np.mod(np.asarray(arr, dtype=np.int64), q)
        a = np.where(a > q // 2, a - q, a)
        return poly_t(self.R, a.tolist())

    def _abar(self, pp):
        key = pp.seed
        if key not in self._abar_cache:
            Abar = pp.pm.Abar
            k, l = Abar.shape[:2]
            pos = [[self._poly(Abar[i, j]) for j in range(l)] for i in range(k)]
            neg = [[self._poly(-Abar[i, j]) for j in range(l)] for i in range(k)]
            self._abar_cache = {key: (pos, neg)}
        return self._abar_cache[key]

    @staticmethod
    def _bits(v):
        v = np.asarray(v)
        return (v == 1).astype(np.int64), (v == -1).astype(np.int64)

    def setup(self, S) -> bytes:
        """NIZKAoK.Setup: the CRS is a public 32-byte seed for LaZer's public randomness."""
        return S.randbytes(32)

    # ------------------------------------------------------------------
    # request
    # ------------------------------------------------------------------
    def _req_statement(self, pp, pk_B):
        p = self.p
        k, l, mu = p.k, p.l, p.mu
        pos, neg = self._abar(pp)
        A = polymat_t(self.R, k, 2 * mu + 1)
        t = polyvec_t(self.R, k)
        for i in range(k):
            for j in range(l):
                A.set_elem(pos[i][j], i, j)
                A.set_elem(neg[i][j], i, mu + j)
            A.set_elem(self._one, i, l + i)
            A.set_elem(self._mone, i, mu + l + i)
            t.set_elem(self._poly(-pk_B[i]), i)
        return A, t

    def _witness(self, blocks):
        w = polyvec_t(self.R, len(blocks))
        for idx, v in enumerate(blocks):
            w.set_elem(poly_t(self.R, np.asarray(v, dtype=np.int64).tolist()), idx)
        return w

    def prove_req(self, crs, pp, pk_B, sk_B) -> bytes:
        from nizk import check_req
        if not check_req(pp, pk_B, sk_B):
            raise ValueError("R_req not satisfied")
        A, t = self._req_statement(pp, pk_B)
        b1, b2 = self._bits(sk_B)
        w = self._witness(list(b1) + list(b2) + [np.zeros(self.p.n, dtype=np.int64)])
        prover = lin_prover_state_t(crs, self.params_req)
        prover.set_statement(A, t)
        prover.set_witness(w)
        proof = prover.prove()
        return bytes(proof[0] if isinstance(proof, tuple) else proof)

    def verify_req(self, crs, pp, pk_B, pi) -> bool:
        A, t = self._req_statement(pp, pk_B)
        verifier = lin_verifier_state_t(crs, self.params_req)
        verifier.set_statement(A, t)
        try:
            verifier.verify(pi)
            return True
        except VerificationError:
            return False

    # ------------------------------------------------------------------
    # advertisement
    # ------------------------------------------------------------------
    def _advt_statement(self, pp, x):
        p = self.p
        k, l, mu = p.k, p.l, p.mu
        q = p.q
        pos, neg = self._abar(pp)
        Abar = pp.pm.Abar
        oY, oE, oe = 4 * mu, 4 * mu + k * mu, 4 * mu + k * mu + l * mu
        rows, cols = 2 * k + l * mu + mu, oe + mu
        A = polymat_t(self.R, rows, cols)
        t = polyvec_t(self.R, rows)
        for base_row, off, s in ((0, 0, x.stmt), (k, 2 * mu, x.stmt_p)):
            for i in range(k):
                for j in range(l):
                    A.set_elem(pos[i][j], base_row + i, off + j)
                    A.set_elem(neg[i][j], base_row + i, off + mu + j)
                A.set_elem(self._one, base_row + i, off + l + i)
                A.set_elem(self._mone, base_row + i, off + mu + l + i)
                t.set_elem(self._poly(-s[i]), base_row + i)
        for j in range(mu):
            for i in range(l):
                r_ = 2 * k + j * l + i
                for ip in range(k):                    # (A-bar^T)_{i,ip} = A-bar_{ip,i}
                    A.set_elem(pos[ip][i], r_, oY + j * k + ip)
                A.set_elem(self._one, r_, oE + j * l + i)
                t.set_elem(self._poly(-x.ct.C1[j, i]), r_)
        b = np.mod(x.pk_B + x.pk_S, q)
        bpolys = [self._poly(b[i]) for i in range(k)]
        for j in range(mu):
            r_ = 2 * k + l * mu + j
            for i in range(k):
                A.set_elem(bpolys[i], r_, oY + j * k + i)
            A.set_elem(self._one, r_, oe + j)
            A.set_elem(self._delta, r_, j)
            A.set_elem(self._mdelta, r_, mu + j)
            t.set_elem(self._poly(-x.ct.c2[j]), r_)
        return A, t

    def prove_advt(self, crs, pp, x, w) -> bytes:
        if not self.real_advt:
            return self._ref.prove_advt(crs, pp, x, w)
        from nizk import check_advt
        if not check_advt(pp, x, w):
            raise ValueError("R_advt not satisfied")
        p = self.p
        A, t = self._advt_statement(pp, x)
        wb1, wb2 = self._bits(w.wit)
        pb1, pb2 = self._bits(w.wit_p)
        r = w.rand
        blocks = (list(wb1) + list(wb2) + list(pb1) + list(pb2)
                  + [r.Y[j, i] for j in range(p.mu) for i in range(p.k)]
                  + [r.E1[j, i] for j in range(p.mu) for i in range(p.l)]
                  + [r.e2[j] for j in range(p.mu)])
        prover = lin_prover_state_t(crs, self.params_advt)
        prover.set_statement(A, t)
        prover.set_witness(self._witness(blocks))
        proof = prover.prove()
        return bytes(proof[0] if isinstance(proof, tuple) else proof)

    def verify_advt(self, crs, pp, x, pi) -> bool:
        if not self.real_advt:
            return self._ref.verify_advt(crs, pp, x, pi)
        A, t = self._advt_statement(pp, x)
        verifier = lin_verifier_state_t(crs, self.params_advt)
        verifier.set_statement(A, t)
        try:
            verifier.verify(pi)
            return True
        except VerificationError:
            return False
