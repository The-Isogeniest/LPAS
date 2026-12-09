"""
LPAS: the generic proxy adaptor signature PAS_{Pi,R} and its threshold
counterpart TPAS_{Pi.TS,R} (Fig. 1), instantiated over lattices (Section 6,
parameters of Section 7):

    Setup        crs <- NIZK.Setup, (vk, sk) <- Pi.KeyGen  [or Pi.TS.KeyGen(N, t)],
                 pp_E <- TDPKE.Setup(seed of vk)  (q_E = q, A_E = A-bar)
    ReqGen       (pk_B, sk_B) <- TDPKE.LocalKeyGen, pi_req, req = (stmt, pk_B, pi_req)
    ReqVerify    NIZK.Verify(pi_req) and the statement matches
    AdGen        check (stmt, wit) in R, (stmt', wit') <- Gen_R, pk_S = LocalPk(wit') (= stmt'),
                 pk = pk_B + pk_S, ct = Enc(pk, wit), pi_advt, advt = (stmt', ct, pi_advt)
    AdVerify     NIZK.Verify(pi_advt) on (stmt, stmt', pk_B, pk_S, ct)
    ProxySign    AdVerify, then AS.PreSign(vk, sk, msg, stmt')
      [threshold: ShareProxySign_j for j = 1,2,3 and ProxySignCombine around TAS]
    ProxyPreVerify  AdVerify and AS.PreVerify(vk, msg, stmt', pre)
    Adapt        (seller) check both relations, sigma = AS.Adapt(vk, pre, wit')
    ProxyExt     wit' = AS.Ext(vk, pre, sigma, stmt')
    ReqExt       (buyer) check wit', pk = pk_B + pk_S, delta = PartDec(sk_B), delta' = PartDec(wit'),
                 wit = DecAggr(ct, delta, delta'), check (stmt, wit) in R

In the concrete instantiation pk_S = A-bar wit'_1 + wit'_2 = stmt', so the
advertisement is transmitted as (stmt', ct, pi_advt) (Section 7).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

import numpy as np

import adaptor as AS
import signature as SIG
import tdpke as TD
import threshold as TH
from common import Sampler, public_matrix
from encoding import encode_rq_vec
from hashing import h256
from nizk import AdvtStatement, AdvtWitness, get_nizk
from params import Params, get_params
from relation import gen_R, in_R


# ----------------------------------------------------------------------
# protocol objects
# ----------------------------------------------------------------------
@dataclass
class PublicParams:
    crs: bytes
    vk: SIG.VerificationKey
    ppE: TD.PPE
    N: int = 1
    t: int = 1


@dataclass
class Request:
    stmt: np.ndarray
    pk_B: np.ndarray
    pi_req: bytes

    def to_bytes(self, p: Params) -> bytes:
        return encode_rq_vec(p, self.stmt) + encode_rq_vec(p, self.pk_B) + self.pi_req


@dataclass
class Advertisement:
    stmt_p: np.ndarray          # stmt'
    ct: TD.Ciphertext
    pi_advt: bytes

    @property
    def pk_S(self) -> np.ndarray:
        """pk_S = LocalPk(pp_E, wit') = stmt' (q_E = q, A_E = A-bar); not transmitted."""
        return self.stmt_p

    def to_bytes(self, p: Params) -> bytes:
        return encode_rq_vec(p, self.stmt_p) + self.ct.to_bytes(p) + self.pi_advt


class LPAS:
    """Single-proxy LPAS and threshold TLPAS (TRaccoon / Pino-Niot)."""

    def __init__(self, params: Optional[Params] = None, nizk: str = "auto",
                 seed: Optional[int] = None, recover_rule: str = "balanced",
                 per_party_adverify: bool = False):
        self.p = params or get_params()
        self.S = Sampler(seed)
        self.nizk = get_nizk(self.p, nizk)
        self.recover_rule = recover_rule
        self._adverify_cache = {}
        # False: the simulated proxies share one AdVerify result (convenient for tests);
        # True: every proxy verifies the advertisement itself, as in a real deployment
        self.per_party_adverify = per_party_adverify

    # ------------------------------------------------------------------
    # Setup
    # ------------------------------------------------------------------
    def setup(self, N: int = 1, t: int = 1):
        """
        Single proxy: returns (pp, sk).  Threshold: returns (pp, {i: state_i}).
        """
        p = self.p
        crs = self.nizk.setup(self.S)
        if not p.is_threshold:
            vk, sk = SIG.keygen(p, self.S)
            return PublicParams(crs, vk, TD.setup(p, vk.seed)), sk
        vk, states = TH.keygen(p, N, t, self.S, recover_rule=self.recover_rule)
        return PublicParams(crs, vk, TD.setup(p, vk.seed), N, t), {s.i: s for s in states}

    def gen_statement(self, pp: PublicParams):
        """Gen_R: a fresh (stmt, wit) for the relation of this vk."""
        return gen_R(public_matrix(self.p, pp.vk.seed), self.S)

    # ------------------------------------------------------------------
    # buyer: request
    # ------------------------------------------------------------------
    def req_gen(self, pp: PublicParams, stmt: np.ndarray):
        pk_B, sk_B = TD.local_keygen(pp.ppE, self.S)
        pi_req = self.nizk.prove_req(pp.crs, pp.ppE, pk_B, sk_B)
        return Request(np.array(stmt), pk_B, pi_req), sk_B

    def req_verify(self, pp: PublicParams, req: Request, stmt: np.ndarray) -> bool:
        if not np.array_equal(np.mod(req.stmt, self.p.q), np.mod(stmt, self.p.q)):
            return False
        return self.nizk.verify_req(pp.crs, pp.ppE, req.pk_B, req.pi_req)

    # ------------------------------------------------------------------
    # seller: advertisement
    # ------------------------------------------------------------------
    def ad_gen(self, pp: PublicParams, req: Request, wit: np.ndarray):
        p, ppE = self.p, pp.ppE
        pm = ppE.pm
        if not self.req_verify(pp, req, req.stmt):
            raise ValueError("ReqVerify failed")
        if not in_R(pm, req.stmt, wit):
            raise ValueError("(stmt, wit) not in R")
        stmt_p, wit_p = gen_R(pm, self.S)
        pk_S = TD.local_pk(ppE, wit_p)
        assert np.array_equal(pk_S, stmt_p)          # q_E = q, A_E = A-bar
        pk = TD.key_aggr(ppE, req.pk_B, pk_S)
        ct, rand = TD.enc(ppE, pk, wit, self.S, return_randomness=True)
        x = AdvtStatement(req.stmt, stmt_p, req.pk_B, pk_S, ct)
        pi = self.nizk.prove_advt(pp.crs, ppE, x, AdvtWitness(wit, wit_p, rand))
        return Advertisement(stmt_p, ct, pi), wit_p

    def ad_verify(self, pp: PublicParams, req: Request, advt: Advertisement) -> bool:
        x = AdvtStatement(req.stmt, advt.stmt_p, req.pk_B, advt.pk_S, advt.ct)
        return self.nizk.verify_advt(pp.crs, pp.ppE, x, advt.pi_advt)

    def _ad_verify_cached(self, pp, req, advt, party: int = 0) -> bool:
        """AdVerify once per (req, advt) -- and per proxy if per_party_adverify is set."""
        tag = party.to_bytes(4, "little") if self.per_party_adverify else b""
        key = h256(b"LPAS/advt-cache", req.to_bytes(self.p), advt.to_bytes(self.p), tag)
        if key not in self._adverify_cache:
            self._adverify_cache[key] = self.ad_verify(pp, req, advt)
        return self._adverify_cache[key]

    # ------------------------------------------------------------------
    # proxy: single
    # ------------------------------------------------------------------
    def proxy_sign(self, pp: PublicParams, sk, msg: bytes, req: Request, advt: Advertisement,
                   stats: Optional[dict] = None, skip_adverify: bool = False):
        if not skip_adverify and not self.ad_verify(pp, req, advt):
            raise ValueError("AdVerify failed")
        return AS.presign(self.p, pp.vk, sk, msg, advt.stmt_p, self.S, stats)

    # ------------------------------------------------------------------
    # proxies: threshold (Fig. 1, dashed boxes)
    # ------------------------------------------------------------------
    def _tas_sid(self, sid: bytes, req: Request, advt: Advertisement) -> bytes:
        """TAS session identifier binding the PAS session to (req, advt)."""
        return h256(b"LPAS/TPAS-sid", sid, req.to_bytes(self.p), advt.to_bytes(self.p))

    def share_proxy_sign(self, j: int, pp: PublicParams, state: TH.PartyState, sid: bytes, act,
                         msg: bytes, req: Request, advt: Advertisement, prev=None):
        """ShareProxySign_j for j in {1,2,3}; prev = contributions of round j-1."""
        act = tuple(sorted(act))
        if state.i not in act or not set(act) <= set(range(1, pp.N + 1)) or len(act) < pp.t:
            raise ValueError("invalid active set")
        if not self._ad_verify_cached(pp, req, advt, state.i):
            raise ValueError("AdVerify failed")
        tsid = self._tas_sid(sid, req, advt)
        f = {1: TH.share_presign1, 2: TH.share_presign2, 3: TH.share_presign3}[j]
        args = (self.p, state, tsid, act, msg, advt.stmt_p)
        return f(*args, self.S) if j == 1 else f(*args, prev, self.S)

    def proxy_sign_combine(self, pp: PublicParams, sid: bytes, act, msg: bytes, req: Request,
                           advt: Advertisement, contribs):
        c1, c2, c3 = contribs
        return TH.presign_combine(self.p, pp.vk, act, msg, advt.stmt_p, c1, c2, c3)

    def proxy_threshold_sign(self, pp: PublicParams, states: dict, act, msg: bytes,
                             req: Request, advt: Advertisement, timings: Optional[dict] = None,
                             max_attempts: int = 1000):
        """
        Run ShareProxySign_{1,2,3} for all active proxies and ProxySignCombine.
        Pino-Niot executions that abort in rejection sampling are restarted
        with a new session identifier.  Returns (pre-signature, info).
        """
        act = tuple(sorted(act))
        tm = timings if timings is not None else {}
        info = {"attempts": 0, "aborted_parties": 0}
        base = self.S.randbytes(16)
        for attempt in range(1, max_attempts + 1):
            sid = h256(b"LPAS/PAS-sid", base, attempt.to_bytes(4, "little"))
            t0 = time.perf_counter()
            c1 = {i: self.share_proxy_sign(1, pp, states[i], sid, act, msg, req, advt) for i in act}
            t1 = time.perf_counter()
            c2 = {i: self.share_proxy_sign(2, pp, states[i], sid, act, msg, req, advt, c1) for i in act}
            t2 = time.perf_counter()
            c3 = {i: self.share_proxy_sign(3, pp, states[i], sid, act, msg, req, advt, c2) for i in act}
            t3 = time.perf_counter()
            pre = self.proxy_sign_combine(pp, sid, act, msg, req, advt, (c1, c2, c3))
            t4 = time.perf_counter()
            for key, dt in (("round1", t1 - t0), ("round2", t2 - t1), ("round3", t3 - t2),
                            ("combine", t4 - t3)):
                tm[key] = tm.get(key, 0.0) + dt
            info["attempts"] = attempt
            info["aborted_parties"] += sum(1 for i in act if c3[i] is None)
            if pre is not None:
                info["message_bytes"] = TH.message_sizes(self.p, c1, c2, c3)
                return pre, info
        raise RuntimeError("distributed proxy pre-signing failed too often")

    # ------------------------------------------------------------------
    # pre-verification, adaptation, extraction
    # ------------------------------------------------------------------
    def proxy_pre_verify(self, pp: PublicParams, msg: bytes, req: Request, advt: Advertisement,
                         pre: SIG.Signature, skip_adverify: bool = False) -> bool:
        if not skip_adverify and not self.ad_verify(pp, req, advt):
            return False
        return AS.preverify(self.p, pp.vk, msg, advt.stmt_p, pre)

    def adapt(self, pp: PublicParams, msg: bytes, req: Request, advt: Advertisement,
              pre: SIG.Signature, wit: np.ndarray, st_advt: np.ndarray,
              skip_checks: bool = False, skip_adverify: bool = False) -> SIG.Signature:
        """
        Adapt (Fig. 1).  Fig. 1 asserts ProxyPreVerify, which includes AdVerify;
        skip_adverify=True keeps only AS.PreVerify (the seller created advt itself).
        """
        pm = public_matrix(self.p, pp.vk.seed)
        if not skip_checks and not self.proxy_pre_verify(pp, msg, req, advt, pre,
                                                         skip_adverify=skip_adverify):
            raise ValueError("ProxyPreVerify failed")
        wit_p = st_advt
        if not (in_R(pm, req.stmt, wit) and in_R(pm, advt.stmt_p, wit_p)):
            raise ValueError("relation check failed")
        return AS.adapt(self.p, pp.vk, pre, wit_p)

    def verify(self, pp: PublicParams, msg: bytes, sig: SIG.Signature) -> bool:
        """Pi.Verify on the final (adapted) signature."""
        return SIG.verify(self.p, pp.vk, msg, sig)

    def proxy_ext(self, pp: PublicParams, sig: SIG.Signature, pre: SIG.Signature,
                  advt: Advertisement) -> Optional[np.ndarray]:
        return AS.ext(self.p, pp.vk, pre, sig, advt.stmt_p)

    def req_ext(self, pp: PublicParams, wit_p: np.ndarray, st_B: np.ndarray, stmt: np.ndarray,
                advt: Advertisement) -> Optional[np.ndarray]:
        ppE = pp.ppE
        pm = ppE.pm
        if not in_R(pm, advt.stmt_p, wit_p):
            return None
        if not np.array_equal(TD.local_pk(ppE, wit_p), advt.pk_S):
            return None
        pk_B = TD.local_pk(ppE, st_B)
        pk = TD.key_aggr(ppE, pk_B, advt.pk_S)
        delta = TD.part_dec(ppE, pk, st_B, advt.ct)
        delta_p = TD.part_dec(ppE, pk, wit_p, advt.ct)
        wit = TD.dec_aggr(ppE, pk, advt.ct, delta, delta_p)
        return wit if in_R(pm, stmt, wit) else None
