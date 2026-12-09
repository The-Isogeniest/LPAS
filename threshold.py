"""
Threshold adaptor signature TAS_{Pi.TS,R} (Section 6.3, Fig. 6) instantiated
with TRaccoon (Fig. 13) or Pino-Niot (Fig. 14).

Key generation
    TRaccoon : s <- D_{sigma_b}^{n(l+k)}, b = round(A s, nu_b), Shamir shares
               s_i = P(i) with P(0) = s, deg P = t-1, pairwise PRF seeds
               seed_{i,j}, and per-party transcript-authentication keys.
    Pino-Niot: replicated short secret sharing RSS(N, t, ternary): one
               ternary s_I per set I of size N-t+1, s = sum_I s_I, party i
               holds every s_I with i in I; b = round(A s, nu_b).

Three-round distributed pre-signing (Fig. 6)
    round 1: y_i <- D_sigma, w_i = A y_i, cmt_i = H_cmt(sid, act, msg, stmt, w_i)
             TRaccoon also sends the mask m_i = sum_j PRF(seed_{i,j}, sid)
    round 2: sigma_i = Sign_sig(sk_sig,i, sid||act||contrib_1||msg||stmt), send (w_i, sigma_i)
    round 3: check all commitments and transcript signatures,
             w = round(sum_j w_j + stmt, nu_w), c = H(vk, msg, w)
             TRaccoon : z~_i = y_i + c lambda_i s_i + m*_i,  m*_i = sum_j PRF(seed_{j,i}, sid)
             Pino-Niot: z~_i = Rej(c s_i^act, ..., M; y_i) with s_i^act = sum_{I in rec_i} s_I
    combine: TRaccoon z~ = sum_i (z~_i - m_i);  Pino-Niot z~ = sum_i z~_i (bottom if any abort)
             h = w - round(A z~ - 2^nu_b c b + stmt, nu_w),  pre = (c, z~, h)

The output is an ordinary pre-signature of Fig. 5, so PreVerify, Adapt and
Ext of adaptor.py apply unchanged.

Transcript authentication (Sign_sig / Verify_sig) uses the lattice signature
Pi of signature.py with the single-proxy parameters (any EUF-CMA scheme
works; this keeps the implementation lattice-only and dependency-free).
"""
from __future__ import annotations

import itertools
import struct
from dataclasses import dataclass, field
from typing import Optional

import numpy as np

import signature as SIG
from adaptor import finish_presignature
from common import Sampler, public_matrix, rej
from encoding import encode_rq_vec
from hashing import h256, h_cmt, prf
from params import PROFILES, SEED_BYTES, Params
from ring import round_nu

AUTH_PARAMS = PROFILES["single"]      # parameters of the transcript-authentication signature


# ----------------------------------------------------------------------
# state
# ----------------------------------------------------------------------
@dataclass
class PartySecret:
    """sk_i of Fig. 13 / Fig. 14."""
    i: int
    share: object                      # TRaccoon: array (l+k, n) in [0,q); Pino-Niot: {I: s_I}
    vk_sig: dict                       # j -> verification key of the auth signature
    sk_sig: np.ndarray                 # own auth signing key
    seeds_out: dict = field(default_factory=dict)   # TRaccoon: j -> seed_{i,j}
    seeds_in: dict = field(default_factory=dict)    # TRaccoon: j -> seed_{j,i}


@dataclass
class Session:
    sid: bytes
    act: tuple
    msg: bytes
    stmt: np.ndarray
    round: int
    internal: dict
    contrib1: Optional[dict] = None


@dataclass
class PartyState:
    """state_i = (N, t, i, sk_i, vk, presignsessions) of Section 6.3."""
    scheme: str
    N: int
    t: int
    i: int
    sk: PartySecret
    vk: SIG.VerificationKey
    sessions: dict = field(default_factory=dict)
    recover_rule: str = "balanced"


class ConsistencyError(Exception):
    pass


# ----------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------
def _act_bytes(act) -> bytes:
    return b"".join(struct.pack("<I", a) for a in sorted(act))


def _stmt_bytes(p: Params, stmt) -> bytes:
    return encode_rq_vec(p, stmt)


def _w_bytes(p: Params, w) -> bytes:
    return encode_rq_vec(p, w)


def contrib1_bytes(p: Params, contrib1: dict) -> bytes:
    out = bytearray()
    for j in sorted(contrib1):
        c = contrib1[j]
        out += struct.pack("<I", j)
        if isinstance(c, tuple):        # TRaccoon (cmt_j, m_j)
            out += c[0] + encode_rq_vec(p, c[1])
        else:                           # Pino-Niot cmt_j
            out += c
    return bytes(out)


def _auth_message(p: Params, sid, act, contrib1, msg, stmt) -> bytes:
    return h256(b"LPAS/TAS-auth", sid, _act_bytes(act), contrib1_bytes(p, contrib1), msg,
                _stmt_bytes(p, stmt))


def lagrange(act, i: int, q: int) -> int:
    """lambda_i^act = prod_{j in act, j != i} j / (j - i) mod q."""
    num, den = 1, 1
    for j in act:
        if j != i:
            num = num * j % q
            den = den * (j - i) % q
    return num * pow(den, -1, q) % q


def rss_sets(N: int, t: int):
    """All I subset of [N] (1-based) with |I| = N - t + 1, in lexicographic order."""
    return list(itertools.combinations(range(1, N + 1), N - t + 1))


def recover(N: int, t: int, act, rule: str = "balanced") -> dict:
    """
    Recover(act) of Fig. 14: assign every set I to one active party in I.

    rule='max'      : i := max(I cap act), exactly as written in Fig. 14.
    rule='balanced' : the active party of I with the fewest sets so far
                      (ties -> smallest index).  Any assignment with
                      i in I cap act is correct; this one minimises the
                      per-party share norm entering rejection sampling.
    """
    act = sorted(act)
    if len(act) < t:
        raise ValueError("|act| < t")
    rec = {i: [] for i in act}
    for I in rss_sets(N, t):
        cand = [i for i in I if i in rec]
        if rule == "max":
            i = max(cand)
        else:
            i = min(cand, key=lambda j: (len(rec[j]), j))
        rec[i].append(I)
    return rec


# ----------------------------------------------------------------------
# key generation
# ----------------------------------------------------------------------
def _auth_keys(N: int, S: Sampler):
    vks, sks = {}, {}
    for j in range(1, N + 1):
        vks[j], sks[j] = SIG.keygen(AUTH_PARAMS, S)
    return vks, sks


def keygen_traccoon(p: Params, N: int, t: int, S: Sampler, **kw):
    """TRaccoon key generation (Fig. 13)."""
    assert p.scheme == "traccoon" and 1 <= t <= N <= p.N_max
    q = p.q
    seed = S.randbytes(SEED_BYTES)
    pm = public_matrix(p, seed)
    s = S.gaussian(p.sigma_b, p.l + p.k, p.n)
    b = round_nu(pm.A_mul(s), p.nu_b, q)
    vk = SIG.VerificationKey(seed, b)
    # Shamir polynomial P(X) in R_q^{l+k}[X] with P(0) = s, deg P = t-1
    coeffs = [np.mod(s, q)] + [S.uniform_mod(q, p.l + p.k, p.n) for _ in range(t - 1)]
    vks, sks = _auth_keys(N, S)
    seeds = {(i, j): S.randbytes(SEED_BYTES) for i in range(1, N + 1) for j in range(1, N + 1)}
    states = []
    for i in range(1, N + 1):
        acc = np.zeros((p.l + p.k, p.n), dtype=np.uint64)
        for a in reversed(coeffs):                      # Horner, q * N < 2^64
            acc = (acc * np.uint64(i)) % np.uint64(q)
            acc = (acc + a.astype(np.uint64)) % np.uint64(q)
        share = acc.astype(np.int64)
        sk_i = PartySecret(i, share, vks, sks[i],
                           {j: seeds[(i, j)] for j in range(1, N + 1)},
                           {j: seeds[(j, i)] for j in range(1, N + 1)})
        states.append(PartyState("traccoon", N, t, i, sk_i, vk, **kw))
    return vk, states


def keygen_pinoniot(p: Params, N: int, t: int, S: Sampler, **kw):
    """Pino-Niot key generation with replicated short secret sharing (Fig. 14)."""
    assert p.scheme == "pinoniot" and 1 <= t <= N <= p.N_max
    seed = S.randbytes(SEED_BYTES)
    pm = public_matrix(p, seed)
    shares = {i: {} for i in range(1, N + 1)}
    s = np.zeros((p.l + p.k, p.n), dtype=np.int64)
    for I in rss_sets(N, t):
        s_I = S.ternary(p.l + p.k, p.n)
        s += s_I
        for i in I:
            shares[i][I] = s_I
    b = round_nu(pm.A_mul(s), p.nu_b, p.q)
    vk = SIG.VerificationKey(seed, b)
    vks, sks = _auth_keys(N, S)
    states = [PartyState("pinoniot", N, t, i, PartySecret(i, shares[i], vks, sks[i]), vk, **kw)
              for i in range(1, N + 1)]
    return vk, states


def keygen(p: Params, N: int, t: int, S: Sampler, **kw):
    if p.scheme == "traccoon":
        return keygen_traccoon(p, N, t, S, **kw)
    if p.scheme == "pinoniot":
        return keygen_pinoniot(p, N, t, S, **kw)
    raise ValueError("not a threshold profile")


# ----------------------------------------------------------------------
# ConsistCheck_r
# ----------------------------------------------------------------------
def consist_check(st: PartyState, r: int, sid: bytes, act, msg: bytes, stmt, contrib=None):
    act = tuple(sorted(act))
    if st.i not in act or len(act) < st.t or len(set(act)) != len(act) \
            or min(act) < 1 or max(act) > st.N:
        raise ConsistencyError("invalid active set")
    if r == 1:
        if sid in st.sessions:
            raise ConsistencyError("session identifier reused")
        return
    sess = st.sessions.get(sid)
    if sess is None or sess.round != r - 1:
        raise ConsistencyError("unknown session or wrong round")
    if sess.act != act or sess.msg != msg or not np.array_equal(sess.stmt, stmt):
        raise ConsistencyError("session data mismatch")
    if contrib is None or set(contrib) != set(act):
        raise ConsistencyError("missing contributions")
    if r == 2:
        own = contrib[st.i]
        cmt = own[0] if isinstance(own, tuple) else own
        if cmt != sess.internal["cmt"]:
            raise ConsistencyError("own round-1 message altered")
    if r == 3:
        if not np.array_equal(contrib[st.i][0], sess.internal["w"]):
            raise ConsistencyError("own round-2 message altered")


# ----------------------------------------------------------------------
# SharePreSign_1,2,3 and PreSignCombine (Fig. 6)
# ----------------------------------------------------------------------
def _sigma(p: Params, act) -> float:
    return p.sigma_w_tilde if p.scheme == "traccoon" else p.pn_sigma(len(act))


def share_presign1(p: Params, st: PartyState, sid: bytes, act, msg: bytes, stmt, S: Sampler):
    consist_check(st, 1, sid, act, msg, stmt)
    act = tuple(sorted(act))
    pm = public_matrix(p, st.vk.seed)
    y = S.gaussian(_sigma(p, act), p.l + p.k, p.n)
    w = pm.A_mul(y)
    cmt = h_cmt(sid, act, msg, _stmt_bytes(p, stmt), _w_bytes(p, w))
    internal = {"y": y, "w": w, "cmt": cmt}
    if p.scheme == "traccoon":
        m = np.zeros((p.l + p.k, p.n), dtype=np.int64)
        for j in act:
            m = np.mod(m + prf(st.sk.seeds_out[j], sid, p.l + p.k, p.n, p.q), p.q)
        internal["m"] = m
        out = (cmt, m)
    else:
        out = cmt
    st.sessions[sid] = Session(sid, act, msg, np.array(stmt), 1, internal)
    return out


def share_presign2(p: Params, st: PartyState, sid: bytes, act, msg: bytes, stmt, contrib1: dict,
                   S: Sampler):
    consist_check(st, 2, sid, act, msg, stmt, contrib1)
    sess = st.sessions[sid]
    sig = SIG.sign(AUTH_PARAMS, st.sk.vk_sig[st.i], st.sk.sk_sig,
                   _auth_message(p, sid, sess.act, contrib1, msg, stmt), S)
    sess.round, sess.contrib1 = 2, contrib1
    return (sess.internal["w"], sig)


def share_presign3(p: Params, st: PartyState, sid: bytes, act, msg: bytes, stmt, contrib2: dict,
                   S: Sampler):
    """Returns z~_i, or None if a Pino-Niot party aborts in rejection sampling."""
    consist_check(st, 3, sid, act, msg, stmt, contrib2)
    sess = st.sessions[sid]
    act, contrib1 = sess.act, sess.contrib1
    auth_msg = _auth_message(p, sid, act, contrib1, msg, stmt)
    stmt_b = _stmt_bytes(p, stmt)
    for j in act:
        w_j, sig_j = contrib2[j]
        c1 = contrib1[j]
        cmt_j = c1[0] if isinstance(c1, tuple) else c1
        if cmt_j != h_cmt(sid, act, msg, stmt_b, _w_bytes(p, w_j)):
            raise ConsistencyError(f"commitment of party {j} does not open")
        if not SIG.verify(AUTH_PARAMS, st.sk.vk_sig[j], auth_msg, sig_j):
            raise ConsistencyError(f"transcript signature of party {j} invalid")
    pm = public_matrix(p, st.vk.seed)
    wsum = np.mod(sum(contrib2[j][0] for j in act), p.q)
    w = round_nu(np.mod(wsum + stmt, p.q), p.nu_w, p.q)
    c = SIG.hash_challenge(p, st.vk, msg, w)
    y = sess.internal["y"]
    sess.round = 3
    if p.scheme == "traccoon":
        q = p.q
        m_star = np.zeros((p.l + p.k, p.n), dtype=np.int64)
        for j in act:
            m_star = np.mod(m_star + prf(st.sk.seeds_in[j], sid, p.l + p.k, p.n, q), q)
        lam = lagrange(act, st.i, q)
        lam_s = ((st.sk.share.astype(object) * lam) % q).astype(np.int64)
        return np.mod(y + pm.ring.sparse_mul(c, lam_s, modq=True) + m_star, q)
    # Pino-Niot
    rec = recover(st.N, st.t, act, st.recover_rule)
    s_act = np.zeros((p.l + p.k, p.n), dtype=np.int64)
    for I in rec[st.i]:
        s_act += st.sk.share[I]
    sess.internal["n_sets"] = len(rec[st.i])
    return rej(S, pm.ring.sparse_mul(c, s_act, modq=False), y, _sigma(p, act), p.pn_M(len(act)))


def presign_combine(p: Params, vk: SIG.VerificationKey, act, msg: bytes, stmt,
                    contrib1: dict, contrib2: dict, contrib3: dict) -> Optional[SIG.Signature]:
    act = tuple(sorted(act))
    pm = public_matrix(p, vk.seed)
    if p.scheme == "traccoon":
        z = np.zeros((p.l + p.k, p.n), dtype=np.int64)
        for i in act:
            z = np.mod(z + contrib3[i] - contrib1[i][1], p.q)
        z_tilde = pm.ring.center(z)
    else:
        if any(contrib3[i] is None for i in act):
            return None
        z_tilde = sum(contrib3[i] for i in act)
    wsum = np.mod(sum(contrib2[i][0] for i in act), p.q)
    w = round_nu(np.mod(wsum + stmt, p.q), p.nu_w, p.q)
    return finish_presignature(p, vk, msg, stmt, w, z_tilde)


# ----------------------------------------------------------------------
# message sizes (for communication accounting)
# ----------------------------------------------------------------------
def message_sizes(p: Params, contrib1, contrib2, contrib3) -> dict:
    """Bytes sent by one party in each round (broadcast messages)."""
    q_bits = (p.q - 1).bit_length()
    rq = (p.k * p.n * q_bits + 7) // 8
    r1 = 32 + ((p.l + p.k) * p.n * q_bits + 7) // 8 if p.scheme == "traccoon" else 32
    r2 = rq + len(next(iter(contrib2.values()))[1].to_bytes(AUTH_PARAMS))
    if p.scheme == "traccoon":
        r3 = ((p.l + p.k) * p.n * q_bits + 7) // 8
    else:
        r3 = ((p.l + p.k) * p.n * p.resp_bits + 7) // 8
    return {"round1": r1, "round2": r2, "round3": r3}


def run_presign(p: Params, vk, states: dict, act, msg: bytes, stmt, S: Sampler,
                sid: Optional[bytes] = None, max_attempts: int = 1000, timings: Optional[dict] = None):
    """
    Drive the three rounds for the parties in `act` (states: i -> PartyState)
    and combine.  Pino-Niot executions that abort are restarted with a fresh
    session identifier.  Returns (pre-signature, info).
    """
    import time
    act = tuple(sorted(act))
    base_sid = sid or S.randbytes(16)
    info = {"attempts": 0, "aborted_parties": 0}
    tm = timings if timings is not None else {}
    for attempt in range(1, max_attempts + 1):
        sid_a = h256(b"LPAS/TAS-sid", base_sid, attempt.to_bytes(4, "little"))
        t0 = time.perf_counter()
        c1 = {i: share_presign1(p, states[i], sid_a, act, msg, stmt, S) for i in act}
        t1 = time.perf_counter()
        c2 = {i: share_presign2(p, states[i], sid_a, act, msg, stmt, c1, S) for i in act}
        t2 = time.perf_counter()
        c3 = {i: share_presign3(p, states[i], sid_a, act, msg, stmt, c2, S) for i in act}
        t3 = time.perf_counter()
        pre = presign_combine(p, vk, act, msg, stmt, c1, c2, c3)
        t4 = time.perf_counter()
        for key, dt in (("round1", t1 - t0), ("round2", t2 - t1), ("round3", t3 - t2),
                        ("combine", t4 - t3)):
            tm[key] = tm.get(key, 0.0) + dt
        info["attempts"] = attempt
        info["aborted_parties"] += sum(1 for i in act if c3[i] is None)
        if p.scheme == "pinoniot":
            info["sets_per_party"] = {i: states[i].sessions[sid_a].internal.get("n_sets") for i in act}
        if pre is not None:
            info["message_bytes"] = message_sizes(p, c1, c2, c3)
            return pre, info
    raise RuntimeError("distributed pre-signing failed too often")
