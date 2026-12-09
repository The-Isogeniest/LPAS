"""
Correctness and robustness tests (plain Python, no test framework needed).

    python3 tests.py                 # all profiles, NIZK back end 'auto'
    python3 tests.py single          # one profile
    LPAS_NIZK=reference python3 tests.py

Covers: ring arithmetic, encodings, Pi, the adaptor signature (incl. Ext),
TDPKE correctness, the full PAS / TPAS flow, and negative cases (wrong
message / statement, tampered request, advertisement or pre-signature,
wrong witnesses, reused session identifiers).
"""
from __future__ import annotations

import copy
import os
import sys
import time

import numpy as np

import adaptor as AS
import signature as SIG
import tdpke as TD
import threshold as TH
from common import Sampler, public_matrix
from encoding import decode_challenge, encode_challenge
from hashing import challenge
from lpas import LPAS
from params import PROFILES
from relation import gen_R, in_R
from ring import Ring

FAILS = []


def check(cond, label):
    print(("  ok    " if cond else "  FAIL  ") + label)
    if not cond:
        FAILS.append(label)


def schoolbook(a, b, q, n):
    c = np.convolve(np.asarray(a, dtype=object), np.asarray(b, dtype=object))
    r = c[:n].copy()
    r[:n - 1] -= c[n:]
    return np.array([int(x) % q for x in r], dtype=np.int64)


def test_ring(p, S):
    R = Ring(p.n, p.q)
    a = S.uniform_mod(p.q, p.n)
    b = S.gaussian(2.0 ** 20, p.n)
    check(np.array_equal(R.mul(a, b), schoolbook(a, b, p.q, p.n)), "ring product = schoolbook")
    c = challenge(b"t", p.n, p.omega)
    check(np.array_equal(decode_challenge(encode_challenge(c, p.omega), p.n, p.omega), c),
          "challenge encoding round trip")


def test_primitives(p, S):
    if p.scheme == "traccoon":
        return                               # TRaccoon is threshold-only (see test_flow)
    vk, sk = SIG.keygen(p, S)
    sig = SIG.sign(p, vk, sk, b"m", S)
    check(SIG.verify(p, vk, b"m", sig), "Pi.Verify accepts")
    check(not SIG.verify(p, vk, b"m2", sig), "Pi.Verify rejects other message")
    check(SIG.verify(p, vk, b"m", SIG.Signature.from_bytes(p, sig.to_bytes(p))), "signature encoding")
    pm = public_matrix(p, vk.seed)
    stmt, wit = gen_R(pm, S)
    check(in_R(pm, stmt, wit), "Gen_R output in R")
    bad = wit.copy(); bad[0, 0] = 2
    check(not in_R(pm, stmt, bad), "non-ternary witness rejected")
    pre = AS.presign(p, vk, sk, b"m", stmt, S)
    check(AS.preverify(p, vk, b"m", stmt, pre), "PreVerify accepts")
    stmt2, wit2 = gen_R(pm, S)
    check(not AS.preverify(p, vk, b"m", stmt2, pre), "PreVerify rejects other statement")
    sig = AS.adapt(p, vk, pre, wit)
    check(SIG.verify(p, vk, b"m", sig), "adapted signature verifies")
    check(np.array_equal(AS.ext(p, vk, pre, sig, stmt), wit), "Ext recovers the witness")
    check(not SIG.verify(p, vk, b"m", AS.adapt(p, vk, pre, wit2)), "adapting with a wrong witness fails")
    pp = TD.setup(p, vk.seed)
    pk1, sk1 = TD.local_keygen(pp, S)
    pk = TD.key_aggr(pp, pk1, stmt)
    m = S.ternary(p.mu, p.n)
    ok = True
    for _ in range(5):
        ct = TD.enc(pp, pk, m, S)
        d = TD.dec_aggr(pp, pk, ct, TD.part_dec(pp, pk, sk1, ct), TD.part_dec(pp, pk, wit, ct))
        ok &= np.array_equal(d, m)
    check(ok, "TDPKE decrypts with sk_B and wit' (5 ciphertexts)")
    d1 = TD.dec_aggr(pp, pk, ct, TD.part_dec(pp, pk, sk1, ct), np.zeros(p.n, dtype=np.int64)[None])
    check(not np.array_equal(d1, m), "one share alone does not decrypt")


def test_flow(p, backend):
    L = LPAS(p, nizk=backend, seed=1234)
    print(f"  NIZK back end: {L.nizk.name}")
    if p.is_threshold:
        N, t = (8, 5) if p.scheme == "pinoniot" else (6, 4)
        pp, states = L.setup(N, t)
    else:
        pp, sk = L.setup()
    stmt, wit = L.gen_statement(pp)
    req, st_B = L.req_gen(pp, stmt)
    check(L.req_verify(pp, req, stmt), "ReqVerify accepts")
    stmt_o, _ = L.gen_statement(pp)
    check(not L.req_verify(pp, req, stmt_o), "ReqVerify rejects another statement")
    bad_req = copy.deepcopy(req); bad_req.pk_B[0, 0] = (bad_req.pk_B[0, 0] + 1) % p.q
    check(not L.req_verify(pp, bad_req, stmt), "ReqVerify rejects a modified pk_B")
    try:
        L.ad_gen(pp, req, L.gen_statement(pp)[1]); ok = False
    except ValueError:
        ok = True
    check(ok, "AdGen refuses a witness for another statement")
    advt, st_advt = L.ad_gen(pp, req, wit)
    check(L.ad_verify(pp, req, advt), "AdVerify accepts")
    bad = copy.deepcopy(advt); bad.ct.c2[0, 0] = (bad.ct.c2[0, 0] + 1) % p.q
    check(not L.ad_verify(pp, req, bad), "AdVerify rejects a modified ciphertext")
    bad = copy.deepcopy(advt); bad.stmt_p[0, 0] = (bad.stmt_p[0, 0] + 1) % p.q
    check(not L.ad_verify(pp, req, bad), "AdVerify rejects a modified stmt'")
    msg = b"pay"
    if p.is_threshold:
        act = tuple(range(2, t + 2))
        pre, info = L.proxy_threshold_sign(pp, states, act, msg, req, advt)
        check(pre is not None, f"distributed pre-signing with act={act} ({info['attempts']} executions)")
        # reuse of a session identifier must be refused
        sid = b"fixed-session-id"
        L.share_proxy_sign(1, pp, states[act[0]], sid, act, msg, req, advt)
        try:
            L.share_proxy_sign(1, pp, states[act[0]], sid, act, msg, req, advt); ok = False
        except TH.ConsistencyError:
            ok = True
        check(ok, "ConsistCheck_1 refuses a reused sid")
        try:
            L.share_proxy_sign(1, pp, states[1], b"x", tuple(range(1, t)), msg, req, advt); ok = False
        except ValueError:
            ok = True
        check(ok, "active set smaller than t refused")
    else:
        pre = L.proxy_sign(pp, sk, msg, req, advt)
    check(L.proxy_pre_verify(pp, msg, req, advt, pre), "ProxyPreVerify accepts")
    check(not L.proxy_pre_verify(pp, b"other", req, advt, pre, skip_adverify=True),
          "ProxyPreVerify rejects another message")
    sig = L.adapt(pp, msg, req, advt, pre, wit, st_advt)
    check(L.verify(pp, msg, sig), "final signature verifies under vk")
    wit_p = L.proxy_ext(pp, sig, pre, advt)
    check(wit_p is not None and np.array_equal(wit_p, st_advt), "ProxyExt recovers wit'")
    rec = L.req_ext(pp, wit_p, st_B, stmt, advt)
    check(rec is not None and np.array_equal(rec, wit), "ReqExt recovers wit")
    wrong = wit_p.copy(); wrong[0, 0] = -wrong[0, 0] if wrong[0, 0] else 1
    check(L.req_ext(pp, wrong, st_B, stmt, advt) is None, "ReqExt rejects a wrong wit'")


def main():
    names = sys.argv[1:] or list(PROFILES)
    backend = os.environ.get("LPAS_NIZK", "auto")
    for name in names:
        p = PROFILES[name]
        print(f"\n[{name}]")
        S = Sampler(99)
        t0 = time.perf_counter()
        test_ring(p, S)
        test_primitives(p, S)
        test_flow(p, backend)
        print(f"  ({time.perf_counter() - t0:.1f} s)")
    print("\nALL TESTS PASSED" if not FAILS else f"\n{len(FAILS)} FAILURE(S): {FAILS}")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
