"""
End-to-end walk-through of LPAS / TLPAS (Fig. 1 of the paper).

    python3 demo.py                         # single-proxy LPAS
    python3 demo.py --profile pinoniot --N 8 --t 5
    python3 demo.py --profile traccoon --N 7 --t 4
    python3 demo.py --nizk reference        # force the NIZK stand-in

    python3 demo.py --show                  # also print the contents of every object
    python3 demo.py --show --dump results/demo_objects
                                            # ... and write every object in full to files
    python3 demo.py --full                  # print every object in full hex (very long)

Roles: a buyer wants a witness `wit` for a public statement `stmt`; a seller
knows it; one proxy (or t of N proxies) holds the signing key of a payment
key vk.  The exchange is fair: the payment signature can only be completed
by revealing wit', which lets the buyer decrypt wit.

--show prints, for each object, its size, a SHA3-256 fingerprint, the first
and last bytes of its wire encoding and its first coefficients (challenge
positions, response, hint, ciphertext, witnesses).  --dump DIR writes each
encoding to DIR/<name>.bin and DIR/<name>.hex plus DIR/manifest.txt.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import time

import numpy as np

from encoding import encode_rq_vec, kib
from lpas import LPAS
from params import get_params

SHOW = FULL = False
DUMP = None
MANIFEST = []


def hexs(b: bytes, k: int = 12) -> str:
    return b[:k].hex() + "..."


def step(title: str):
    print(f"\n-- {title}")


def coeffs(v, k: int = 8) -> str:
    """First k coefficients of the first ring element of v, as integers."""
    a = np.asarray(v)
    while a.ndim > 1:
        a = a[0]
    return "[" + ", ".join(str(int(x)) for x in a[:k]) + ", ...]"


def show_bytes(name: str, data: bytes, note: str = ""):
    """Print size, fingerprint, head/tail (or everything) and optionally dump to a file."""
    fp = hashlib.sha3_256(data).hexdigest()[:16]
    MANIFEST.append((name, len(data), fp, note))
    if DUMP:
        with open(os.path.join(DUMP, f"{name}.bin"), "wb") as f:
            f.write(data)
        with open(os.path.join(DUMP, f"{name}.hex"), "w") as f:
            h = data.hex()
            f.write("\n".join(h[i:i + 128] for i in range(0, len(h), 128)) + "\n")
    if FULL:
        print(f"   {name}: {len(data)} B, sha3 {fp}\n{data.hex()}")
    elif SHOW:
        tail = f" ... {data[-8:].hex()}" if len(data) > 40 else ""
        print(f"   {name:<14} {len(data):>7} B  sha3 {fp}  {data[:24].hex()}{tail}")


def show_sig(label: str, p, s):
    if not (SHOW or FULL):
        return
    pos = np.nonzero(s.c)[0]
    sgn = "".join("+" if s.c[i] > 0 else "-" for i in pos[:12])
    print(f"   {label}: c has {len(pos)} nonzero coefficients, first positions "
          f"{pos[:12].tolist()} signs {sgn}...")
    print(f"   {label}: z[0] = {coeffs(s.z)}  ||z||_2 = 2^{np.log2(np.linalg.norm(s.z.astype(float))):.2f}")
    print(f"   {label}: h has {int(np.count_nonzero(s.h))} nonzero entries in {{-1,0,1}} "
          f"out of {s.h.size}")


def main():
    global SHOW, FULL, DUMP
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", default=None)
    ap.add_argument("--nizk", default="auto", choices=["auto", "lazer", "reference"])
    ap.add_argument("--N", type=int, default=None)
    ap.add_argument("--t", type=int, default=None)
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--show", action="store_true", help="print the contents of every object")
    ap.add_argument("--full", action="store_true", help="print every object in full hex")
    ap.add_argument("--dump", default=None, metavar="DIR", help="write every object to DIR")
    a = ap.parse_args()
    SHOW, FULL, DUMP = a.show or a.full or bool(a.dump), a.full, a.dump
    if DUMP:
        os.makedirs(DUMP, exist_ok=True)

    p = get_params(a.profile)
    L = LPAS(p, nizk=a.nizk, seed=a.seed)
    print(f"LPAS demo, profile '{p.name}': n={p.n}, (k,l)=({p.k},{p.l}), q={p.q}, omega={p.omega}")
    print(f"NIZK back end: {L.nizk.name}")

    step("Setup")
    t0 = time.perf_counter()
    if p.is_threshold:
        N = a.N or (8 if p.scheme == "pinoniot" else 7)
        t = a.t or (5 if p.scheme == "pinoniot" else 4)
        pp, states = L.setup(N, t)
        print(f"   {p.scheme} key shared among N={N} proxies, threshold t={t}")
    else:
        pp, sk = L.setup()
    print(f"   vk = {hexs(pp.vk.to_bytes(p))} ({len(pp.vk.to_bytes(p))} B);"
          f" TDPKE uses A_E = A-bar, q_E = q   [{1000 * (time.perf_counter() - t0):.1f} ms]")
    if SHOW:
        print(f"   public seed = {pp.vk.seed.hex()},  b[0] = {coeffs(pp.vk.b)}  (in Z_q_b, q_b = {p.q_b})")
        show_bytes("vk", pp.vk.to_bytes(p), "seed || b")
        show_bytes("crs", pp.crs, "NIZK public seed")

    step("Buyer: statement and request (ReqGen)")
    stmt, wit = L.gen_statement(pp)          # in practice, stmt is published by someone else
    t0 = time.perf_counter()
    req, st_B = L.req_gen(pp, stmt)
    print(f"   req = (stmt, pk_B, pi_req): |pi_req| = {len(req.pi_req)} B, "
          f"|req| = {kib(len(req.to_bytes(p))):.3f} KiB   [{1000 * (time.perf_counter() - t0):.1f} ms]")
    if SHOW:
        print(f"   stmt[0] = {coeffs(stmt)}   (A wit mod q)")
        print(f"   wit[0]  = {coeffs(wit)}   (ternary, known to the seller only)")
        print(f"   pk_B[0] = {coeffs(req.pk_B)},  sk_B[0] = {coeffs(st_B)} (kept by the buyer)")
        show_bytes("stmt", encode_rq_vec(p, stmt))
        show_bytes("pk_B", encode_rq_vec(p, req.pk_B))
        show_bytes("pi_req", req.pi_req, "NIZK proof for R_req")
        show_bytes("req", req.to_bytes(p), "stmt || pk_B || pi_req")
    print(f"   ReqVerify: {L.req_verify(pp, req, stmt)}")

    step("Seller: advertisement (AdGen)")
    t0 = time.perf_counter()
    advt, st_advt = L.ad_gen(pp, req, wit)
    print(f"   advt = (stmt', ct, pi_advt): |ct| = {kib(len(advt.ct.to_bytes(p))):.3f} KiB, "
          f"|pi_advt| = {len(advt.pi_advt)} B, |advt| = {kib(len(advt.to_bytes(p))):.3f} KiB"
          f"   [{1000 * (time.perf_counter() - t0):.1f} ms]")
    print(f"   pk_S = A-bar wit'_1 + wit'_2 equals stmt' (not transmitted)")
    if SHOW:
        print(f"   stmt'[0] = {coeffs(advt.stmt_p)},  wit'[0] = {coeffs(st_advt)} (kept by the seller)")
        print(f"   ct.C1[0][0] = {coeffs(advt.ct.C1)},  ct.c2[0] = {coeffs(advt.ct.c2)}")
        show_bytes("stmt_prime", encode_rq_vec(p, advt.stmt_p))
        show_bytes("ct", advt.ct.to_bytes(p), "TDPKE encryption of wit")
        show_bytes("pi_advt", advt.pi_advt, "NIZK proof for R_advt")
        show_bytes("advt", advt.to_bytes(p), "stmt' || ct || pi_advt")
    t0 = time.perf_counter()
    print(f"   AdVerify: {L.ad_verify(pp, req, advt)}   [{1000 * (time.perf_counter() - t0):.1f} ms]")

    msg = b"pay 1 unit from vk to the seller"
    if p.is_threshold:
        act = tuple(range(1, t + 1))
        step(f"Proxies {act}: three-round distributed pre-signing (ShareProxySign_1..3, Combine)")
        t0 = time.perf_counter()
        pre, info = L.proxy_threshold_sign(pp, states, act, msg, req, advt)
        print(f"   executions: {info['attempts']} (Pino-Niot restarts on rejection), "
              f"per-party bytes per round: {info['message_bytes']}"
              f"   [{1000 * (time.perf_counter() - t0):.1f} ms incl. AdVerify]")
    else:
        step("Proxy: pre-signature on stmt' (ProxySign)")
        t0 = time.perf_counter()
        pre = L.proxy_sign(pp, sk, msg, req, advt)
        print(f"   |pre-signature| = {len(pre.to_bytes(p))} B"
              f"   [{1000 * (time.perf_counter() - t0):.1f} ms incl. AdVerify]")
    show_sig("pre-signature", p, pre)
    if SHOW:
        show_bytes("presignature", pre.to_bytes(p), "(c, z~, h)")
    print(f"   ProxyPreVerify: {L.proxy_pre_verify(pp, msg, req, advt, pre)}")

    step("Seller: adapt with wit' and publish the signature (Adapt)")
    sig = L.adapt(pp, msg, req, advt, pre, wit, st_advt)
    print(f"   Verify(vk, msg, sig) = {L.verify(pp, msg, sig)},  |sig| = {len(sig.to_bytes(p))} B")
    show_sig("signature", p, sig)
    if SHOW:
        print(f"   z - z~ (first ring element) = {coeffs(sig.z - pre.z)}  equals wit'[0] = {coeffs(st_advt)}")
        show_bytes("signature", sig.to_bytes(p), "(c, z, h)")

    step("Anyone: extract wit' from (pre-signature, signature) (ProxyExt)")
    wit_p = L.proxy_ext(pp, sig, pre, advt)
    print(f"   wit' recovered: {wit_p is not None and np.array_equal(wit_p, st_advt)}")
    if SHOW and wit_p is not None:
        print(f"   extracted wit'[0] = {coeffs(wit_p)}")

    step("Buyer: decrypt wit with sk_B and wit' (ReqExt)")
    rec = L.req_ext(pp, wit_p, st_B, stmt, advt)
    print(f"   (stmt, wit) in R and wit equals the seller's witness: "
          f"{rec is not None and np.array_equal(rec, wit)}")
    if SHOW and rec is not None:
        print(f"   decrypted wit[0] = {coeffs(rec)}   seller's wit[0] = {coeffs(wit)}")

    if DUMP:
        for name, arr in (("wit", wit), ("wit_prime", st_advt), ("wit_decrypted", rec)):
            np.savetxt(os.path.join(DUMP, f"{name}.txt"), np.asarray(arr).reshape(-1, p.n), fmt="%d")
        with open(os.path.join(DUMP, "manifest.txt"), "w") as f:
            f.write(f"profile {p.name}; NIZK back end: {L.nizk.name}\n")
            f.write(f"{'object':<16}{'bytes':>9}  sha3-256 (first 16 hex)  note\n")
            for name, size, fp, note in MANIFEST:
                f.write(f"{name:<16}{size:>9}  {fp:<24}  {note}\n")
        print(f"\n   wrote every object to {DUMP}/ (*.bin, *.hex, wit*.txt, manifest.txt)")


if __name__ == "__main__":
    main()
