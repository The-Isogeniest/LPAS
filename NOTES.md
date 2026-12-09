# LPAS implementation: details

Background for readers of the code. How to run it is in `README.md`; the NIZK proofs are described in `nizk_lazer/README.md`.

## What is implemented (paper → code)

| paper | code |
|---|---|
| Relation R, Gen_R (§6.1) | `relation.py` |
| Fiat–Shamir-with-aborts signature Π (Fig. 4), Rej (Fig. 7) | `signature.py`, `common.py` |
| Adaptor signature AS: PreSign, PreVerify, Adapt, Ext (Fig. 5) | `adaptor.py` |
| 2-out-of-2 TDPKE: Setup, LocalPk, LocalKeyGen, KeyAggr, Enc, PartDec, DecAggr (Fig. 12) | `tdpke.py` |
| Threshold AS: TRaccoon KeyGen (Fig. 13), Pino–Niot RSS / Recover / KeyGen (Fig. 14), SharePreSign₁,₂,₃ + PreSignCombine with H_cmt commitments, PRF masks, transcript signatures and ConsistCheck (Fig. 6) | `threshold.py` |
| NIZKAoK for R_req and R_advt (§3), real LaZer proofs | `nizk.py`, `nizk_lazer/` |
| Generic PAS / TPAS: Setup, ReqGen, ReqVerify, AdGen, AdVerify, ProxySign, ShareProxySign_j, ProxySignCombine, ProxyPreVerify, Adapt, ProxyExt, ReqExt (Fig. 1) | `lpas.py` |
| Parameters, bounds of Appendix G | `params.py` (`python3 params.py` recomputes all bounds) |
| Wire encodings (rank-encoded challenge, 24/25/53-bit responses, 2-bit hints, packed R_q vectors) | `encoding.py` |
| Ring arithmetic: negacyclic NTT (25/26-bit q); exact RNS/CRT arithmetic for the 54-bit TRaccoon q | `ring.py` |
| SHAKE-based ExpandA, challenge hash, H_cmt, PRF | `hashing.py` |

## Implementation notes and deviations

* **Advertisement encoding.** Fig. 1 writes advt = (stmt′, pk_S, ct, π_advt). Section 7 notes that
  pk_S = stmt′ when q_E = q and Ā_E = Ā, so `Advertisement` stores (stmt′, ct, π_advt) and exposes
  `pk_S` as a derived property. AdGen asserts LocalPk(wit′) = stmt′.
* **TDPKE.Setup** takes the seed of vk, since Ā_E must be expanded from the same public seed.
* **Bounds** are evaluated with the exact Appendix G formulas and agree with the paper to all
  printed digits. Two things depend on exact values rather than the printed 4-decimal logarithms:
  * B_sign = B_presign + B_wit;
  * TRaccoon's check B_MSIS < (q−1)/2, which fails if 2^52.9976 is used literally.
* **Pino–Niot widths.** Appendix G gives only max σ_{w,t} = 2^16.556 and max √t·σ_{w,t} = 2^17.745.
  The code uses σ_{w,a} = min(2^16.556, 2^17.745/√a) with M_a = 4^{1/a} for a active parties.
  This stays under B_presign for every a ≤ 8 and gives the stated p_acc = 1/4 (measured: 3.7
  executions on average).
* **Recover (Fig. 14).** Any assignment of each set I to some active i ∈ I is correct.
  * Fig. 14's rule i := max(I ∩ act) puts many sets on the highest-index party.
  * The code defaults to a balanced assignment (`recover_rule="balanced"`); `"max"` is available.
  * Note for the paper: with |act| = t, all C(N, t−1) sets go to t parties, so a party holds at
    least C(N, t−1)/t sets. For example, at least 14 for (N, t) = (8, 5). Appendix G's
    a_t = ⌈C(N, t−1)/N⌉ = 9 is smaller. In practice the widths are far above ‖c·s_i‖, so
    rejection still behaves as designed.
* **Seller's AdVerify in Adapt.** In Fig. 1, Adapt starts with ProxyPreVerify, which calls
  AdVerify on the seller's own advertisement.
  * This check is redundant: the seller generated advt and π_advt itself.
  * For TRaccoon it costs one full π_advt verification (8.6 s).
  * `adapt(..., skip_adverify=True)` and `bench.py --seller-skips-adverify` drop it; the default
    follows Fig. 1.
* **TRaccoon.**
  * Both proofs are real LaZer proofs.
  * π_advt has a 55 × 126 statement of degree-512 ring elements and needs about 10–12 GB of
    memory. It is used when `LPAS_TR_REAL_ADVT=1`, which `run_all.sh real` sets; otherwise
    TRaccoon's R_advt falls back to the stand-in.
  * Each party samples y_i ← D_{σ̃_w} with σ̃_w = 2^40.1057, matching the √t·σ̃_w term in
    B_proxysign.
  * The key is s ← D_{σ_b} with σ_b = 2^20, Shamir-shared over R_q.
  * Masks m_i, m*_i come from SHAKE-256 PRFs on pairwise seeds.
* **Transcript authentication** (Sign_sig / Verify_sig in Fig. 6) uses the lattice signature Π itself,
  with the single-proxy parameters. Any EUF-CMA scheme would do; this keeps the code
  lattice-only.
* **Session binding.** The TAS session identifier is H(sid, req, advt), as Section 6.3 asks. Each
  proxy runs AdVerify once per (req, advt) and caches the result for the three rounds.
* **Randomness.** By default all randomness comes from `os.urandom`. Passing a seed switches to a
  reproducible numpy PCG64 generator, which is not a CSPRNG.
* **Research prototype.** This is a research prototype, not constant-time code: discrete Gaussians
  are approximated by rounded continuous Gaussians (statistically close for σ ≥ 2^16), and
  numpy's timing is data-dependent.
