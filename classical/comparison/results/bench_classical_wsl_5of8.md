# Classical LPAS (secp256k1) — `wsl_5of8`

CPU: Intel(R) Core(TM) Ultra 7 258V; single-threaded; 160 runs per algorithm, 160 pre-signing runs per (t, n). Times in ms (mean, median).

Setup (CRS: 513 hash-to-curve generators): 24.75 ms; buyer's one-time discrete-log table: 22.79 ms.

## Single proxy: time per algorithm

| algorithm | by | mean | median | output | bytes |
|---|---|---:|---:|---|---:|
| KeyGen | proxy | 0.022 | 0.014 | vk | 33 |
| ReqGen | buyer | 0.047 | 0.043 | req | 130 |
| ReqVerify | seller | 0.063 | 0.061 |  | – |
| AdGen | seller | 46.91 | 46.50 | advt | 2997 |
| TDPKE.Enc | seller | 0.937 | 0.922 | ct | 1056 |
| NIZK.Prove R_advt | seller | 45.97 | 45.53 | pi_advt | 1908 |
| Sigma prove | seller | 1.58 | 1.47 | Sigma part | 1088 |
| Range prove | seller | 44.46 | 44.18 | range proof | 820 |
| AdVerify | proxy | 8.08 | 8.03 |  | – |
| NIZK.Verify R_advt | proxy | 8.02 | 7.95 |  | – |
| Sigma verify | proxy | 2.43 | 2.41 |  | – |
| Range verify | proxy | 5.58 | 5.53 |  | – |
| ProxySign (PreSign) | proxy | 0.030 | 0.029 | pre-signature | 65 |
| ProxyPreVerify | seller | 0.062 | 0.061 |  | – |
| Adapt | seller | 0.0003 | 0.0003 | signature | 65 |
| Verify | anyone | 0.060 | 0.060 |  | – |
| ProxyExt | proxy | 0.015 | 0.015 | wit' | 32 |
| ReqExt | buyer | 1.96 | 1.95 | wit | 32 |

ReqGen includes NIZK.Prove R_req (64 B); AdGen includes ReqVerify, TDPKE.Enc and NIZK.Prove R_advt; AdVerify verifies pi_req and pi_advt; ProxyPreVerify and Adapt exclude AdVerify.

## Threshold: per proxy (TGT's (t, n) settings and (5, 8))

| (t, n) | active | DKG per party | AdVerify | round 1 / 2 / 3 | pre-signing per proxy | Combine | exchange latency | total computation |
|---|---:|---:|---:|---|---:|---:|---:|---:|
| (4, 8) | 5 | 1.86 | 8.11 | 0.024 / 0.0000 / 0.072 | 0.097 | 0.420 | 57.70 | 90.53 |

Messages per proxy: round 1 32 B, round 2 33 B, round 3 34 B. Exchange latency: ReqGen + AdGen + slowest AdVerify + slowest proxy in each round + Combine + Adapt (with ProxyPreVerify) + Verify + ProxyExt + ReqExt, without network delay. Total computation: all parties summed.
