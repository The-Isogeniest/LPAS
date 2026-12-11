# Classical LPAS (secp256k1) — `wsl`

CPU: Intel(R) Core(TM) Ultra 7 258V; single-threaded; 200 runs per algorithm, 50 pre-signing runs per (t, n). Times in ms (mean, median).

Setup (CRS: 513 hash-to-curve generators): 24.93 ms; buyer's one-time discrete-log table: 22.80 ms.

## Single proxy: time per algorithm

| algorithm | by | mean | median | output | bytes |
|---|---|---:|---:|---|---:|
| KeyGen | proxy | 0.022 | 0.014 | vk | 33 |
| ReqGen | buyer | 0.050 | 0.045 | req | 130 |
| ReqVerify | seller | 0.065 | 0.062 |  | – |
| AdGen | seller | 48.55 | 48.49 | advt | 2997 |
| TDPKE.Enc | seller | 0.964 | 0.941 | ct | 1056 |
| NIZK.Prove R_advt | seller | 47.54 | 47.45 | pi_advt | 1908 |
| Sigma prove | seller | 1.49 | 1.37 | Sigma part | 1088 |
| Range prove | seller | 46.19 | 46.03 | range proof | 820 |
| AdVerify | proxy | 8.39 | 8.36 |  | – |
| NIZK.Verify R_advt | proxy | 8.31 | 8.25 |  | – |
| Sigma verify | proxy | 2.55 | 2.51 |  | – |
| Range verify | proxy | 5.76 | 5.69 |  | – |
| ProxySign (PreSign) | proxy | 0.032 | 0.031 | pre-signature | 65 |
| ProxyPreVerify | seller | 0.064 | 0.062 |  | – |
| Adapt | seller | 0.0003 | 0.0002 | signature | 65 |
| Verify | anyone | 0.064 | 0.061 |  | – |
| ProxyExt | proxy | 0.016 | 0.015 | wit' | 32 |
| ReqExt | buyer | 2.06 | 2.03 | wit | 32 |

ReqGen includes NIZK.Prove R_req (64 B); AdGen includes ReqVerify, TDPKE.Enc and NIZK.Prove R_advt; AdVerify verifies pi_req and pi_advt; ProxyPreVerify and Adapt exclude AdVerify.

## Threshold: per proxy (TGT's (t, n) settings and (5, 8))

| (t, n) | active | DKG per party | AdVerify | round 1 / 2 / 3 | pre-signing per proxy | Combine | exchange latency | total computation |
|---|---:|---:|---:|---|---:|---:|---:|---:|
| (2, 3) | 3 | 0.545 | 8.03 | 0.024 / 0.0000 / 0.051 | 0.076 | 0.273 | 59.19 | 75.38 |
| (3, 5) | 4 | 1.03 | 8.27 | 0.024 / 0.0000 / 0.063 | 0.087 | 0.348 | 59.55 | 84.56 |
| (7, 10) | 8 | 3.25 | 8.05 | 0.025 / 0.0000 / 0.107 | 0.131 | 0.636 | 59.66 | 117 |
| (14, 20) | 15 | 10.77 | 8.04 | 0.024 / 0.0000 / 0.180 | 0.205 | 1.12 | 60.21 | 176 |
| (16, 30) | 17 | 17.91 | 8.11 | 0.025 / 0.0000 / 0.204 | 0.229 | 1.27 | 60.50 | 194 |
| (20, 30) | 21 | 21.74 | 8.06 | 0.025 / 0.0000 / 0.245 | 0.270 | 1.54 | 60.75 | 227 |
| (21, 40) | 22 | 29.99 | 8.02 | 0.024 / 0.0000 / 0.258 | 0.282 | 1.61 | 60.80 | 235 |
| (27, 40) | 28 | 37.37 | 8.04 | 0.024 / 0.0000 / 0.321 | 0.346 | 2.07 | 61.37 | 288 |
| (30, 40) | 31 | 41.07 | 8.00 | 0.024 / 0.0000 / 0.353 | 0.377 | 2.24 | 61.52 | 313 |

Messages per proxy: round 1 32 B, round 2 33 B, round 3 34 B. Exchange latency: ReqGen + AdGen + slowest AdVerify + slowest proxy in each round + Combine + Adapt (with ProxyPreVerify) + Verify + ProxyExt + ReqExt, without network delay. Total computation: all parties summed.
