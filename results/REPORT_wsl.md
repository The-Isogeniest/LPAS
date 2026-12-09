# LPAS results on `wsl`

Machine: Intel(R) Core(TM) Ultra 7 258V (8 cores), Linux-6.18.58.1-microsoft-standard-WSL2-x86_64-with-glibc2.43, Python 3.14.4, numpy 2.3.5.

* single LPAS: mode `real`, NIZK back end: LaZer (lin proofs, binarized ternary witnesses); 50 runs of the lattice algorithms, 10 of the NIZK steps
* Pino–Niot TLPAS: mode `real`, NIZK back end: LaZer (lin proofs, binarized ternary witnesses); 40 runs of the lattice algorithms, 10 of the NIZK steps; threshold N=8, t=5
* TRaccoon TLPAS: mode `real`, NIZK back end: LaZer (lin proofs, binarized ternary witnesses); 30 runs of the lattice algorithms, 3 of the NIZK steps; threshold N=8, t=5

## Timings (mean, ms)

| algorithm | single LPAS | Pino–Niot TLPAS | TRaccoon TLPAS |
|---|---:|---:|---:|
| Setup / key generation | 1.1 | 10.1 | 21.6 |
| ReqGen (incl. NIZK.Prove R_req) | 127 | 104 | 428 |
|   NIZK.Prove(R_req) | 127 | 104 | 425 |
| ReqVerify (NIZK.Verify R_req) | 52.0 | 52.3 | 237 |
| AdGen (incl. ReqVerify and NIZK.Prove R_advt) | 1,584 | 1,601 | 13,819 |
|   Gen_R + LocalPk + KeyAggr + TDPKE.Enc | 3.9 | 3.8 | 44.1 |
|   NIZK.Prove(R_advt) | 1,528 | 1,545 | 13,544 |
| AdVerify (NIZK.Verify R_advt) | 1,141 | 1,149 | 9,335 |
| ProxySign / distributed pre-signing | 2.0 | 184 | 177 |
|   ShareProxySign_1 / _2 / _3 per party | – | 1.4 / 2.8 / 5.7 | 9.9 / 9.2 / 15.5 |
| ProxyPreVerify (AdVerify excluded) | 0.8 | 0.8 | 3.9 |
| Adapt | 0.6 | 0.5 | 6.3 |
| Verify (final signature) | 0.8 | 0.7 | 3.8 |
| ProxyExt | 0.6 | 0.5 | 6.5 |
| ReqExt (2 PartDec + DecAggr) | 3.1 | 2.9 | 37.1 |
| TDPKE.Enc | 3.2 | 3.0 | 41.5 |


Pino–Niot TLPAS: 3.70 executions per pre-signature on average; per-party broadcast bytes per round: {'round1': 32, 'round2': 9761, 'round3': 6400}.
TRaccoon TLPAS: 1.00 executions per pre-signature on average; per-party broadcast bytes per round: {'round1': 31136, 'round2': 23713, 'round3': 31104}.

## Sizes (KiB)

| object | single LPAS | paper | Pino–Niot TLPAS | paper | TRaccoon TLPAS | paper |
|---|---:|---:|---:|---:|---:|---:|
| vk | 2.141 | 2.140 | 2.266 | 2.270 | 5.641 | 5.640 |
| π_req | 26.701 | 25.849 | 26.822 | 26.079 | 45.000 | 43.585 |
| req = (stmt, pk_B, π_req) | 32.951 | 32.099 | 33.322 | 32.579 | 78.750 | 77.335 |
| π_advt | 86.150 | 85.840 | 86.247 | 85.913 | 187.470 | 187.164 |
| advt = (stmt′, ct, π_advt) | 120.525 | 120.215 | 121.997 | 121.663 | 356.220 | 355.914 |
| pre-signature = signature | 6.282 | 6.280 | 6.532 | 6.530 | 30.470 | 30.470 |
| TDPKE pk | 3.125 |  | 3.250 |  | 16.875 |  |
| TDPKE ct | 31.250 |  | 32.500 |  | 151.875 |  |

* single LPAS proof sizes: pi_req: real LaZer proofs, this run (mean of 10); pi_advt: real LaZer proofs, this run (mean of 10).
* Pino–Niot TLPAS proof sizes: pi_req: real LaZer proofs, this run (mean of 10); pi_advt: real LaZer proofs, this run (mean of 10).
* TRaccoon TLPAS proof sizes: pi_req: real LaZer proofs, this run (mean of 3); pi_advt: real LaZer proofs, this run (mean of 3).

## NIZK measurements (nizk_lazer/results/summary.json)

| | runs | π_req (KiB) | π_advt (KiB) | prove req / advt (s) | verify req / advt (s) |
|---|---:|---:|---:|---:|---:|
| single LPAS | 100 | 26.697 ± 0.011 | 86.154 ± 0.020 | 0.113 / 1.433 | 0.052 / 1.094 |
| Pino–Niot TLPAS | 100 | 26.815 ± 0.010 | 86.251 ± 0.023 | 0.109 / 1.543 | 0.057 / 1.158 |
| TRaccoon TLPAS | 10 | 44.985 ± 0.019 | 187.510 ± 0.025 | 0.388 / 11.339 | 0.213 / 8.460 |

## End-to-end protocol (mean per complete exchange, ms)

Every exchange runs the whole protocol with all checks and real proofs: ReqGen -> AdGen (with ReqVerify) -> ProxySign (with AdVerify, run by every proxy) -> Adapt (with ProxyPreVerify) -> Verify -> ProxyExt -> ReqExt.  Each proxy is timed separately; the latency assumes the proxies run in parallel on their own machines (per step the slowest proxy counts), the total computation sums all parties.

| step | single LPAS | Pino–Niot TLPAS | TRaccoon TLPAS |
|---|---:|---:|---:|
| [buyer] ReqGen | 122 | 101 | 419 |
| [seller] AdGen | 1,800 | 1,689 | 13,175 |
| [proxy] ProxySign incl. AdVerify (single proxy) | 1,213 | – | – |
| [each proxy] AdVerify (mean) | – | 1,222 | 8,760 |
| [each proxy] rounds 1 / 2 / 3, all executions (mean) | – | 4.7 / 8.2 / 16.2 | 9.2 / 8.3 / 13.9 |
| [proxies] signing phase latency (parallel) | – | 1,690 | 9,252 |
| [proxies] signing phase total computation | – | 6,256 | 43,962 |
| [seller] Adapt | 1.4 | 1.4 | 8.9 |
| [anyone] Verify | 0.8 | 0.8 | 3.4 |
| [buyer] ProxyExt | 0.6 | 0.6 | 5.7 |
| [buyer] ReqExt | 3.2 | 3.2 | 30.7 |
| **exchange latency (critical path)** | 3,291 | 3,636 | 23,045 |
| exchange total computation (all parties) | 3,141 | 8,052 | 57,605 |
|   buyer: own computation | 126 | 105 | 455 |
|   seller: own computation | 1,801 | 1,690 | 13,184 |
|   each proxy: own computation | 1,213 | 1,251 | 8,792 |

* single LPAS: 10 exchanges, mode `real`, NIZK back end: LaZer (lin proofs, binarized ternary witnesses); proofs π_req / π_advt = 26.700 / 86.159 KiB; assumed RTT 50.0 ms; seller's Adapt without AdVerify
* Pino–Niot TLPAS: 10 exchanges, mode `real`, NIZK back end: LaZer (lin proofs, binarized ternary witnesses); proofs π_req / π_advt = 26.818 / 86.244 KiB; 5 of 8 proxies, 2.40 executions per pre-signature; assumed RTT 50.0 ms; seller's Adapt without AdVerify
* TRaccoon TLPAS: 3 exchanges, mode `real`, NIZK back end: LaZer (lin proofs, binarized ternary witnesses); proofs π_req / π_advt = 44.981 / 187.475 KiB; 5 of 8 proxies, 1.00 executions per pre-signature; assumed RTT 50.0 ms; seller's Adapt without AdVerify
