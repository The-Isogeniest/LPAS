# LPAS benchmark: profile `traccoon` (end-to-end protocol, real proofs in every trial)

Machine: Intel(R) Core(TM) Ultra 7 258V (8 cores), Linux-6.18.58.1-microsoft-standard-WSL2-x86_64-with-glibc2.43, Python 3.14.4, numpy 2.3.5  
Mode: real; NIZK back end: LaZer (lin proofs, binarized ternary witnesses)  
Trials: 3 complete exchanges. Every proxy is timed separately; the latency assumes the proxies run in parallel on their own machines (per step: the slowest proxy), with an assumed RTT of 50.0 ms per message exchange. The total computation sums all parties.

| algorithm | mean (ms) | median (ms) | min (ms) | max (ms) | runs |
|---|---:|---:|---:|---:|---:|
| Setup (TS.KeyGen N=8, t=5), one-time | 25.00 | 19.07 | 18.43 | 37.51 | 3 |
| Gen_R (the statement/witness being sold), given | 3.17 | 2.82 | 2.75 | 3.95 | 3 |
| [buyer] ReqGen (incl. NIZK.Prove R_req) | 419.05 | 379.75 | 324.00 | 553.39 | 3 |
| [seller] AdGen (incl. ReqVerify and NIZK.Prove R_advt) | 13175.29 | 12056.10 | 11251.38 | 16218.40 | 3 |
| [each proxy] AdVerify, mean over proxies | 8760.31 | 8336.08 | 8077.58 | 9867.28 | 3 |
| [each proxy] AdVerify, slowest proxy | 9065.18 | 8608.93 | 8332.94 | 10253.68 | 3 |
| [each proxy] ShareProxySign_1 (all executions), mean over proxies | 9.18 | 9.13 | 9.09 | 9.30 | 3 |
| [each proxy] ShareProxySign_1 (all executions), slowest proxy | 9.76 | 9.73 | 9.70 | 9.86 | 3 |
| [each proxy] ShareProxySign_2 (all executions), mean over proxies | 8.34 | 8.33 | 8.30 | 8.40 | 3 |
| [each proxy] ShareProxySign_2 (all executions), slowest proxy | 8.99 | 8.91 | 8.54 | 9.52 | 3 |
| [each proxy] ShareProxySign_3 (all executions), mean over proxies | 13.90 | 13.56 | 13.51 | 14.65 | 3 |
| [each proxy] ShareProxySign_3 (all executions), slowest proxy | 14.40 | 13.92 | 13.65 | 15.63 | 3 |
| [each proxy] own total (AdVerify + its rounds), mean over proxies | 8791.74 | 8367.34 | 8109.66 | 9898.22 | 3 |
| [combiner] ProxySignCombine (all executions) | 3.60 | 3.59 | 3.45 | 3.77 | 3 |
| [proxies] signing phase latency (parallel, incl. RTT per round) | 9251.94 | 8795.68 | 8520.43 | 10439.71 | 3 |
| [proxies] signing phase total computation (all proxies) | 43962.28 | 41840.14 | 40551.87 | 49494.84 | 3 |
| [seller] Adapt (incl. ProxyPreVerify, AdVerify skipped) | 8.88 | 8.81 | 8.69 | 9.14 | 3 |
| [anyone] Verify final signature | 3.36 | 3.28 | 3.16 | 3.64 | 3 |
| [buyer] ProxyExt | 5.73 | 5.73 | 5.53 | 5.93 | 3 |
| [buyer] ReqExt | 30.69 | 30.67 | 29.64 | 31.77 | 3 |
| Exchange latency: critical path, proxies in parallel | 23044.94 | 21372.91 | 20352.05 | 27409.86 | 3 |
| Exchange total computation: all parties summed | 57605.29 | 54267.37 | 52233.49 | 66315.00 | 3 |
|   buyer: own computation | 455.47 | 417.46 | 359.16 | 589.79 | 3 |
|   seller: own computation | 13184.17 | 12064.78 | 11260.52 | 16227.20 | 3 |
|   each proxy: own computation (mean) | 8791.74 | 8367.34 | 8109.66 | 9898.22 | 3 |

| size (KiB) | measured | paper (Table 4) |
|---|---:|---:|
| vk | 5.641 | 5.640 |
| pi_req | 44.981 | 43.585 |
| req | 78.731 | 77.335 |
| pi_advt | 187.475 | 187.164 |
| advt | 356.225 | 355.914 |
| pre-signature = signature | 30.470 | 30.470 |
| TDPKE pk | 16.875 |  |
| TDPKE ct | 151.875 |  |

Proof sizes: real LaZer proofs, this run.  
Per-party broadcast bytes per round: {'round1': 31136, 'round2': 23713, 'round3': 31104}  
Other: {'rtt_ms': 50.0, 'seller_skips_adverify': True, 'N': 8, 't': 5, 'act': [1, 2, 3, 4, 5], 'attempts_mean': 1}
