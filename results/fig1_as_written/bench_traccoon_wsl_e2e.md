# LPAS benchmark: profile `traccoon` (end-to-end protocol, real proofs in every trial)

Machine: Intel(R) Core(TM) Ultra 7 258V (8 cores), Linux-6.18.58.1-microsoft-standard-WSL2-x86_64-with-glibc2.43, Python 3.14.4, numpy 2.3.5  
Mode: real; NIZK back end: LaZer (lin proofs, binarized ternary witnesses)  
Trials: 3 complete exchanges. Every proxy is timed separately; the latency assumes the proxies run in parallel on their own machines (per step: the slowest proxy), with an assumed RTT of 0.0 ms per message exchange. The total computation sums all parties.

| algorithm | mean (ms) | median (ms) | min (ms) | max (ms) | runs |
|---|---:|---:|---:|---:|---:|
| Setup (TS.KeyGen N=8, t=5), one-time | 23.56 | 19.82 | 18.91 | 31.97 | 3 |
| Gen_R (the statement/witness being sold), given | 2.85 | 2.80 | 2.80 | 2.96 | 3 |
| [buyer] ReqGen (incl. NIZK.Prove R_req) | 441.56 | 489.26 | 303.82 | 531.59 | 3 |
| [seller] AdGen (incl. ReqVerify and NIZK.Prove R_advt) | 14074.36 | 14411.42 | 13206.45 | 14605.22 | 3 |
| [each proxy] AdVerify, mean over proxies | 9474.58 | 9362.26 | 8781.56 | 10279.92 | 3 |
| [each proxy] AdVerify, slowest proxy | 9762.65 | 9993.29 | 8844.22 | 10450.44 | 3 |
| [each proxy] ShareProxySign_1 (all executions), mean over proxies | 9.98 | 9.16 | 8.99 | 11.80 | 3 |
| [each proxy] ShareProxySign_1 (all executions), slowest proxy | 13.82 | 9.62 | 9.52 | 22.34 | 3 |
| [each proxy] ShareProxySign_2 (all executions), mean over proxies | 8.44 | 8.42 | 8.30 | 8.60 | 3 |
| [each proxy] ShareProxySign_2 (all executions), slowest proxy | 9.04 | 9.02 | 8.73 | 9.37 | 3 |
| [each proxy] ShareProxySign_3 (all executions), mean over proxies | 13.68 | 13.61 | 13.57 | 13.85 | 3 |
| [each proxy] ShareProxySign_3 (all executions), slowest proxy | 13.96 | 13.95 | 13.75 | 14.17 | 3 |
| [each proxy] own total (AdVerify + its rounds), mean over proxies | 9506.68 | 9393.39 | 8815.39 | 10311.25 | 3 |
| [combiner] ProxySignCombine (all executions) | 3.52 | 3.48 | 3.42 | 3.67 | 3 |
| [proxies] signing phase latency (parallel, incl. RTT per round) | 9802.99 | 10029.01 | 8892.80 | 10487.17 | 3 |
| [proxies] signing phase total computation (all proxies) | 47536.91 | 46970.39 | 44080.41 | 51559.93 | 3 |
| [seller] Adapt (incl. ProxyPreVerify with AdVerify) | 9258.57 | 9042.06 | 8698.99 | 10034.67 | 3 |
| [anyone] Verify final signature | 3.28 | 3.26 | 3.25 | 3.32 | 3 |
| [buyer] ProxyExt | 5.62 | 5.66 | 5.47 | 5.73 | 3 |
| [buyer] ReqExt | 29.61 | 29.65 | 29.49 | 29.68 | 3 |
| Exchange latency: critical path, proxies in parallel | 33615.98 | 34052.65 | 32539.23 | 34256.08 | 3 |
| Exchange total computation: all parties summed | 71349.91 | 70994.03 | 67726.84 | 75328.84 | 3 |
|   buyer: own computation | 476.78 | 524.47 | 338.97 | 566.90 | 3 |
|   seller: own computation | 23332.94 | 23304.22 | 23241.12 | 23453.47 | 3 |
|   each proxy: own computation (mean) | 9506.68 | 9393.39 | 8815.39 | 10311.25 | 3 |

| size (KiB) | measured | paper (Table 4) |
|---|---:|---:|
| vk | 5.641 | 5.640 |
| pi_req | 45.009 | 43.585 |
| req | 78.759 | 77.335 |
| pi_advt | 187.490 | 187.164 |
| advt | 356.240 | 355.914 |
| pre-signature = signature | 30.470 | 30.470 |
| TDPKE pk | 16.875 |  |
| TDPKE ct | 151.875 |  |

Proof sizes: real LaZer proofs, this run.  
Per-party broadcast bytes per round: {'round1': 31136, 'round2': 23713, 'round3': 31104}  
Other: {'rtt_ms': 0.0, 'seller_skips_adverify': False, 'N': 8, 't': 5, 'act': [1, 2, 3, 4, 5], 'attempts_mean': 1}
