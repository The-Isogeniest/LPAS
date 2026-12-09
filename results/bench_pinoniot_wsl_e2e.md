# LPAS benchmark: profile `pinoniot` (end-to-end protocol, real proofs in every trial)

Machine: Intel(R) Core(TM) Ultra 7 258V (8 cores), Linux-6.18.58.1-microsoft-standard-WSL2-x86_64-with-glibc2.43, Python 3.14.4, numpy 2.3.5  
Mode: real; NIZK back end: LaZer (lin proofs, binarized ternary witnesses)  
Trials: 10 complete exchanges. Every proxy is timed separately; the latency assumes the proxies run in parallel on their own machines (per step: the slowest proxy), with an assumed RTT of 50.0 ms per message exchange. The total computation sums all parties.

| algorithm | mean (ms) | median (ms) | min (ms) | max (ms) | runs |
|---|---:|---:|---:|---:|---:|
| Setup (TS.KeyGen N=8, t=5), one-time | 10.86 | 11.28 | 9.64 | 11.98 | 10 |
| Gen_R (the statement/witness being sold), given | 0.32 | 0.31 | 0.27 | 0.40 | 10 |
| [buyer] ReqGen (incl. NIZK.Prove R_req) | 100.97 | 94.58 | 68.67 | 176.87 | 10 |
| [seller] AdGen (incl. ReqVerify and NIZK.Prove R_advt) | 1689.12 | 1678.18 | 1458.72 | 2201.96 | 10 |
| [each proxy] AdVerify, mean over proxies | 1221.91 | 1192.47 | 1061.36 | 1381.18 | 10 |
| [each proxy] AdVerify, slowest proxy | 1296.24 | 1274.51 | 1103.56 | 1588.15 | 10 |
| [each proxy] ShareProxySign_1 (all executions), mean over proxies | 4.72 | 4.51 | 1.78 | 10.12 | 10 |
| [each proxy] ShareProxySign_1 (all executions), slowest proxy | 5.17 | 5.25 | 2.05 | 10.80 | 10 |
| [each proxy] ShareProxySign_2 (all executions), mean over proxies | 8.22 | 7.51 | 2.96 | 18.95 | 10 |
| [each proxy] ShareProxySign_2 (all executions), slowest proxy | 9.11 | 8.97 | 3.60 | 19.97 | 10 |
| [each proxy] ShareProxySign_3 (all executions), mean over proxies | 16.23 | 14.79 | 5.89 | 35.34 | 10 |
| [each proxy] ShareProxySign_3 (all executions), slowest proxy | 17.24 | 15.36 | 6.16 | 35.99 | 10 |
| [each proxy] own total (AdVerify + its rounds), mean over proxies | 1251.09 | 1211.69 | 1072.07 | 1433.02 | 10 |
| [combiner] ProxySignCombine (all executions) | 0.89 | 0.84 | 0.72 | 1.34 | 10 |
| [proxies] signing phase latency (parallel, incl. RTT per round) | 1690.24 | 1581.54 | 1266.09 | 2398.84 | 10 |
| [proxies] signing phase total computation (all proxies) | 6256.33 | 6059.46 | 5361.06 | 7166.42 | 10 |
| [seller] Adapt (incl. ProxyPreVerify, AdVerify skipped) | 1.38 | 1.34 | 1.25 | 1.72 | 10 |
| [anyone] Verify final signature | 0.77 | 0.76 | 0.69 | 0.95 | 10 |
| [buyer] ProxyExt | 0.61 | 0.58 | 0.52 | 0.77 | 10 |
| [buyer] ReqExt | 3.20 | 2.97 | 2.74 | 4.24 | 10 |
| Exchange latency: critical path, proxies in parallel | 3636.28 | 3469.53 | 3164.49 | 4854.16 | 10 |
| Exchange total computation: all parties summed | 8052.37 | 7822.83 | 7230.36 | 9471.75 | 10 |
|   buyer: own computation | 104.78 | 98.40 | 72.79 | 180.22 | 10 |
|   seller: own computation | 1690.49 | 1679.61 | 1460.43 | 2203.24 | 10 |
|   each proxy: own computation (mean) | 1251.09 | 1211.69 | 1072.07 | 1433.02 | 10 |

| size (KiB) | measured | paper (Table 4) |
|---|---:|---:|
| vk | 2.266 | 2.270 |
| pi_req | 26.818 | 26.079 |
| req | 33.318 | 32.579 |
| pi_advt | 86.244 | 85.913 |
| advt | 121.994 | 121.663 |
| pre-signature = signature | 6.532 | 6.530 |
| TDPKE pk | 3.250 |  |
| TDPKE ct | 32.500 |  |

Proof sizes: real LaZer proofs, this run.  
Per-party broadcast bytes per round: {'round1': 32, 'round2': 9761, 'round3': 6400}  
Other: {'rtt_ms': 50.0, 'seller_skips_adverify': True, 'N': 8, 't': 5, 'act': [1, 2, 3, 4, 5], 'attempts_mean': 2.4}
