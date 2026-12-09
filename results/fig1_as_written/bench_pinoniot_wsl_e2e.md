# LPAS benchmark: profile `pinoniot` (end-to-end protocol, real proofs in every trial)

Machine: Intel(R) Core(TM) Ultra 7 258V (8 cores), Linux-6.18.58.1-microsoft-standard-WSL2-x86_64-with-glibc2.43, Python 3.14.4, numpy 2.3.5  
Mode: real; NIZK back end: LaZer (lin proofs, binarized ternary witnesses)  
Trials: 10 complete exchanges. Every proxy is timed separately; the latency assumes the proxies run in parallel on their own machines (per step: the slowest proxy), with an assumed RTT of 0.0 ms per message exchange. The total computation sums all parties.

| algorithm | mean (ms) | median (ms) | min (ms) | max (ms) | runs |
|---|---:|---:|---:|---:|---:|
| Setup (TS.KeyGen N=8, t=5), one-time | 10.58 | 10.24 | 9.63 | 12.27 | 10 |
| Gen_R (the statement/witness being sold), given | 0.32 | 0.28 | 0.27 | 0.62 | 10 |
| [buyer] ReqGen (incl. NIZK.Prove R_req) | 123.01 | 130.63 | 68.47 | 171.30 | 10 |
| [seller] AdGen (incl. ReqVerify and NIZK.Prove R_advt) | 1607.78 | 1621.44 | 1330.18 | 1931.21 | 10 |
| [each proxy] AdVerify, mean over proxies | 1162.31 | 1180.49 | 1013.99 | 1270.25 | 10 |
| [each proxy] AdVerify, slowest proxy | 1173.21 | 1196.41 | 1017.36 | 1280.39 | 10 |
| [each proxy] ShareProxySign_1 (all executions), mean over proxies | 5.19 | 3.52 | 1.74 | 18.35 | 10 |
| [each proxy] ShareProxySign_1 (all executions), slowest proxy | 5.78 | 3.89 | 1.99 | 19.33 | 10 |
| [each proxy] ShareProxySign_2 (all executions), mean over proxies | 8.69 | 6.04 | 2.72 | 30.46 | 10 |
| [each proxy] ShareProxySign_2 (all executions), slowest proxy | 9.44 | 6.84 | 2.76 | 32.90 | 10 |
| [each proxy] ShareProxySign_3 (all executions), mean over proxies | 17.14 | 12.20 | 5.58 | 58.77 | 10 |
| [each proxy] ShareProxySign_3 (all executions), slowest proxy | 17.84 | 13.03 | 5.63 | 60.55 | 10 |
| [each proxy] own total (AdVerify + its rounds), mean over proxies | 1193.33 | 1202.88 | 1031.83 | 1377.84 | 10 |
| [combiner] ProxySignCombine (all executions) | 0.78 | 0.78 | 0.69 | 0.89 | 10 |
| [proxies] signing phase latency (parallel, incl. RTT per round) | 1208.77 | 1222.32 | 1042.68 | 1404.88 | 10 |
| [proxies] signing phase total computation (all proxies) | 5967.41 | 6015.24 | 5159.87 | 6889.95 | 10 |
| [seller] Adapt (incl. ProxyPreVerify with AdVerify) | 1185.60 | 1197.68 | 1019.02 | 1396.62 | 10 |
| [anyone] Verify final signature | 0.76 | 0.76 | 0.72 | 0.82 | 10 |
| [buyer] ProxyExt | 0.54 | 0.55 | 0.51 | 0.57 | 10 |
| [buyer] ReqExt | 2.84 | 2.80 | 2.70 | 3.24 | 10 |
| Exchange latency: critical path, proxies in parallel | 4129.31 | 4136.55 | 3582.61 | 4629.30 | 10 |
| Exchange total computation: all parties summed | 8887.95 | 8929.47 | 7839.58 | 10054.69 | 10 |
|   buyer: own computation | 126.40 | 134.06 | 71.81 | 174.54 | 10 |
|   seller: own computation | 2793.38 | 2796.00 | 2366.99 | 3201.88 | 10 |
|   each proxy: own computation (mean) | 1193.33 | 1202.88 | 1031.83 | 1377.84 | 10 |

| size (KiB) | measured | paper (Table 4) |
|---|---:|---:|
| vk | 2.266 | 2.270 |
| pi_req | 26.811 | 26.079 |
| req | 33.311 | 32.579 |
| pi_advt | 86.255 | 85.913 |
| advt | 122.005 | 121.663 |
| pre-signature = signature | 6.532 | 6.530 |
| TDPKE pk | 3.250 |  |
| TDPKE ct | 32.500 |  |

Proof sizes: real LaZer proofs, this run.  
Per-party broadcast bytes per round: {'round1': 32, 'round2': 9761, 'round3': 6400}  
Other: {'rtt_ms': 0.0, 'seller_skips_adverify': False, 'N': 8, 't': 5, 'act': [1, 2, 3, 4, 5], 'attempts_mean': 2.9}
