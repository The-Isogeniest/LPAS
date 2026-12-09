# LPAS benchmark: profile `single` (end-to-end protocol, real proofs in every trial)

Machine: Intel(R) Core(TM) Ultra 7 258V (8 cores), Linux-6.18.58.1-microsoft-standard-WSL2-x86_64-with-glibc2.43, Python 3.14.4, numpy 2.3.5  
Mode: real; NIZK back end: LaZer (lin proofs, binarized ternary witnesses)  
Trials: 10 complete exchanges. Every proxy is timed separately; the latency assumes the proxies run in parallel on their own machines (per step: the slowest proxy), with an assumed RTT of 50.0 ms per message exchange. The total computation sums all parties.

| algorithm | mean (ms) | median (ms) | min (ms) | max (ms) | runs |
|---|---:|---:|---:|---:|---:|
| Setup (Pi.KeyGen), one-time | 1.25 | 1.17 | 1.04 | 2.05 | 10 |
| Gen_R (the statement/witness being sold), given | 0.35 | 0.30 | 0.27 | 0.68 | 10 |
| [buyer] ReqGen (incl. NIZK.Prove R_req) | 121.92 | 97.89 | 64.76 | 286.77 | 10 |
| [seller] AdGen (incl. ReqVerify and NIZK.Prove R_advt) | 1799.85 | 1608.72 | 1368.97 | 3147.62 | 10 |
| [proxy] ProxySign (incl. AdVerify) | 1213.02 | 1186.17 | 1062.43 | 1552.98 | 10 |
| [seller] Adapt (incl. ProxyPreVerify, AdVerify skipped) | 1.40 | 1.33 | 1.26 | 1.96 | 10 |
| [anyone] Verify final signature | 0.83 | 0.79 | 0.70 | 1.08 | 10 |
| [buyer] ProxyExt | 0.61 | 0.56 | 0.52 | 0.98 | 10 |
| [buyer] ReqExt | 3.22 | 3.00 | 2.73 | 4.97 | 10 |
| Exchange latency: critical path, proxies in parallel | 3290.86 | 3176.18 | 2720.31 | 5068.49 | 10 |
| Exchange total computation: all parties summed | 3140.86 | 3026.18 | 2570.31 | 4918.49 | 10 |
|   buyer: own computation | 125.76 | 102.51 | 68.37 | 290.92 | 10 |
|   seller: own computation | 1801.24 | 1610.11 | 1370.35 | 3148.94 | 10 |
|   proxy: own computation | 1213.02 | 1186.17 | 1062.43 | 1552.98 | 10 |

| size (KiB) | measured | paper (Table 4) |
|---|---:|---:|
| vk | 2.141 | 2.140 |
| pi_req | 26.700 | 25.849 |
| req | 32.950 | 32.099 |
| pi_advt | 86.159 | 85.840 |
| advt | 120.534 | 120.215 |
| pre-signature = signature | 6.282 | 6.280 |
| TDPKE pk | 3.125 |  |
| TDPKE ct | 31.250 |  |

Proof sizes: real LaZer proofs, this run.  
Other: {'rtt_ms': 50.0, 'seller_skips_adverify': True}
