# LPAS benchmark: profile `single` (end-to-end protocol, real proofs in every trial)

Machine: Intel(R) Core(TM) Ultra 7 258V (8 cores), Linux-6.18.58.1-microsoft-standard-WSL2-x86_64-with-glibc2.43, Python 3.14.4, numpy 2.3.5  
Mode: real; NIZK back end: LaZer (lin proofs, binarized ternary witnesses)  
Trials: 10 complete exchanges. Every proxy is timed separately; the latency assumes the proxies run in parallel on their own machines (per step: the slowest proxy), with an assumed RTT of 0.0 ms per message exchange. The total computation sums all parties.

| algorithm | mean (ms) | median (ms) | min (ms) | max (ms) | runs |
|---|---:|---:|---:|---:|---:|
| Setup (Pi.KeyGen), one-time | 1.25 | 1.21 | 1.03 | 1.74 | 10 |
| Gen_R (the statement/witness being sold), given | 0.35 | 0.30 | 0.27 | 0.75 | 10 |
| [buyer] ReqGen (incl. NIZK.Prove R_req) | 102.61 | 85.06 | 65.88 | 191.36 | 10 |
| [seller] AdGen (incl. ReqVerify and NIZK.Prove R_advt) | 1568.33 | 1526.47 | 1409.75 | 1937.43 | 10 |
| [proxy] ProxySign (incl. AdVerify) | 1148.11 | 1129.69 | 1060.79 | 1287.76 | 10 |
| [seller] Adapt (incl. ProxyPreVerify with AdVerify) | 1160.19 | 1156.94 | 1055.24 | 1246.57 | 10 |
| [anyone] Verify final signature | 0.88 | 0.83 | 0.72 | 1.11 | 10 |
| [buyer] ProxyExt | 0.61 | 0.57 | 0.54 | 0.81 | 10 |
| [buyer] ReqExt | 2.98 | 2.90 | 2.76 | 3.29 | 10 |
| Exchange latency: critical path, proxies in parallel | 3983.69 | 3913.03 | 3629.23 | 4667.20 | 10 |
| Exchange total computation: all parties summed | 3983.69 | 3913.03 | 3629.23 | 4667.20 | 10 |
|   buyer: own computation | 106.19 | 88.57 | 69.19 | 194.69 | 10 |
|   seller: own computation | 2728.52 | 2693.81 | 2473.09 | 3184.01 | 10 |
|   proxy: own computation | 1148.11 | 1129.69 | 1060.79 | 1287.76 | 10 |

| size (KiB) | measured | paper (Table 4) |
|---|---:|---:|
| vk | 2.141 | 2.140 |
| pi_req | 26.701 | 25.849 |
| req | 32.951 | 32.099 |
| pi_advt | 86.157 | 85.840 |
| advt | 120.532 | 120.215 |
| pre-signature = signature | 6.282 | 6.280 |
| TDPKE pk | 3.125 |  |
| TDPKE ct | 31.250 |  |

Proof sizes: real LaZer proofs, this run.  
Other: {'rtt_ms': 0.0, 'seller_skips_adverify': False}
