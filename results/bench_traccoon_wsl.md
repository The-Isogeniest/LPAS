# LPAS benchmark: profile `traccoon`

Machine: Intel(R) Core(TM) Ultra 7 258V (8 cores), Linux-6.18.58.1-microsoft-standard-WSL2-x86_64-with-glibc2.43, Python 3.14.4, numpy 2.3.5  
Mode: real; NIZK back end: LaZer (lin proofs, binarized ternary witnesses)  
Trials: 30 (lattice algorithms), 3 (NIZK steps)

| algorithm | mean (ms) | median (ms) | min (ms) | max (ms) | runs |
|---|---:|---:|---:|---:|---:|
| ReqGen (total) | 427.77 | 440.34 | 317.77 | 525.20 | 3 |
|   ReqGen: TDPKE.LocalKeyGen | 3.16 | 3.33 | 2.78 | 3.38 | 3 |
|   ReqGen: NIZK.Prove(R_req) | 424.61 | 437.56 | 314.44 | 521.83 | 3 |
| ReqVerify (NIZK.Verify(R_req)) | 236.54 | 240.86 | 218.56 | 250.21 | 3 |
| AdGen (total) | 13819.05 | 14000.64 | 13136.05 | 14320.45 | 3 |
|   AdGen: ReqVerify | 230.98 | 228.64 | 219.86 | 244.44 | 3 |
|   AdGen: Gen_R + LocalPk + KeyAggr + TDPKE.Enc | 44.12 | 43.48 | 42.04 | 46.85 | 3 |
|   AdGen: NIZK.Prove(R_advt) | 13543.95 | 13729.96 | 12872.72 | 14029.17 | 3 |
| AdVerify (NIZK.Verify(R_advt)) | 9335.48 | 9356.19 | 8827.87 | 9822.37 | 3 |
| Setup (TS.KeyGen N=8, t=5 + TDPKE.Setup + crs) | 21.64 | 21.61 | 18.88 | 24.59 | 30 |
| Gen_R | 3.22 | 3.13 | 2.84 | 3.88 | 30 |
| Distributed ProxySign, 5 active proxies (all rounds, all parties, incl. restarts) | 177.24 | 172.23 | 150.72 | 236.58 | 30 |
|   ShareProxySign_1 per party per execution | 9.88 | 9.31 | 7.89 | 24.34 | 30 |
|   ShareProxySign_2 per party per execution | 9.18 | 8.94 | 7.78 | 17.25 | 30 |
|   ShareProxySign_3 per party per execution | 15.53 | 15.26 | 13.41 | 23.29 | 30 |
|   ProxySignCombine per execution | 4.04 | 3.96 | 3.58 | 5.44 | 30 |
| ProxyPreVerify (AS.PreVerify; AdVerify excluded) | 3.86 | 3.78 | 3.32 | 5.11 | 30 |
| Adapt (relation checks + AS.Adapt) | 6.34 | 6.30 | 5.58 | 7.38 | 30 |
| Verify (Pi.Verify) | 3.77 | 3.75 | 3.33 | 4.33 | 30 |
| ProxyExt (AS.Ext) | 6.51 | 6.38 | 5.58 | 8.78 | 30 |
| ReqExt (2x PartDec + DecAggr + checks) | 37.10 | 35.22 | 30.56 | 93.37 | 30 |
| TDPKE.Enc | 41.45 | 40.79 | 35.46 | 63.63 | 30 |

| size (KiB) | measured | paper (Table 4) |
|---|---:|---:|
| vk | 5.641 | 5.640 |
| pi_req | 45.000 | 43.585 |
| req | 78.750 | 77.335 |
| pi_advt | 187.470 | 187.164 |
| advt | 356.220 | 355.914 |
| pre-signature = signature | 30.470 | 30.470 |
| TDPKE pk | 16.875 |  |
| TDPKE ct | 151.875 |  |

Proof sizes: pi_req: real LaZer proofs, this run (mean of 3); pi_advt: real LaZer proofs, this run (mean of 3).  
Per-party broadcast bytes per round: {'round1': 31136, 'round2': 23713, 'round3': 31104}  
Other: {'N': 8, 't': 5, 'act': [1, 2, 3, 4, 5], 'attempts_mean': 1, 'attempts_max': 1, 'aborted_parties_total': 0}
