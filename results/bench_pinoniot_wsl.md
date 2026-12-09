# LPAS benchmark: profile `pinoniot`

Machine: Intel(R) Core(TM) Ultra 7 258V (8 cores), Linux-6.18.58.1-microsoft-standard-WSL2-x86_64-with-glibc2.43, Python 3.14.4, numpy 2.3.5  
Mode: real; NIZK back end: LaZer (lin proofs, binarized ternary witnesses)  
Trials: 40 (lattice algorithms), 10 (NIZK steps)

| algorithm | mean (ms) | median (ms) | min (ms) | max (ms) | runs |
|---|---:|---:|---:|---:|---:|
| ReqGen (total) | 104.02 | 94.16 | 65.35 | 158.13 | 10 |
|   ReqGen: TDPKE.LocalKeyGen | 0.29 | 0.29 | 0.27 | 0.32 | 10 |
|   ReqGen: NIZK.Prove(R_req) | 103.73 | 93.88 | 65.08 | 157.86 | 10 |
| ReqVerify (NIZK.Verify(R_req)) | 52.26 | 51.46 | 50.80 | 56.24 | 10 |
| AdGen (total) | 1601.36 | 1596.60 | 1302.77 | 2060.73 | 10 |
|   AdGen: ReqVerify | 52.67 | 51.65 | 50.66 | 60.53 | 10 |
|   AdGen: Gen_R + LocalPk + KeyAggr + TDPKE.Enc | 3.78 | 3.77 | 3.70 | 3.92 | 10 |
|   AdGen: NIZK.Prove(R_advt) | 1544.90 | 1541.14 | 1248.20 | 2005.95 | 10 |
| AdVerify (NIZK.Verify(R_advt)) | 1148.76 | 1129.15 | 1019.23 | 1343.60 | 10 |
| Setup (TS.KeyGen N=8, t=5 + TDPKE.Setup + crs) | 10.07 | 10.07 | 9.62 | 10.79 | 40 |
| Gen_R | 0.29 | 0.29 | 0.27 | 0.34 | 40 |
| Distributed ProxySign, 5 active proxies (all rounds, all parties, incl. restarts) | 184.10 | 172.63 | 47.00 | 633.80 | 40 |
|   ShareProxySign_1 per party per execution | 1.40 | 1.40 | 1.32 | 1.49 | 40 |
|   ShareProxySign_2 per party per execution | 2.81 | 2.83 | 2.48 | 3.25 | 40 |
|   ShareProxySign_3 per party per execution | 5.70 | 5.67 | 5.40 | 6.09 | 40 |
|   ProxySignCombine per execution | 0.36 | 0.22 | 0.06 | 0.94 | 40 |
| ProxyPreVerify (AS.PreVerify; AdVerify excluded) | 0.76 | 0.75 | 0.70 | 0.97 | 40 |
| Adapt (relation checks + AS.Adapt) | 0.55 | 0.54 | 0.51 | 0.75 | 40 |
| Verify (Pi.Verify) | 0.74 | 0.74 | 0.68 | 0.86 | 40 |
| ProxyExt (AS.Ext) | 0.54 | 0.53 | 0.51 | 0.59 | 40 |
| ReqExt (2x PartDec + DecAggr + checks) | 2.86 | 2.82 | 2.67 | 3.56 | 40 |
| TDPKE.Enc | 3.02 | 3.00 | 2.90 | 3.37 | 40 |

| size (KiB) | measured | paper (Table 4) |
|---|---:|---:|
| vk | 2.266 | 2.270 |
| pi_req | 26.822 | 26.079 |
| req | 33.322 | 32.579 |
| pi_advt | 86.247 | 85.913 |
| advt | 121.997 | 121.663 |
| pre-signature = signature | 6.532 | 6.530 |
| TDPKE pk | 3.250 |  |
| TDPKE ct | 32.500 |  |

Proof sizes: pi_req: real LaZer proofs, this run (mean of 10); pi_advt: real LaZer proofs, this run (mean of 10).  
Per-party broadcast bytes per round: {'round1': 32, 'round2': 9761, 'round3': 6400}  
Other: {'N': 8, 't': 5, 'act': [1, 2, 3, 4, 5], 'attempts_mean': 3.7, 'attempts_max': 13, 'aborted_parties_total': 167}
