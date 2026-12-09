# LPAS benchmark: profile `single`

Machine: Intel(R) Core(TM) Ultra 7 258V (8 cores), Linux-6.18.58.1-microsoft-standard-WSL2-x86_64-with-glibc2.43, Python 3.14.4, numpy 2.3.5  
Mode: real; NIZK back end: LaZer (lin proofs, binarized ternary witnesses)  
Trials: 50 (lattice algorithms), 10 (NIZK steps)

| algorithm | mean (ms) | median (ms) | min (ms) | max (ms) | runs |
|---|---:|---:|---:|---:|---:|
| ReqGen (total) | 126.89 | 109.68 | 65.14 | 337.44 | 10 |
|   ReqGen: TDPKE.LocalKeyGen | 0.31 | 0.31 | 0.28 | 0.38 | 10 |
|   ReqGen: NIZK.Prove(R_req) | 126.58 | 109.38 | 64.76 | 337.16 | 10 |
| ReqVerify (NIZK.Verify(R_req)) | 52.00 | 51.03 | 50.19 | 55.50 | 10 |
| AdGen (total) | 1584.03 | 1549.59 | 1371.76 | 1859.30 | 10 |
|   AdGen: ReqVerify | 51.80 | 51.18 | 50.21 | 54.41 | 10 |
|   AdGen: Gen_R + LocalPk + KeyAggr + TDPKE.Enc | 3.89 | 3.89 | 3.70 | 4.12 | 10 |
|   AdGen: NIZK.Prove(R_advt) | 1528.35 | 1493.26 | 1317.00 | 1805.39 | 10 |
| AdVerify (NIZK.Verify(R_advt)) | 1141.07 | 1122.84 | 1010.00 | 1290.18 | 10 |
| Setup (Pi.KeyGen + TDPKE.Setup + crs) | 1.11 | 1.12 | 0.96 | 1.70 | 50 |
| Gen_R | 0.30 | 0.30 | 0.26 | 0.44 | 50 |
| TDPKE.Enc | 3.22 | 3.28 | 2.84 | 3.71 | 50 |
| ProxySign (AS.PreSign; AdVerify excluded) | 1.99 | 1.69 | 1.37 | 5.18 | 50 |
| ProxyPreVerify (AS.PreVerify; AdVerify excluded) | 0.79 | 0.78 | 0.67 | 1.86 | 50 |
| Adapt (relation checks + AS.Adapt) | 0.57 | 0.57 | 0.50 | 0.91 | 50 |
| Verify (Pi.Verify) | 0.77 | 0.78 | 0.67 | 1.01 | 50 |
| ProxyExt (AS.Ext) | 0.57 | 0.58 | 0.50 | 0.68 | 50 |
| ReqExt (2x PartDec + DecAggr + checks) | 3.13 | 3.05 | 2.68 | 10.11 | 50 |
| Pi.Sign (ordinary signature) | 1.82 | 1.61 | 1.33 | 4.26 | 50 |

| size (KiB) | measured | paper (Table 4) |
|---|---:|---:|
| vk | 2.141 | 2.140 |
| pi_req | 26.701 | 25.849 |
| req | 32.951 | 32.099 |
| pi_advt | 86.150 | 85.840 |
| advt | 120.525 | 120.215 |
| pre-signature = signature | 6.282 | 6.280 |
| TDPKE pk | 3.125 |  |
| TDPKE ct | 31.250 |  |

Proof sizes: pi_req: real LaZer proofs, this run (mean of 10); pi_advt: real LaZer proofs, this run (mean of 10).  
Other: {'presign_attempts_mean': 1.44}
