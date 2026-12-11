# Classical setting: our construction vs TGT (`wsl`)

Ours: `classical/` (Intel(R) Core(TM) Ultra 7 258V). TGT: their code at commit e98b52a, measured with their own harness `built/run_bench.sh`. Both on the same machine; (t, n) runs with t + 1 active proxies, as in TGT's harness. Times are means in ms.

## Algorithms that do not depend on (t, n)

| algorithm | by | ours | TGT |
|---|---|---:|---:|
| ReqGen | buyer | 0.0497 | -- |
| AdGen | seller | 48.6 | 0.0662 |
| AdVerify | each proxy | 8.39 | 0.0960 |
| Adapt (without PreVerify) | seller | 0.000285 | 12.5 |
| ProxExt | proxies | 0.0160 | 0.0000203 |

TGT's ReqGen returns stmt, so it has no cost. Adapt is timed without PreVerify in both harnesses (TGT: Paillier decryption of r, then adaptation with wit + r).

## Per (t, n)

| (t, n) | active | pre-signing per proxy: ours | TGT ProxGen_c | Combine: ours | TGT | ReqExt: ours | TGT | TGT ProxGen with local networking | latency (compute): ours | TGT |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| (2, 3) | 3 | 0.0756 | 59.6 | 0.273 | 114 | 2.06 | 0.0263 | 882 | 59.1 | 186 |
| (3, 5) | 4 | 0.0869 | 68.0 | 0.348 | 148 | 2.06 | 0.0354 | 987 | 59.4 | 229 |
| (7, 10) | 8 | 0.131 | 60.9 | 0.636 | 270 | 2.06 | 0.0715 | 1230 | 59.5 | 343 |
| (14, 20) | 15 | 0.205 | 72.9 | 1.12 | 483 | 2.06 | 0.143 | 1711 | 60.0 | 569 |
| (16, 30) | 17 | 0.229 | 100 | 1.27 | 546 | 2.06 | 0.162 | 1839 | 60.3 | 660 |
| (20, 30) | 21 | 0.270 | 105 | 1.54 | 662 | 2.06 | 0.211 | 2137 | 60.5 | 779 |
| (21, 40) | 22 | 0.282 | 133 | 1.61 | 698 | 2.06 | 0.218 | 2515 | 60.6 | 844 |
| (27, 40) | 28 | 0.346 | 223 | 2.07 | 885 | 2.06 | 0.286 | 3521 | 61.1 | 1121 |
| (30, 40) | 31 | 0.377 | 179 | 2.24 | 977 | 2.06 | 0.329 | 4435 | 61.3 | 1169 |

Per proxy: our pre-signing rounds 1-3 per proxy vs TGT's ProxGen_c (party 1's compute in algo_prox_gen: Sparkle rounds, Paillier encryption of r_i with its Pi_log* proof, CWE). TGT's ProxGen is their wall time with t + 1 threads and their local HTTP manager, including the staggered start of 50 ms per party in their harness; we have no counterpart. Latency is the sum over the critical path of the algorithms both harnesses time (one AdVerify and one proxy, as proxies run in parallel); PreVerify and Verify are left out of both.

## Sizes (bytes)

| object | ours | TGT |
|---|---:|---:|
| request | 130 | 33 |
| advertisement | 2997 | 449 |
| messages sent by each proxy | 99 | 5685 |
| proxy output to the seller | 65 | 866 |
| signature (on chain) | 65 | 65 |
| sent to the buyer | 32 | 34·(t+1) + 32 |

TGT: Paillier modulus 3072 bits; each proxy's round-4 message carries a Paillier ciphertext (768 B) and a Π_log* proof (4666 B) from paillier-zk, and a CWE ciphertext (81 B). TGT's per-exchange DKG for the blinding factor is excluded from their harness and from this table. These are the sizes of TGT's implementation; the paper table uses compact encodings, with which each proxy sends 3185 B (Pi_log*: 2285 B) and the CWE ciphertext, which is not part of the construction in their paper, is left out.

| (t, n) | total per exchange: ours | TGT |
|---|---:|---:|
| (2, 3) | 3586 | 18602 |
| (3, 5) | 3685 | 24321 |
| (7, 10) | 4081 | 47197 |
| (14, 20) | 4774 | 87230 |
| (16, 30) | 4972 | 98668 |
| (20, 30) | 5368 | 121544 |
| (21, 40) | 5467 | 127263 |
| (27, 40) | 6061 | 161577 |
| (30, 40) | 6358 | 178734 |

## Check: TGT's harness on this machine vs their Table 1 (ms)

| (t, n) | AdGen: here | paper | AdVerify: here | paper | ProxGen: here | paper | ProxGen_Compute: here | paper | Combine: here | paper | Adapt: here | paper | ReqExt: here | paper |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| (2, 3) | 0.0629 | 0.0676 | 0.0938 | 0.105 | 882 | 870 | 59.6 | 34.0 | 114 | 67.0 | 12.5 | 10.0 | 0.0263 | 0.0311 |
| (3, 5) | 0.0706 | 0.0496 | 0.0912 | 0.0769 | 987 | 970 | 68.0 | 35.0 | 148 | 87.0 | 12.5 | 10.0 | 0.0354 | 0.0416 |
| (7, 10) | 0.0629 | 0.0499 | 0.0930 | 0.0874 | 1230 | 1280 | 60.9 | 35.0 | 270 | 160 | 12.4 | 10.0 | 0.0715 | 0.0861 |
| (14, 20) | 0.0623 | 0.0483 | 0.0933 | 0.0725 | 1711 | 1690 | 72.9 | 35.0 | 483 | 290 | 12.7 | 10.0 | 0.143 | 0.169 |
| (16, 30) | 0.0629 | 0.0490 | 0.0938 | 0.0802 | 1839 | 1790 | 100 | 34.0 | 546 | 320 | 12.6 | 10.0 | 0.162 | 0.190 |
| (20, 30) | 0.0629 | 0.0519 | 0.0926 | 0.0772 | 2137 | 2010 | 105 | 35.0 | 662 | 390 | 12.6 | 10.0 | 0.211 | 0.243 |
| (21, 40) | 0.0738 | 0.0473 | 0.102 | 0.0725 | 2515 | 2030 | 133 | 35.0 | 698 | 410 | 12.5 | 10.0 | 0.218 | 0.253 |
| (27, 40) | 0.0664 | 0.0477 | 0.103 | 0.0725 | 3521 | 2380 | 223 | 35.0 | 885 | 520 | 12.4 | 10.0 | 0.286 | 0.336 |
| (30, 40) | 0.0714 | 0.0477 | 0.101 | 0.0731 | 4435 | 2540 | 179 | 35.0 | 977 | 580 | 12.6 | 10.0 | 0.329 | 0.524 |

Their paper (Apple M3 Max, 16 cores) says t proxies participate; their harness (`sparkle_test bench`) spawns parties 1..t+1, so the configuration (t, n) runs with t + 1 proxies, and we do the same for ours.

