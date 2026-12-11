# Classical setting: our construction vs TGT (`wsl_5of8`)

Ours: `classical/` (Intel(R) Core(TM) Ultra 7 258V). TGT: their code at commit e98b52a, measured with their own harness `built/run_bench.sh`. Both on the same machine; (t, n) runs with t + 1 active proxies, as in TGT's harness. Times are means in ms.

## Algorithms that do not depend on (t, n)

| algorithm | by | ours | TGT |
|---|---|---:|---:|
| ReqGen | buyer | 0.0473 | -- |
| AdGen | seller | 46.9 | 0.0634 |
| AdVerify | each proxy | 8.08 | 0.0938 |
| Adapt (without PreVerify) | seller | 0.000331 | 12.7 |
| ProxExt | proxies | 0.0149 | 0.0000200 |

TGT's ReqGen returns stmt, so it has no cost. Adapt is timed without PreVerify in both harnesses (TGT: Paillier decryption of r, then adaptation with wit + r).

## Per (t, n)

| (t, n) | active | pre-signing per proxy: ours | TGT ProxGen_c | Combine: ours | TGT | ReqExt: ours | TGT | TGT ProxGen with local networking | latency (compute): ours | TGT |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| (4, 8) | 5 | 0.0967 | 61.8 | 0.420 | 176 | 1.96 | 0.0443 | 1048 | 57.6 | 251 |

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
| (4, 8) | 3784 | 30040 |
