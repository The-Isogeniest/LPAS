# NIZK proofs for LPAS with LaZer

This folder holds everything for the NIZKAoK of the paper (§3):

* the proof statements;
* the LaZer proof-system parameters;
* build scripts;
* the measurement script and its results.

The proofs are LaZer's "lin" proofs (Lyubashevsky–Nguyen–Plançon style). Each relation is written
as one linear system A·w + t = 0 over R_q = Z_q[x]/(x^n+1), with norm constraints on the blocks of
the witness w.

## The two relations

**Request, R_req.** Statement pk_B; witness sk_B = (s_B, η_B) ∈ T^{l+k}.

```
rows (k):   Ā (b1_s − b2_s) + (b1_η − b2_η) − pk_B = 0
columns:    b1 (l+k) | b2 (l+k) | dummy (1)          sk_B = b1 − b2,  b1, b2 binary
norms:      b1, b2 binary;  dummy block (zero) with l2 bound 1 (LaZer needs one l2 block)
```

**Advertisement, R_advt.**
* Statement: (stmt, stmt′, pk_B, pk_S = stmt′, ct = (C1, c2)).
* Witness: wit, wit′, and the encryption randomness (Y, E1, e2).

```
rows:  A wit  − stmt  = 0                                     (k)
       A wit′ − stmt′ = 0                                     (k)
       Āᵀ Y_j + E1_j − C1_j = 0                     j < μ     (l·μ)
       (pk_B + pk_S)ᵀ Y_j + e2_j + Δ·wit_j − c2_j = 0   j < μ     (μ)
columns: wb1 | wb2 | pb1 | pb2 (μ each) | Y (k·μ) | E1 (l·μ) | e2 (μ)
norms:   wit = wb1 − wb2, wit′ = pb1 − pb2 with binary blocks (proves ternary);
         ‖Y‖₂ ≤ √(n·k·μ), ‖E1‖₂ ≤ √(n·l·μ), ‖e2‖₂ ≤ √(n·μ)
```

Notes:
* A = [Ā | I_k], μ = k + l, Δ = ⌊q/3⌋.
* pk_S = LocalPk(wit′) holds because pk_S = stmt′ is proven in row 2.
* The single-proxy advertisement system has 48 rows and 104 columns of ring elements.
* The code that builds these systems from protocol objects is `lazer_backend.py`.
* The protocol calls it through `nizk.get_nizk()`.

## Files

| file | purpose |
|---|---|
| `gen_specs.py` | writes `specs/{req,advt}_{S,PN,TR}_params.py` from `../params.py` |
| `specs/` | inputs of LaZer's `scripts/lin-codegen.sage` (dimensions, block partition, norms) |
| `params/` | generated C headers: proof ring (degree 64), proof modulus, LaZer's size estimate |
| `results/codegen_logs/` | lattice-estimator output (MLWE/MSIS security of the proof system) |
| `build_lazer.sh` | builds LaZer (core + Python module) and compiles `params/` into `build/` (req/advt for S and PN, req for TR) |
| `setup_toolchain_noroot.sh` | gcc 13 / GMP / MPFR / cmake from conda-forge, no root needed |
| `build_params.py` | compiles the headers into CFFI modules (`build/_<name>_cffi*.so`) |
| `lazer_backend.py` | `LazerNIZK`: prove/verify for R_req and R_advt |
| `measure_nizk.py` | N fresh-statement runs, appends to `results/nizk_runs_<profile>_<host>.jsonl` |
| `results/summary.json` | aggregated sizes and times used by `../bench.py` |

## Building

Requirements:
* x86-64 Linux with AES-NI;
* gcc/g++ ≥ 13, make, git, cmake;
* GMP and MPFR headers;
* Python ≥ 3.10 with cffi and numpy.

**AVX-512 is not needed.** Only LaZer's optional LaBRADOR and lattice-hash back ends use it, and
LPAS uses neither. The build script skips them.

```bash
# Ubuntu with root:
sudo apt install build-essential cmake git unzip libgmp-dev libmpfr-dev python3-dev python3-cffi
bash nizk_lazer/build_lazer.sh                       # clones LaZer into nizk_lazer/lazer

# without root (e.g. a VM with gcc 11 and no GMP headers):
bash nizk_lazer/setup_toolchain_noroot.sh && source $HOME/lzenv.sh
LAZER_DIR=$HOME/lazer bash nizk_lazer/build_lazer.sh

export LAZER_DIR=...   LD_LIBRARY_PATH=$LAZER_DIR       # as printed by the script
python3 tests.py                                     # now uses real proofs
python3 nizk_lazer/measure_nizk.py --profile single --runs 100
```

Regenerating `params/` needs SageMath ≥ 10.2:

```bash
cd $LAZER_DIR/scripts && sage lin-codegen.sage <spec.py> > <header.h>
```

## Measured proofs (fresh statements, all verified)

Measured with `measure_nizk.py` on the author's laptop: Intel Core Ultra 7 258V, WSL2,
Python 3.14.4, single-threaded and pinned to one core. Sizes are mean ± standard deviation, and
times are medians.

| | proofs | π_req (KiB) | π_advt (KiB) | prove req / advt (s) | verify req / advt (s) |
|---|---:|---:|---:|---:|---:|
| single | 100 | 26.697 ± 0.011 | 86.154 ± 0.020 | 0.101 / 1.387 | 0.051 / 1.060 |
| Pino–Niot | 100 | 26.815 ± 0.010 | 86.251 ± 0.023 | 0.100 / 1.460 | 0.052 / 1.094 |
| TRaccoon | 10 | 44.985 ± 0.019 | 187.510 ± 0.025 | 0.354 / 11.110 | 0.209 / 8.613 |
| LaZer estimate (header), single / PN / TR | | 27.770 / 27.895 / 46.941 | 90.289 / 90.398 / 196.928 | | |
| paper Table 4, single / PN / TR | | 25.849 / 26.079 / 43.585 | 85.840 / 85.913 / 187.164 | | |

How to read the table:
* Times are full NIZK.Prove / NIZK.Verify costs: LaZer state initialisation, statement set-up
  and proof.
* Prove and verify are separate calls; the verifier gets only the proof bytes and the public
  statement.
* Real proofs are Huffman coded, so their length varies slightly from proof to proof. They come
  out 4–5 % below LaZer's estimate.

**TRaccoon.**
* The statement modulus is 54 bits, so LaZer's proof modulus becomes 79 bits for R_req and
  82 bits for R_advt (two 64-bit limbs).
* The advertisement statement has 55 × 126 ring elements of degree 512.
  * The prover state alone takes 1.3 GB, and a proof needs about 10–12 GB of memory in total.
  * On an 8 GB machine the prover is killed by the out-of-memory handler.
* The real TRaccoon π_advt is 187.51 KiB (range 187.48–187.57 KiB over 10 proofs). This is
  0.35 KiB above Table 4 and 4.8 % below LaZer's estimate.
* Real TRaccoon advertisement proofs are opt-in, because of the memory requirement:

```bash
python3 nizk_lazer/build_params.py advt_TR_params          # once
export LPAS_TR_REAL_ADVT=1                                  # use it (run_all.sh real sets it)
python3 nizk_lazer/measure_nizk.py --profile traccoon --runs 10
```

  Without the variable, TRaccoon's R_advt uses the reference stand-in (not zero-knowledge).

Under WSL, raise the memory limit in `C:\Users\<you>\.wslconfig` and then run `wsl --shutdown`:

```
[wsl2]
memory=24GB
swap=16GB
```

Use about 75 % of the laptop's RAM for `memory`; check the result with `free -g`.

**Gap to Table 4.**
* The measured proofs are about 0.3 KiB larger for π_advt (TRaccoon: 187.51 against 187.164) and
  0.7–1.4 KiB larger for π_req (TRaccoon: 44.99 against 43.585).
* Repeated proofs vary by only about 0.02 KiB, so the gap is systematic.
* Likely causes:
  * a different LaZer version;
  * the extra zero "dummy" block in R_req, which LaZer needs for an all-binary witness.
