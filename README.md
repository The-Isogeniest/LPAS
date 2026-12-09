# LPAS: Lattice-Based Proxy Adaptor Signatures 



Python implementation of the proposed LPAS in the paper
. It covers all three instantiations of the paper:
* single-proxy LPAS;
* threshold LPAS over Pino–Niot;
* threshold LPAS over TRaccoon.

All three come with the lattice TDPKE and real NIZK proofs from LaZer.

## Protocol overview

![LPAS protocol as a sequence diagram](docs/protocol_sequence.png)

1. The buyer posts a request and delegates to the proxies.
2. The seller answers with an advertisement: the witness, encrypted to the buyer and the seller,
   with a proof.
3. The proxies check both proofs and pre-sign. In the threshold instantiations, t of the N proxies
   do this together in three rounds.
4. The seller completes the signature, which pays it.
5. From the pre-signature and the signature the proxies extract the seller's secret wit′, and with
   it the buyer decrypts the witness.


## 1. Requirements

* Ubuntu 24.04 or later, or another x86-64 Linux with gcc 13 or later, and the system Python 3
  (version 3.1 or later). first so that the
  system Python is used.
* The LaZer library for the real NIZK proofs, built with the commands below.

Install the packages and build LaZer once, which takes a few minutes:

```bash
sudo apt install build-essential cmake git unzip libgmp-dev libmpfr-dev python3-dev python3-numpy python3-cffi
LAZER_DIR=$HOME/lazer bash nizk_lazer/build_lazer.sh
```

In every new terminal:

```bash

export LAZER_DIR=$HOME/lazer LD_LIBRARY_PATH=$HOME/lazer
```

## 2. Run the protocol

```bash
python3 tests.py                                     # checks all algorithms of the three instantiations
python3 demo.py                                      # one full exchange, single-proxy LPAS
python3 demo.py --profile pinoniot --N 8 --t 5       # threshold LPAS over Pino–Niot
LPAS_TR_REAL_ADVT=1 python3 demo.py --profile traccoon --N 8 --t 5   # TRaccoon 
```

A full exchange runs:
1. ReqGen;
2. AdGen;
3. AdVerify and ProxySign;
4. Adapt;
5. Verify;
6. ProxyExt and ReqExt.


The demo has two more options:
* `--show` prints every object: request, advertisement, proofs, pre-signature, signature and
  witnesses.
* `--dump DIR` saves every object to a file.

## 3. Measure

```bash
LPAS_HOST_LABEL=mine taskset -c 0 bash run_all.sh real
```

This runs everything single-threaded on one core, generating and verifying every proof. It
takes about 25 minutes. The summary goes to `results/REPORT_mine.md`, and the raw data to
`results/` and `nizk_lazer/results/`.

`bash run_all.sh recorded` is faster: it measures everything except the proofs. The proof times
and sizes are taken from an earlier `real` run.

The measurements used in the paper are already included, under the label `wsl`
(`results/REPORT_wsl.md`).

The previous command can be used to reproduce the measurement results given in the paper (Table 5)


