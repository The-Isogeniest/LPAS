"""
Generate the LaZer proof specifications (input of LaZer's
scripts/lin-codegen.sage) for the request and advertisement relations of
every parameter profile.

    python3 gen_specs.py            # writes specs/{req,advt}_{S,PN,TR}_params.py

To regenerate the C headers in params/ (needs SageMath >= 10.2 and a LaZer
checkout; the estimator prints MLWE/MSIS security levels on stderr):

    cd $LAZER_DIR/scripts
    sage lin-codegen.sage /path/to/specs/advt_S_params.py > /path/to/params/advt_S_params.h

The header records the proof-system ring (degree 64), the proof modulus and
LaZer's proof-size estimate ("// Proof size ~ ... KiB").  The estimate counts
ceil(log2 sigma + 2.5) bits per masked coefficient; real proofs are Huffman
coded and come out a few percent smaller (see results/).
"""
from __future__ import annotations

import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from params import PROFILES  # noqa: E402

TAGS = {"single": "S", "pinoniot": "PN", "traccoon": "TR"}


def req_spec(p) -> str:
    mu = p.k + p.l
    return f"""from math import sqrt
vname = "param"
deg = {p.n}
mod = {p.q}
dim = ({p.k},{2 * mu + 1})
wpart = [list(range({2 * mu})), [{2 * mu}]]
wl2 = [0, 1]
wbin = [1, 0]
wrej = [0, 0]
wlinf = 1
"""


def advt_spec(p) -> str:
    k, l, mu, n = p.k, p.l, p.k + p.l, p.n
    cols = 4 * mu + k * mu + l * mu + mu
    rows = 2 * k + l * mu + mu
    parts = [list(range(0, 2 * mu)), list(range(2 * mu, 4 * mu)),
             list(range(4 * mu, 4 * mu + k * mu)),
             list(range(4 * mu + k * mu, 4 * mu + k * mu + l * mu)),
             list(range(4 * mu + k * mu + l * mu, cols))]
    wl2 = [0, 0, math.sqrt(n * k * mu), math.sqrt(n * l * mu), math.sqrt(n * mu)]
    return f"""from math import sqrt
vname = "param"
deg = {n}
mod = {p.q}
dim = ({rows},{cols})
wpart = {parts}
wl2 = {wl2}
wbin = [1,1,0,0,0]
wrej = [0,0,0,0,0]
wlinf = 1
"""


if __name__ == "__main__":
    os.makedirs(os.path.join(HERE, "specs"), exist_ok=True)
    for name, p in PROFILES.items():
        tag = TAGS[name]
        for kind, fn in (("req", req_spec), ("advt", advt_spec)):
            path = os.path.join(HERE, "specs", f"{kind}_{tag}_params.py")
            with open(path, "w") as f:
                f.write(fn(p))
            print("wrote", path)
