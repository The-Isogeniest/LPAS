"""
Parameter sets for LPAS and its threshold variants (paper: Table 3 and
Appendix G).

Three profiles are provided:

    single     single-proxy LPAS                (n,k,l) = (256,4,4), q ~ 2^25
    pinoniot   threshold LPAS over Pino-Niot    (n,k,l) = (256,4,4), q ~ 2^26, N <= 8
    traccoon   threshold LPAS over TRaccoon     (n,k,l) = (512,5,4), q ~ 2^54, N <= 1024

The norm bounds are taken from Appendix G (they are given there as base-2
logarithms with four decimals).  `derived_bounds()` recomputes them from the
formulas of Appendix G so that the two can be compared (see `python3
params.py`).

All profiles use the common-modulus TDPKE of Section 7 / Appendix E:
q_E = q and A_E = A-bar (expanded from the same public seed), so that the
seller's local TDPKE key pk_S = A-bar wit'_1 + wit'_2 equals stmt'.
"""
from __future__ import annotations

import math
import os
from dataclasses import dataclass
from functools import cached_property
from typing import Optional

LAMBDA = 128                 # target classical security (bits)
SEED_BYTES = LAMBDA // 8     # public seeds are lambda bits (16 bytes)
MAX_REJ_TRIES = 1000         # safety cap on rejection-sampling restarts


@dataclass(frozen=True)
class Params:
    name: str
    n: int                    # ring degree
    k: int                    # rows of A-bar
    l: int                    # columns of A-bar
    q: int                    # common modulus (signature, relation, TDPKE)
    omega: int                # challenge weight: c has omega coefficients in {-1,1}
    nu_b: int                 # bits dropped from the verification key
    nu_w: int                 # bits dropped from the commitment
    scheme: str               # 'single' | 'pinoniot' | 'traccoon'
    N_max: int                # maximal number of proxies
    log2_sigma_w_tilde: float # pre-signing (masking) width, per party in the threshold case
    log2_B_presign: float     # B_presign = B_proxysign (Appendix G)
    log2_B_sign: float        # B_sign (Appendix G)
    log2_B_MSIS: float        # B_MSIS (Appendix G, informational)
    resp_bits: int            # signed bits per response coefficient (App. G)
    M_s: float = 1.3          # rejection parameter for ordinary signing
    M_ps: float = 1.3         # rejection parameter for (single-proxy) pre-signing
    log2_sigma_b: Optional[float] = None    # TRaccoon key width (sigma_b)
    # Pino-Niot: the paper gives max_t sigma_{w,t} and max_t sqrt(t) sigma_{w,t}
    log2_pn_sigma_max: Optional[float] = None
    log2_pn_sqrt_t_sigma_max: Optional[float] = None
    pn_p_acc: float = 0.25    # Pino-Niot: overall pre-signing acceptance probability
    # names of the LaZer proof-parameter files (nizk_lazer/params/<name>.h)
    lazer_req: Optional[str] = None
    lazer_advt: Optional[str] = None
    # R_advt parameters that need a lot of memory (TRaccoon, about 8-12 GB);
    # used only when the environment variable LPAS_TR_REAL_ADVT=1 is set
    lazer_advt_large: Optional[str] = None
    # proof sizes reported in Table 4 of the paper (KiB), for comparison only
    paper_pi_req_kib: Optional[float] = None
    paper_pi_advt_kib: Optional[float] = None

    # ------------------------------------------------------------------
    # derived quantities
    # ------------------------------------------------------------------
    @property
    def m(self) -> int:
        """Dimension n(k+l) of the signing secret / response."""
        return self.n * (self.k + self.l)

    @property
    def mu(self) -> int:
        """TDPKE message length mu = k + l (messages are witnesses in T^{l+k})."""
        return self.k + self.l

    @property
    def q_b(self) -> int:
        return self.q >> self.nu_b

    @property
    def q_w(self) -> int:
        return self.q >> self.nu_w

    @property
    def delta(self) -> int:
        """TDPKE scaling factor Delta = floor(q_E / 3)."""
        return self.q // 3

    @property
    def sigma_w_tilde(self) -> float:
        return 2.0 ** self.log2_sigma_w_tilde

    @property
    def sigma_w(self) -> float:
        """Ordinary-signing width sigma_w = sigma_w_tilde + e^{-1/4} (App. G)."""
        return self.sigma_w_tilde + math.exp(-0.25)

    @property
    def sigma_b(self) -> Optional[float]:
        return None if self.log2_sigma_b is None else 2.0 ** self.log2_sigma_b

    @property
    def B_wit(self) -> float:
        """Euclidean bound for a ternary relation witness: sqrt(n(k+l))."""
        return math.sqrt(self.m)

    # The bounds are evaluated with the exact formulas of Appendix G; they
    # agree with the values printed in the paper (log2 to four decimals),
    # see `python3 params.py`.  Using the exact values matters for
    # B_sign = max(B_ord, B_proxysign + B_wit), whose +B_wit is invisible at
    # four decimals, and for the check B_MSIS < (q-1)/2 of TRaccoon.
    @cached_property
    def B_presign(self) -> float:
        return self.derived_bounds()["B_proxysign"]

    @cached_property
    def B_sign(self) -> float:
        return self.derived_bounds()["B_sign"]

    @cached_property
    def B_MSIS(self) -> float:
        return self.derived_bounds()["B_MSIS"]

    @property
    def R_rnd(self) -> float:
        return (self.omega * 2 ** self.nu_b + 2 ** (self.nu_w + 1)) * math.sqrt(self.n * self.k)

    @property
    def is_threshold(self) -> bool:
        return self.scheme in ("pinoniot", "traccoon")

    # ------------------------------------------------------------------
    # Pino-Niot rejection parameters for an active set of size a
    # ------------------------------------------------------------------
    def pn_M(self, a: int) -> float:
        """M_a = p_acc^{-1/a}, so that a parties accept jointly w.p. p_acc."""
        return (1.0 / self.pn_p_acc) ** (1.0 / a)

    def pn_sigma(self, a: int) -> float:
        """
        Per-party masking width sigma_{w,a}.

        Appendix G only states the two maxima max_t sigma_{w,t} = 2^16.5560
        and max_t sqrt(t) sigma_{w,t} = 2^17.74497.  We take the largest
        width compatible with both, sigma_{w,a} = min(2^16.556,
        2^17.74497 / sqrt(a)), which keeps the aggregated response under
        B_presign for every a <= N_max (it reproduces the stated maxima at
        a = 5 and a = 6).
        """
        return min(2.0 ** self.log2_pn_sigma_max,
                   2.0 ** self.log2_pn_sqrt_t_sigma_max / math.sqrt(a))

    # ------------------------------------------------------------------
    def derived_bounds(self, t: Optional[int] = None) -> dict:
        """Recompute the Appendix G bound formulas (for comparison)."""
        sq_m = math.sqrt(self.m)
        e14 = math.exp(0.25)
        R = self.R_rnd
        if self.scheme == "single":
            Bps = e14 * self.sigma_w_tilde * sq_m + R
            Bord = e14 * self.sigma_w * sq_m + R
        elif self.scheme == "pinoniot":
            Bps = e14 * 2.0 ** self.log2_pn_sqrt_t_sigma_max * sq_m + R
            Bord = 0.0
        else:
            tt = self.N_max if t is None else t
            Bps = e14 * (self.omega * self.sigma_b + math.sqrt(tt) * self.sigma_w_tilde) * sq_m + R
            Bord = 0.0
        Bsign = max(Bord, Bps + self.B_wit)
        Bmsis = max(2 * (Bsign + math.sqrt(self.omega) + R),
                    Bsign + Bps + 2 ** (self.nu_w + 2) * math.sqrt(self.n * self.k) + self.B_wit)
        return {"B_proxysign": Bps, "B_sign": Bsign, "B_MSIS": Bmsis}

    def check(self) -> list[str]:
        """Sanity checks that the paper states for these parameters."""
        problems = []
        q, n = self.q, self.n
        if (q - 1) % (2 * n):
            problems.append("q != 1 mod 2n")
        for nu in (self.nu_b, self.nu_w):
            if (q >> nu) != (q + (1 << (nu - 1))) >> nu:
                problems.append(f"rounding condition fails for nu={nu}")
        if not self.B_MSIS < (q - 1) / 2:
            problems.append("B_MSIS >= (q-1)/2")
        if not 2 * n * self.mu + 1 < self.delta / 2:
            problems.append("TDPKE correctness 2 n mu + 1 < Delta/2 fails")
        if 2 ** self.nu_w <= self.omega * (2 ** self.nu_b - 1):
            problems.append("hint coefficients may leave {-1,0,1}")
        return problems


PROFILES: dict[str, Params] = {
    "single": Params(
        name="single", n=256, k=4, l=4, q=33_426_433, omega=60,
        nu_b=8, nu_w=14, scheme="single", N_max=1,
        log2_sigma_w_tilde=16.46983,
        log2_B_presign=22.7001, log2_B_sign=22.7001, log2_B_MSIS=23.9941,
        resp_bits=24, M_s=1.3, M_ps=1.3,
        lazer_req="req_S_params", lazer_advt="advt_S_params",
        paper_pi_req_kib=25.849, paper_pi_advt_kib=85.840,
    ),
    "pinoniot": Params(
        name="pinoniot", n=256, k=4, l=4, q=63_379_457, omega=60,
        nu_b=8, nu_w=14, scheme="pinoniot", N_max=8,
        log2_sigma_w_tilde=16.5560,
        log2_B_presign=23.7700, log2_B_sign=23.7700, log2_B_MSIS=24.9175,
        resp_bits=25,
        log2_pn_sigma_max=16.5560, log2_pn_sqrt_t_sigma_max=17.74497,
        lazer_req="req_PN_params", lazer_advt="advt_PN_params",
        paper_pi_req_kib=26.079, paper_pi_advt_kib=85.913,
    ),
    "traccoon": Params(
        name="traccoon", n=512, k=5, l=4, q=17_983_955_781_296_129, omega=44,
        nu_b=36, nu_w=42, scheme="traccoon", N_max=1024,
        log2_sigma_w_tilde=40.1057,
        log2_B_presign=51.7916, log2_B_sign=51.7916, log2_B_MSIS=52.9976,
        resp_bits=53, log2_sigma_b=20.0,
        # R_req: real LaZer proof (79-bit proof modulus).  R_advt (82-bit proof modulus,
        # 55 x 126 statement over degree 512) needs roughly 8-12 GB of memory, so it is
        # opt-in: build advt_TR_params and set LPAS_TR_REAL_ADVT=1.  Otherwise the protocol
        # uses the stand-in for R_advt and LaZer's size estimate.
        lazer_req="req_TR_params", lazer_advt=None, lazer_advt_large="advt_TR_params",
        paper_pi_req_kib=43.585, paper_pi_advt_kib=187.164,
    ),
}

ALIASES = {"s": "single", "single-proxy": "single", "pn": "pinoniot",
           "pino-niot": "pinoniot", "tr": "traccoon"}


def get_params(name: Optional[str] = None) -> Params:
    """Return a profile by name (default: $LPAS_PROFILE or 'single')."""
    name = (name or os.environ.get("LPAS_PROFILE", "single")).lower()
    name = ALIASES.get(name, name)
    if name not in PROFILES:
        raise ValueError(f"unknown profile {name!r}; choose one of {sorted(PROFILES)}")
    return PROFILES[name]


if __name__ == "__main__":
    for p in PROFILES.values():
        d = p.derived_bounds()
        print(f"[{p.name}] n={p.n} (k,l)=({p.k},{p.l}) q={p.q} (~2^{math.log2(p.q):.2f}) "
              f"omega={p.omega} q_b={p.q_b} q_w={p.q_w} Delta={p.delta}")
        print(f"   sigma_w~=2^{p.log2_sigma_w_tilde}  B_presign: paper 2^{p.log2_B_presign} "
              f"formula 2^{math.log2(d['B_proxysign']):.4f}")
        print(f"   B_sign: paper 2^{p.log2_B_sign} formula 2^{math.log2(d['B_sign']):.4f}   "
              f"B_MSIS: paper 2^{p.log2_B_MSIS} formula 2^{math.log2(d['B_MSIS']):.4f}")
        if p.scheme == "pinoniot":
            print("   per-party widths sigma_{w,a}: " + ", ".join(
                f"a={a}: 2^{math.log2(p.pn_sigma(a)):.3f} (M={p.pn_M(a):.3f})" for a in range(2, 9)))
        print("   checks:", p.check() or "all OK")
