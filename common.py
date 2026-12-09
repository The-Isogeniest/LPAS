"""
Shared building blocks: randomness, rejection sampling (Fig. 7) and the
public matrix A = [A-bar | I_k] expanded from the public seed.
"""
from __future__ import annotations

import math
import os
import secrets
from functools import lru_cache
from typing import Optional

import numpy as np

from hashing import expand_A
from params import Params, SEED_BYTES
from ring import get_ring


class Sampler:
    """
    Randomness source.

    * Default (seed=None): every draw comes from the operating system's
      CSPRNG (os.urandom): ternary values by rejection from bytes, uniform
      values mod q by masked rejection sampling, and Gaussians by Box-Muller
      on 53-bit uniforms.
    * seed given: a numpy PCG64 generator, so that tests and benchmarks are
      reproducible.  PCG64 is NOT cryptographically secure.

    Note: this is a research prototype.  Sampling is not constant time, and
    the discrete Gaussian D_sigma is approximated by rounding a continuous
    Gaussian, which is statistically close for the widths used here
    (sigma >= 2^16) but is not a hardened sampler.
    """

    def __init__(self, seed: Optional[int] = None):
        self.deterministic = seed is not None
        self.g = np.random.Generator(np.random.PCG64(seed)) if self.deterministic else None

    # --- OS CSPRNG helpers -------------------------------------------------
    @staticmethod
    def _u64(count: int) -> np.ndarray:
        return np.frombuffer(os.urandom(8 * count), dtype="<u8")

    def _uniform_floats(self, count: int) -> np.ndarray:
        """Uniform floats in (0, 1) with 53 random bits."""
        return ((self._u64(count) >> np.uint64(11)).astype(np.float64) + 0.5) * (2.0 ** -53)

    # --- public interface -------------------------------------------------
    def ternary(self, *shape) -> np.ndarray:
        if self.deterministic:
            return self.g.integers(-1, 2, size=shape, dtype=np.int64)
        count = int(np.prod(shape))
        out = np.empty(0, dtype=np.int64)
        while out.size < count:
            b = np.frombuffer(os.urandom(count + count // 8 + 16), dtype=np.uint8)
            out = np.concatenate([out, (b[b < 255] % 3).astype(np.int64) - 1])
        return out[:count].reshape(shape)

    def gaussian(self, sigma: float, *shape) -> np.ndarray:
        if self.deterministic:
            return np.rint(self.g.normal(0.0, sigma, size=shape)).astype(np.int64)
        count = int(np.prod(shape))
        half = (count + 1) // 2
        u1, u2 = self._uniform_floats(half), self._uniform_floats(half)
        r = np.sqrt(-2.0 * np.log(u1))
        z = np.concatenate([r * np.cos(2 * np.pi * u2), r * np.sin(2 * np.pi * u2)])[:count]
        return np.rint(sigma * z).astype(np.int64).reshape(shape)

    def uniform_mod(self, q: int, *shape) -> np.ndarray:
        if self.deterministic:
            return self.g.integers(0, q, size=shape, dtype=np.int64)
        count = int(np.prod(shape))
        mask = np.uint64((1 << q.bit_length()) - 1)
        out = np.empty(0, dtype=np.int64)
        while out.size < count:
            v = self._u64(count + count // 2 + 8) & mask
            out = np.concatenate([out, v[v < np.uint64(q)].astype(np.int64)])
        return out[:count].reshape(shape)

    def uniform01(self) -> float:
        if self.deterministic:
            return float(self.g.random())
        return float(self._uniform_floats(1)[0])

    def randbytes(self, nbytes: int = SEED_BYTES) -> bytes:
        if self.deterministic:
            return self.g.bytes(nbytes)
        return secrets.token_bytes(nbytes)


def rej(S: Sampler, v: np.ndarray, y: np.ndarray, sigma: float, M: float) -> Optional[np.ndarray]:
    """
    Rej(v, D_sigma, D_sigma, M; y) of Fig. 7: z := v + y is output with
    probability min(D_sigma(z) / (M D_sigma(y)), 1), otherwise None (abort).
    """
    z = v + y
    zf, yf = z.astype(np.float64).ravel(), y.astype(np.float64).ravel()
    log_ratio = (np.dot(yf, yf) - np.dot(zf, zf)) / (2.0 * sigma * sigma) - math.log(M)
    if log_ratio >= 0.0:
        return z
    return z if math.log(max(S.uniform01(), 1e-300)) < log_ratio else None


class PublicMatrix:
    """
    A-bar = ExpandA(seed) in R_q^{k x l} and A = [A-bar | I_k].

    The same matrix serves as the TDPKE matrix A_E (Section 7: q_E = q and
    A_E = A-bar from the same seed).  Products use pre-transformed copies.
    """

    def __init__(self, p: Params, seed: bytes):
        self.p, self.seed = p, seed
        self.ring = get_ring(p.n, p.q)
        self.Abar = expand_A(seed, p.n, p.k, p.l, p.q)
        self._Abar = self.ring.prepare(self.Abar)
        self._AbarT = self.ring.prepare(np.ascontiguousarray(np.swapaxes(self.Abar, 0, 1)))

    def Abar_mul(self, v1: np.ndarray) -> np.ndarray:
        """A-bar v1 mod q for v1 in R^l."""
        return self.ring.matvec(self._Abar, v1)

    def AbarT_mul(self, y: np.ndarray) -> np.ndarray:
        """A-bar^T y mod q for y in R^k."""
        return self.ring.matvec(self._AbarT, y)

    def A_mul(self, v: np.ndarray) -> np.ndarray:
        """A v = A-bar v_1 + v_2 mod q for v = (v_1, v_2) in R^{l+k}."""
        l = self.p.l
        return np.mod(self.Abar_mul(v[:l]) + v[l:], self.p.q)


@lru_cache(maxsize=64)
def public_matrix(p: Params, seed: bytes) -> PublicMatrix:
    return PublicMatrix(p, seed)
