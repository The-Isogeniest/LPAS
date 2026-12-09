"""
Arithmetic in R_q = Z_q[x]/(x^n + 1) and in modules over it.

Representation
--------------
* An element of R_q is a numpy int64 array of shape (n,).  A vector in
  R_q^d has shape (d, n) and a matrix in R_q^{r x c} has shape (r, c, n).
* "Public" values (matrices, keys, statements, ciphertexts) are kept as
  canonical representatives in [0, q).
* "Short" values (secrets, masks, responses, witnesses) are kept as exact
  signed integers, since their integer size is what the scheme bounds.

Multiplication
--------------
* For q < 2^31 (single-proxy and Pino-Niot profiles) products are computed
  with a vectorised negacyclic NTT in int64 (q = 1 mod 2n for all profiles).
* For the 54-bit TRaccoon modulus, int64 products would overflow, so ring
  products are computed exactly in a residue number system: modulo several
  31-bit NTT-friendly primes (int64 NTT each), followed by exact CRT
  reconstruction on Python integers and reduction mod q.
"""
from __future__ import annotations

from functools import lru_cache

import numpy as np



def _bitrev(x: int, bits: int) -> int:
    return int(format(x, f"0{bits}b")[::-1], 2)


def _is_prime(p: int) -> bool:
    """Deterministic Miller-Rabin for p < 3.3 * 10^24."""
    if p < 2:
        return False
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41):
        if p % sp == 0:
            return p == sp
    d, r = p - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41):
        x = pow(a, d, p)
        if x in (1, p - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, p)
            if x == p - 1:
                break
        else:
            return False
    return True


def _find_psi(n: int, q: int) -> int:
    """A primitive 2n-th root of unity modulo the prime q."""
    assert (q - 1) % (2 * n) == 0, "q must be 1 mod 2n"
    e = (q - 1) // (2 * n)
    for g in range(2, 10_000):
        psi = pow(g, e, q)
        if pow(psi, n, q) == q - 1:
            return psi
    raise ValueError("no primitive 2n-th root found")


class Ring:
    """The ring R_q = Z_q[x]/(x^n+1) together with module operations."""

    def __init__(self, n: int, q: int):
        self.n, self.q = n, q
        self.logn = n.bit_length() - 1
        assert 1 << self.logn == n
        self.big = q.bit_length() > 31
        if not self.big:
            self._init_ntt()
        else:
            self._init_rns()

    # ------------------------------------------------------------------
    # reductions
    # ------------------------------------------------------------------
    def mod(self, x) -> np.ndarray:
        """Canonical representative in [0, q)."""
        return np.mod(x, self.q)

    def center(self, x) -> np.ndarray:
        """Centered representative in (-q/2, q/2]."""
        r = np.mod(x, self.q)
        return np.where(r > self.q // 2, r - self.q, r)

    # ------------------------------------------------------------------
    # NTT (small modulus)
    # ------------------------------------------------------------------
    def _init_ntt(self):
        n, q = self.n, self.q
        psi = _find_psi(n, q)
        zetas = [pow(psi, _bitrev(i, self.logn), q) for i in range(n)]
        self._zetas = np.array(zetas, dtype=np.int64)
        self._zetas_inv = np.array([pow(z, q - 2, q) for z in zetas], dtype=np.int64)
        self._n_inv = pow(n, q - 2, q)

    def ntt(self, a: np.ndarray) -> np.ndarray:
        """Forward negacyclic NTT over the last axis (input any int64)."""
        q, n = self.q, self.n
        a = np.mod(a, q).astype(np.int64)
        shape = a.shape
        a = a.reshape(-1, n)
        k = 1
        length = n // 2
        while length >= 1:
            blocks = n // (2 * length)
            z = self._zetas[k:k + blocks].reshape(1, blocks, 1)
            k += blocks
            v = a.reshape(a.shape[0], blocks, 2, length)
            lo, hi = v[:, :, 0, :], v[:, :, 1, :]
            t = (z * hi) % q
            v = np.stack(((lo + t) % q, (lo - t) % q), axis=2)
            a = v.reshape(-1, n)
            length //= 2
        return a.reshape(shape)

    def intt(self, a: np.ndarray) -> np.ndarray:
        """Inverse negacyclic NTT over the last axis; output in [0, q)."""
        q, n = self.q, self.n
        shape = a.shape
        a = np.asarray(a, dtype=np.int64).reshape(-1, n)
        k = n
        length = 1
        while length < n:
            blocks = n // (2 * length)
            k -= blocks
            z = self._zetas_inv[k:k + blocks].reshape(1, blocks, 1)
            v = a.reshape(a.shape[0], blocks, 2, length)
            lo, hi = v[:, :, 0, :], v[:, :, 1, :]
            s = (lo + hi) % q
            d = (z * ((lo - hi) % q)) % q
            v = np.stack((s, d), axis=2)
            a = v.reshape(-1, n)
            length *= 2
        return ((a * self._n_inv) % q).reshape(shape)

    # ------------------------------------------------------------------
    # residue number system (big modulus)
    # ------------------------------------------------------------------
    def _init_rns(self):
        """
        Exact products for a big q via CRT over NTT-friendly 31-bit primes.

        A matrix-vector product with entries in [0, q) has integer
        coefficients below cols * n * q^2; we use enough primes p = 1 mod 2n
        so that their product exceeds twice this (signed range, up
        to 16 columns), compute the product modulo every
        prime with the int64 NTT, and reconstruct the exact integer (CRT)
        before reducing mod q.
        """
        n, q = self.n, self.q
        bound_bits = 2 * q.bit_length() + self.logn + 4 + 1  # signed, up to 16 columns
        primes, p = [], ((1 << 31) - 1) // (2 * n) * (2 * n) + 1
        prod = 1
        while prod.bit_length() <= bound_bits + 1:
            if _is_prime(p):
                primes.append(p)
                prod *= p
            p -= 2 * n
        self._rns_primes = primes
        self._rns_rings = [Ring(n, p) for p in primes]
        self._rns_M = prod
        # CRT basis: x = sum r_i * c_i mod M, with c_i = (M/p_i) * ((M/p_i)^{-1} mod p_i)
        self._rns_c = [(prod // p) * pow(prod // p, -1, p) for p in primes]

    def _crt(self, residues) -> np.ndarray:
        """
        Exact CRT reconstruction to the centered range (-M/2, M/2] (negacyclic
        products of non-negative inputs can be negative), then reduction mod q.
        """
        M = self._rns_M
        acc = 0
        for r, c in zip(residues, self._rns_c):
            acc = acc + r.astype(object) * c
        acc = acc % M
        acc = np.where(acc > M // 2, acc - M, acc)
        return (acc % self.q).astype(np.int64)

    # ------------------------------------------------------------------
    # products
    # ------------------------------------------------------------------
    def mul(self, a: np.ndarray, b: np.ndarray) -> np.ndarray:
        """Product of two ring elements, result in [0, q)."""
        if not self.big:
            return self.intt((self.ntt(a) * self.ntt(b)) % self.q)
        a, b = np.mod(a, self.q), np.mod(b, self.q)
        return self._crt([R.mul(a % R.q, b % R.q) for R in self._rns_rings])

    def prepare(self, M: np.ndarray):
        """
        Pre-transform a public matrix for repeated products (NTT domain, per
        prime in the big-modulus case).
        """
        if not self.big:
            return ("ntt", self.ntt(M))
        Mq = np.mod(M, self.q)
        return ("rns", [R.ntt(Mq % R.q) for R in self._rns_rings])

    def matvec(self, M, v: np.ndarray) -> np.ndarray:
        """M (r x c, raw array or prepared) times v (c) -> r, result in [0, q)."""
        PM = M if isinstance(M, tuple) else self.prepare(M)
        if PM[0] == "ntt":
            vh = self.ntt(v)                                  # (c, n)
            prod = (PM[1] * vh[None, :, :]) % self.q          # (r, c, n)
            acc = np.sum(prod, axis=1) % self.q               # c * q < 2^63
            return self.intt(acc)
        assert v.shape[0] <= 16, "RNS bound sized for at most 16 columns"
        vq = np.mod(v, self.q)
        res = []
        for R, Mh in zip(self._rns_rings, PM[1]):
            vh = R.ntt(vq % R.q)
            acc = np.sum((Mh * vh[None, :, :]) % R.q, axis=1) % R.q
            res.append(R.intt(acc))
        return self._crt(res)

    def matTvec(self, M, v: np.ndarray) -> np.ndarray:
        """M^T v for a raw matrix M (r x c) and v of length r -> length c."""
        return self.matvec(np.ascontiguousarray(np.swapaxes(M, 0, 1)), v)

    def scalar_vec(self, c: np.ndarray, v: np.ndarray) -> np.ndarray:
        """Ring element c times every entry of v, result in [0, q)."""
        if not self.big:
            return self.intt((self.ntt(c)[None, :] * self.ntt(v)) % self.q)
        cq, vq = np.mod(c, self.q), np.mod(v, self.q)
        return self._crt([R.intt((R.ntt(cq % R.q)[None, :] * R.ntt(vq % R.q)) % R.q)
                          for R in self._rns_rings])

    def sparse_mul(self, c: np.ndarray, v: np.ndarray, modq: bool = True) -> np.ndarray:
        """
        c * v for a sparse ternary c (the challenge) and v of shape (..., n).

        With modq=False the exact integer product is returned (used for
        2^nu_b * c * b and for c * s with short s); the caller guarantees
        that no overflow occurs (|v| * omega < 2^62).
        """
        n = self.n
        v = np.asarray(v, dtype=np.int64)
        out = np.zeros_like(v)
        for i in np.nonzero(c)[0]:
            rolled = np.roll(v, i, axis=-1)
            rolled[..., :i] *= -1          # x^n = -1
            if c[i] > 0:
                out += rolled
            else:
                out -= rolled
            if modq and self.big:
                out %= self.q
        return np.mod(out, self.q) if modq else out


# ----------------------------------------------------------------------
# norms and rounding
# ----------------------------------------------------------------------
def l2(v) -> float:
    """Euclidean norm of the coefficient vector (exact integers)."""
    x = np.asarray(v, dtype=np.float64).ravel()
    return float(np.sqrt(np.dot(x, x)))


def linf(v) -> int:
    return int(np.max(np.abs(np.asarray(v)))) if np.size(v) else 0


def round_nu(x: np.ndarray, nu: int, q: int) -> np.ndarray:
    """
    Modulus rounding (Definition 1): for x in Z_q with lift xbar in [0, q),
    returns round(xbar / 2^nu) mod q_nu, rounding half-integers upward.
    """
    xb = np.mod(x, q)
    q_nu = q >> nu
    return np.mod((xb + (1 << (nu - 1))) >> nu, q_nu)


@lru_cache(maxsize=None)
def get_ring(n: int, q: int) -> Ring:
    return Ring(n, q)
