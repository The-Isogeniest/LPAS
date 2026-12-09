"""
Hash functions and extendable-output functions (SHAKE-128/256, SHA3-256).

* expand_A      ExpandA(seed): uniform A-bar in R_q^{k x l} (rejection sampling)
* challenge     H(vk, msg, w): challenge c in C (omega coefficients in {-1,1})
* h_cmt         H_cmt(sid, act, msg, stmt, w_i): commitment hash (Fig. 6)
* prf           PRF(seed, sid): uniform mask in R_q^{l+k} (TRaccoon, Fig. 6)
* uniform_from_xof   shared helper for uniform sampling mod q

All inputs are length-prefixed and domain-separated.
"""
from __future__ import annotations

import hashlib
import struct
from typing import Iterable

import numpy as np


def _frame(*parts: bytes) -> bytes:
    out = bytearray()
    for p in parts:
        out += struct.pack("<Q", len(p))
        out += p
    return bytes(out)


def h256(domain: bytes, *parts: bytes) -> bytes:
    """SHA3-256 with domain separation."""
    return hashlib.sha3_256(_frame(domain, *parts)).digest()


def uniform_from_xof(xof_input: bytes, count: int, q: int, xof=hashlib.shake_128) -> np.ndarray:
    """
    `count` integers uniform in [0, q) from an XOF by rejection sampling:
    read ceil(log2 q)-bit little-endian chunks (in 4- or 8-byte words) and
    keep those below q.
    """
    bits = q.bit_length()
    word = 4 if bits <= 32 else 8
    dtype = "<u4" if word == 4 else "<u8"
    mask = (1 << bits) - 1
    out = np.empty(0, dtype=np.int64)
    nbytes = word * int(count * 1.3 + 16)
    stream = xof(xof_input).digest(nbytes)
    offset = 0
    while True:
        vals = np.frombuffer(stream[offset:], dtype=dtype) & np.array(mask, dtype=dtype)
        good = vals[vals < q].astype(np.int64)
        out = np.concatenate([out, good])
        if out.size >= count:
            return out[:count]
        # extend the stream deterministically
        offset = len(stream)
        stream = xof(xof_input).digest(2 * len(stream))


def expand_A(seed: bytes, n: int, k: int, l: int, q: int) -> np.ndarray:
    """ExpandA(seed): A-bar in R_q^{k x l}, shape (k, l, n), entries in [0, q)."""
    A = np.empty((k, l, n), dtype=np.int64)
    for i in range(k):
        for j in range(l):
            A[i, j] = uniform_from_xof(_frame(b"LPAS/ExpandA", seed, bytes([i, j])), n, q)
    return A


def prf(seed: bytes, sid: bytes, dim: int, n: int, q: int) -> np.ndarray:
    """PRF(seed, sid): uniform element of R_q^{dim}, shape (dim, n)."""
    vals = uniform_from_xof(_frame(b"LPAS/PRF", seed, sid), dim * n, q, xof=hashlib.shake_256)
    return vals.reshape(dim, n)


def challenge(digest_input: bytes, n: int, omega: int) -> np.ndarray:
    """
    Map a hash input to c in C = {c : ||c||_inf = 1, ||c||_1 = omega}
    (Fisher-Yates "sample in ball" driven by SHAKE-256, as in ML-DSA, with
    16-bit index draws so that n = 512 is supported).
    """
    assert omega <= 64
    xof_in = _frame(b"LPAS/Challenge", digest_input)
    stream = hashlib.shake_256(xof_in).digest(8 + 6 * n)
    signs = int.from_bytes(stream[:8], "little")
    mask = (1 << n.bit_length()) - 1
    pos = 8
    c = np.zeros(n, dtype=np.int64)
    for idx, i in enumerate(range(n - omega, n)):
        while True:
            if pos + 2 > len(stream):
                stream = hashlib.shake_256(xof_in).digest(2 * len(stream))
            j = int.from_bytes(stream[pos:pos + 2], "little") & mask
            pos += 2
            if j <= i:
                break
        c[i] = c[j]
        c[j] = 1 - 2 * ((signs >> idx) & 1)
    return c


def h_cmt(sid: bytes, act: Iterable[int], msg: bytes, stmt_bytes: bytes, w_bytes: bytes) -> bytes:
    """H_cmt(sid, act, msg, stmt, w_i)."""
    act_b = b"".join(struct.pack("<I", a) for a in sorted(act))
    return h256(b"LPAS/Hcmt", sid, act_b, msg, stmt_bytes, w_bytes)
