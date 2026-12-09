"""
Wire encodings used for all size measurements (Appendix G):

* verification key   vk = seed || b,           b packed with ceil(log2 q_b) bits
* (pre-)signature    (c, z, h): c rank-encoded (33 bytes), z with resp_bits
                     signed bits per coefficient, h in {-1,0,1} with 2 bits
* R_q vectors        stmt, pk_B, ct = (C1, c2) with ceil(log2 q) bits
* request            req  = stmt || pk_B || pi_req
* advertisement      advt = stmt' || ct || pi_advt   (pk_S = stmt' is not sent)
"""
from __future__ import annotations

import math
from math import comb

import numpy as np

from params import Params, SEED_BYTES


# ----------------------------------------------------------------------
# bit packing
# ----------------------------------------------------------------------
def pack_uint(vals, bits: int) -> bytes:
    """Pack non-negative integers < 2^bits (bits <= 64) into a little-endian bit string."""
    v = np.asarray(vals, dtype=np.int64).ravel()
    if v.size and (v.min() < 0 or (bits < 63 and v.max() >= (1 << bits))):
        raise ValueError("value out of range for packing")
    u = v.astype(np.uint64)
    shifts = np.arange(bits, dtype=np.uint64)
    bitmat = ((u[:, None] >> shifts[None, :]) & np.uint64(1)).astype(np.uint8)
    return np.packbits(bitmat.ravel(), bitorder="little").tobytes()


def unpack_uint(data: bytes, count: int, bits: int) -> np.ndarray:
    raw = np.unpackbits(np.frombuffer(data, dtype=np.uint8), bitorder="little")
    bitmat = raw[:count * bits].reshape(count, bits).astype(np.uint64)
    shifts = np.arange(bits, dtype=np.uint64)
    return np.sum(bitmat << shifts[None, :], axis=1, dtype=np.uint64).astype(np.int64)


def packed_len(count: int, bits: int) -> int:
    return (count * bits + 7) // 8


def pack_signed(vals, bits: int) -> bytes:
    v = np.asarray(vals, dtype=np.int64).ravel()
    lim = 1 << (bits - 1)
    if v.size and (v.min() < -lim or v.max() >= lim):
        raise ValueError(f"signed value does not fit in {bits} bits")
    return pack_uint(v + lim, bits)


def unpack_signed(data: bytes, count: int, bits: int) -> np.ndarray:
    return unpack_uint(data, count, bits) - (1 << (bits - 1))


# ----------------------------------------------------------------------
# challenge: rank of the support (combinatorial number system) + signs
# ----------------------------------------------------------------------
def challenge_bytes(n: int, omega: int) -> int:
    return (math.ceil(math.log2(comb(n, omega))) + omega + 7) // 8


def encode_challenge(c: np.ndarray, omega: int) -> bytes:
    n = len(c)
    support = np.nonzero(c)[0]
    assert len(support) == omega
    rank = sum(comb(int(pos), i + 1) for i, pos in enumerate(support))
    signs = sum(1 << i for i, pos in enumerate(support) if c[pos] < 0)
    rbits = math.ceil(math.log2(comb(n, omega)))
    value = rank | (signs << rbits)
    return value.to_bytes(challenge_bytes(n, omega), "little")


def decode_challenge(data: bytes, n: int, omega: int) -> np.ndarray:
    rbits = math.ceil(math.log2(comb(n, omega)))
    value = int.from_bytes(data, "little")
    rank, signs = value & ((1 << rbits) - 1), value >> rbits
    support = []
    for i in range(omega, 0, -1):
        pos = i - 1
        while comb(pos + 1, i) <= rank:
            pos += 1
        rank -= comb(pos, i)
        support.append(pos)
    support = support[::-1]
    c = np.zeros(n, dtype=np.int64)
    for i, pos in enumerate(support):
        c[pos] = -1 if (signs >> i) & 1 else 1
    return c


# ----------------------------------------------------------------------
# objects
# ----------------------------------------------------------------------
def bits_q(p: Params) -> int:
    return (p.q - 1).bit_length()


def encode_rq_vec(p: Params, v: np.ndarray) -> bytes:
    return pack_uint(np.mod(v, p.q), bits_q(p))


def decode_rq_vec(p: Params, data: bytes, dim: int) -> np.ndarray:
    return unpack_uint(data, dim * p.n, bits_q(p)).reshape(dim, p.n)


def encode_vk(p: Params, seed: bytes, b: np.ndarray) -> bytes:
    assert len(seed) == SEED_BYTES
    return seed + pack_uint(b, (p.q_b - 1).bit_length())


def encode_sig(p: Params, c: np.ndarray, z: np.ndarray, h: np.ndarray) -> bytes:
    """Encoding of a (pre-)signature (c, z, h); h given centered mod q_w."""
    h = np.asarray(h)
    if h.size and np.max(np.abs(h)) > 1:
        raise ValueError("hint coefficient outside {-1,0,1}")
    return (encode_challenge(c, p.omega) + pack_signed(z, p.resp_bits)
            + pack_uint(h + 1, 2))


def decode_sig(p: Params, data: bytes):
    cb = challenge_bytes(p.n, p.omega)
    zb = packed_len(p.m, p.resp_bits)
    c = decode_challenge(data[:cb], p.n, p.omega)
    z = unpack_signed(data[cb:cb + zb], p.m, p.resp_bits).reshape(p.k + p.l, p.n)
    h = unpack_uint(data[cb + zb:], p.k * p.n, 2).reshape(p.k, p.n) - 1
    return c, z, h


def kib(nbytes: int) -> float:
    return nbytes / 1024.0
