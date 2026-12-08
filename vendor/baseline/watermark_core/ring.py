"""Exact arithmetic in Z_q[X]/(X^N+1), with a twisted negacyclic NTT.

The reference schoolbook product and NTT return the same canonical coefficients.
No floating-point FFT, truncation or lossy compression is used.
"""
from __future__ import annotations
from functools import lru_cache


@lru_cache(maxsize=32)
def is_prime(n: int) -> bool:
    if type(n) is not int or n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    d = 3
    while d * d <= n:
        if n % d == 0:
            return False
        d += 2
    return True


def next_prime(n: int) -> int:
    p = max(3, n + 1)
    p += not (p & 1)
    while not is_prime(p):
        p += 2
    return p


@lru_cache(maxsize=32)
def ntt_root(N: int, q: int) -> int:
    if type(N) is not int or N < 2 or N & (N - 1):
        raise ValueError("ring_degree must be a power of two >= 2")
    if not is_prime(q) or q <= 3 or (q - 1) % (2 * N):
        raise ValueError("ring_modulus must be prime, >3, and 1 modulo 2*ring_degree")
    # For power-of-two N, psi^N=-1 proves exact order 2N.
    for candidate in range(2, q):
        psi = pow(candidate, (q - 1) // (2 * N), q)
        if pow(psi, N, q) == q - 1:
            return psi
    raise ValueError("could not find a primitive 2N-th root")


def _cyclic_ntt(a: list[int], omega: int, q: int, inverse: bool = False) -> list[int]:
    n = len(a)
    out = [v % q for v in a]
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            out[i], out[j] = out[j], out[i]
    root = pow(omega, -1, q) if inverse else omega
    size = 2
    while size <= n:
        step = pow(root, n // size, q)
        for start in range(0, n, size):
            w = 1
            for k in range(size // 2):
                u = out[start + k]
                v = out[start + k + size // 2] * w % q
                out[start + k] = (u + v) % q
                out[start + k + size // 2] = (u - v) % q
                w = w * step % q
        size <<= 1
    if inverse:
        inv_n = pow(n, -1, q)
        out = [v * inv_n % q for v in out]
    return out


def forward(a: tuple[int, ...] | list[int], q: int) -> tuple[int, ...]:
    psi = ntt_root(len(a), q)
    twisted = [v * pow(psi, i, q) % q for i, v in enumerate(a)]
    return tuple(_cyclic_ntt(twisted, psi * psi % q, q))


def inverse(a: tuple[int, ...] | list[int], q: int) -> tuple[int, ...]:
    psi = ntt_root(len(a), q)
    values = _cyclic_ntt(list(a), psi * psi % q, q, inverse=True)
    inv_psi = pow(psi, -1, q)
    return tuple(v * pow(inv_psi, i, q) % q for i, v in enumerate(values))


def multiply(a: tuple[int, ...], b: tuple[int, ...], q: int) -> tuple[int, ...]:
    if len(a) != len(b):
        raise ValueError("ring products need equal degrees")
    fa, fb = forward(a, q), forward(b, q)
    return inverse(tuple(x * y % q for x, y in zip(fa, fb)), q)


def schoolbook(a: tuple[int, ...], b: tuple[int, ...], q: int) -> tuple[int, ...]:
    if len(a) != len(b):
        raise ValueError("ring products need equal degrees")
    n = len(a)
    out = [0] * n
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            degree = i + j
            out[degree % n] += x * y * (-1 if degree >= n else 1)
    return tuple(v % q for v in out)


@lru_cache(maxsize=32)
def _batch_plan(n: int, q: int):
    """Public, immutable integer NTT tables; no floating-point arithmetic."""
    import numpy as np
    psi = ntt_root(n, q)
    bits = n.bit_length() - 1
    order = np.array([int(f'{i:0{bits}b}'[::-1], 2) for i in range(n)])
    twist = np.array([pow(psi, i, q) for i in range(n)], dtype=np.int64)
    untwist = np.array([pow(int(v), -1, q) for v in twist], dtype=np.int64)
    omega = psi * psi % q
    tables = []
    for inverse_transform in (False, True):
        root = pow(omega, -1, q) if inverse_transform else omega
        stages = []
        size = 2
        while size <= n:
            step = pow(root, n // size, q)
            stages.append(np.array([pow(step, i, q) for i in range(size // 2)], dtype=np.int64))
            size *= 2
        tables.append(tuple(stages))
    for array in (order, twist, untwist, *tables[0], *tables[1]):
        array.flags.writeable = False
    return order, twist, untwist, tuple(tables)


def batch_transform(values, q: int, *, inverse_transform: bool = False):
    """Negacyclic NTT on the last axis of a batch, exactly in int64.

    q < 2**31 makes every butterfly product smaller than 2**62. Summation
    across module columns is separately chunked by the Module-SIS caller.
    """
    import numpy as np
    if type(q) is not int or not 3 < q < 2**31:
        raise ValueError('batched NTT requires an integer prime 3 < q < 2**31')
    source = np.asarray(values, dtype=np.int64)
    if source.ndim < 1:
        raise ValueError('batched NTT requires a polynomial axis')
    n = source.shape[-1]
    order, twist, untwist, tables = _batch_plan(n, q)
    shape = source.shape
    work = source.reshape(-1, n) % q
    if not inverse_transform:
        work = work * twist % q
    work = work[:, order].copy()
    size = 2
    for twiddles in tables[int(inverse_transform)]:
        blocks = work.reshape(-1, n // size, size)
        left = blocks[..., :size // 2].copy()
        right = blocks[..., size // 2:] * twiddles % q
        blocks[..., :size // 2] = (left + right) % q
        blocks[..., size // 2:] = (left - right) % q
        size *= 2
    if inverse_transform:
        work = work * pow(n, -1, q) % q
        work = work * untwist % q
    return work.reshape(shape)

