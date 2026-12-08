"""GRS difference recovery + a seeded Module-SIS linear digest.

R_q = Z_q[X]/(X^N+1), A in R_q^(k x ell). Consecutive input bits are
coefficients of ell=ceil(block_bits/N) polynomials; the final polynomial
is zero padded. The digest is the k*N canonical coefficients of A*x.

The compact default N=8,k=2 is a FUNCTIONAL experiment profile, not an
assessed cryptographic parameter set. Matrix expansion is public SHAKE256
with rejection sampling; its seed is not an authentication secret.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property
import hashlib
import json
import secrets

import numpy as np

from .bits import check_bits
from .rpph import RPPHHash, SISRPPH, _berlekamp_massey, _is_prime, _solve_square
from baseline.watermark_core.ring import batch_transform, ntt_root

TYPE = 'module-sis-rpph-v1'


@dataclass(frozen=True)
class ModuleSISRPPH:
    block_bits: int
    max_substitutions: int
    field_modulus: int
    sis_modulus: int
    module_degree: int
    module_rank: int
    matrix_seed: bytes

    def __post_init__(self):
        n, t, Q, q, N, k = (self.block_bits, self.max_substitutions,
                            self.field_modulus, self.sis_modulus,
                            self.module_degree, self.module_rank)
        if any(type(v) is not int for v in (n, t, Q, q, N, k)):
            raise ValueError('Module-SIS dimensions and moduli must be integers')
        if n < 3 or not 0 <= t < n / 2 or not _is_prime(Q) or Q <= n or Q >= 2**31:
            raise ValueError('require n>=3, 0<=t<n/2 and prime n<Q<2**31')
        if not 2 <= k <= 64:
            raise ValueError('module_rank must lie in [2,64]; rank one is Ring-SIS')
        if not 2 <= N <= 4096 or N & (N - 1) or not 3 < q < 2**31:
            raise ValueError('require power-of-two 2<=module_degree<=4096 and 3<q<2**31')
        ntt_root(N, q)  # Also checks primality and q = 1 mod 2N.
        if not isinstance(self.matrix_seed, bytes) or len(self.matrix_seed) != 32:
            raise ValueError('matrix_seed must be exactly 32 public bytes')
        if self.module_columns <= k:
            raise ValueError('Module-SIS input must have more polynomial columns than rows')

    @classmethod
    def sample(cls, *, block_bits, max_substitutions, field_modulus,
               sis_modulus, module_degree=8, module_rank=2):
        return cls(block_bits, max_substitutions, field_modulus, sis_modulus,
                   module_degree, module_rank, secrets.token_bytes(32))

    @property
    def module_columns(self):
        return (self.block_bits + self.module_degree - 1) // self.module_degree

    @property
    def sis_rows(self):
        """Scalar output coefficient count, for the common payload interface."""
        return self.module_rank * self.module_degree

    @property
    def syndrome_rows(self):
        return 2 * self.max_substitutions

    @property
    def field_element_bits(self):
        return (self.field_modulus - 1).bit_length()

    @property
    def sis_element_bits(self):
        return (self.sis_modulus - 1).bit_length()

    @property
    def hash_bits(self):
        return self.syndrome_rows * self.field_element_bits + self.sis_rows * self.sis_element_bits

    @cached_property
    def matrix_coefficients(self):
        """A reproducible public k x ell x N matrix, without modulo bias."""
        q = self.sis_modulus
        shape = (self.module_rank, self.module_columns, self.module_degree)
        needed = int(np.prod(shape))
        params = json.dumps(dict(type=TYPE, block_bits=self.block_bits,
                                 degree=self.module_degree, rank=self.module_rank,
                                 modulus=q), sort_keys=True, separators=(',', ':')).encode()
        domain = b'MODULE-SIS-MATRIX-v1\x00' + len(params).to_bytes(4, 'big') + params + self.matrix_seed
        limit = (2**32 // q) * q
        pieces = []
        count = counter = 0
        while count < needed:
            size = min(65536, max(64, needed - count + 32))
            raw = hashlib.shake_256(domain + counter.to_bytes(8, 'big')).digest(4 * size)
            words = np.frombuffer(raw, dtype='<u4').astype(np.int64)
            accepted = words[words < limit] % q
            pieces.append(accepted)
            count += len(accepted)
            counter += 1
        matrix = np.concatenate(pieces)[:needed].reshape(shape)
        matrix.flags.writeable = False
        return matrix

    @cached_property
    def matrix_ntt(self):
        result = batch_transform(self.matrix_coefficients, self.sis_modulus)
        result.flags.writeable = False
        return result

    def linear_digest(self, vector):
        """Exact module multiplication; use signed monomial shifts if sparse."""
        values = np.asarray(vector, dtype=np.int64)
        if values.ndim != 1 or len(values) != self.block_bits:
            raise ValueError('wrong Module-SIS vector length')
        q, N, k = self.sis_modulus, self.module_degree, self.module_rank
        nonzero = np.flatnonzero(values)
        if len(nonzero) <= 64:
            result = np.zeros((k, N), dtype=np.int64)
            for position in nonzero:
                column, shift = divmod(int(position), N)
                term = np.roll(self.matrix_coefficients[:, column, :], shift, axis=-1).copy()
                term[:, :shift] *= -1  # X^N = -1, not cyclic convolution.
                result = (result + term * (int(values[position]) % q)) % q
            return tuple(map(int, result.ravel()))
        packed = np.zeros((self.module_columns, N), dtype=np.int64)
        packed.ravel()[:self.block_bits] = values % q
        transformed = batch_transform(packed, q)
        result_ntt = np.zeros((k, N), dtype=np.int64)
        # A product is <q^2. Bound every reduction interval to avoid int64 overflow.
        chunk = max(1, min(self.module_columns, (2**63 - 1) // ((q - 1)**2)))
        for start in range(0, self.module_columns, chunk):
            end = min(start + chunk, self.module_columns)
            terms = self.matrix_ntt[:, start:end, :] * transformed[None, start:end, :]
            result_ntt = (result_ntt + (terms.sum(axis=1) % q)) % q
        result = batch_transform(result_ntt, q, inverse_transform=True)
        return tuple(map(int, result.ravel()))

    def syndrome(self, vector):
        values = np.asarray(vector, dtype=np.int64) % self.field_modulus
        if values.ndim != 1 or len(values) != self.block_bits:
            raise ValueError('wrong GRS vector length')
        Q = self.field_modulus
        points = np.arange(1, self.block_bits + 1, dtype=np.int64)
        powers = np.ones(self.block_bits, dtype=np.int64)
        # Each product <Q^2; chunk the sum separately for arbitrary allowed Q.
        chunk = max(1, min(self.block_bits, (2**63 - 1) // ((Q - 1)**2)))
        output = []
        for _ in range(self.syndrome_rows):
            total = 0
            for start in range(0, self.block_bits, chunk):
                end = start + chunk
                total = (total + int((powers[start:end] * values[start:end]).sum()) % Q) % Q
            output.append(total)
            powers = powers * points % Q
        return tuple(output)

    def hash_structured(self, block):
        check_bits(block, length=self.block_bits)
        vector = np.frombuffer(block.encode('ascii'), dtype=np.uint8).astype(np.int64) - 48
        return RPPHHash(self.syndrome(vector), self.linear_digest(vector))

    def serialize_hash(self, value):
        if len(value.syndrome) != self.syndrome_rows or len(value.sis_digest) != self.sis_rows:
            raise ValueError('Module-SIS digest dimensions do not match public parameters')
        if any(type(x) is not int or not 0 <= x < self.field_modulus for x in value.syndrome):
            raise ValueError('non-canonical GRS digest element')
        if any(type(x) is not int or not 0 <= x < self.sis_modulus for x in value.sis_digest):
            raise ValueError('non-canonical Module-SIS coefficient')
        return (SISRPPH._encode_elements(value.syndrome, self.field_element_bits) +
                SISRPPH._encode_elements(value.sis_digest, self.sis_element_bits))

    def parse_hash(self, bits):
        check_bits(bits, length=self.hash_bits)
        boundary = self.syndrome_rows * self.field_element_bits
        return RPPHHash(SISRPPH._decode_elements(bits[:boundary], self.syndrome_rows,
                                               self.field_element_bits, self.field_modulus),
                        SISRPPH._decode_elements(bits[boundary:], self.sis_rows,
                                               self.sis_element_bits, self.sis_modulus))

    def hash(self, block):
        return self.serialize_hash(self.hash_structured(block))

    def _decode_syndrome(self, syndrome):
        Q, t, n = self.field_modulus, self.max_substitutions, self.block_bits
        if len(syndrome) != 2 * t:
            raise ValueError('wrong syndrome dimension')
        if not any(syndrome):
            return (0,) * n
        locator = _berlekamp_massey(list(syndrome), Q)
        weight = len(locator) - 1
        if not 1 <= weight <= t:
            return None
        points = np.arange(1, n + 1, dtype=np.int64)
        values = np.zeros(n, dtype=np.int64)
        # Evaluate a^d*C(1/a); roots are identical, no n modular inversions.
        for coefficient in locator:
            values = (values * points + coefficient) % Q
        positions = np.flatnonzero(values == 0).tolist()
        if len(positions) != weight:
            return None
        matrix = [[pow(pos + 1, row, Q) for pos in positions] for row in range(weight)]
        magnitudes = _solve_square(matrix, list(syndrome[:weight]), Q)
        if magnitudes is None:
            return None
        for row in range(2 * t):
            if sum(m * pow(pos + 1, row, Q) for pos, m in zip(positions, magnitudes)) % Q != syndrome[row]:
                return None
        decoded = [0] * n
        for position, magnitude in zip(positions, magnitudes):
            decoded[position] = magnitude
        return tuple(decoded)

    def recover_signed_difference(self, first_hash, second_hash):
        first, second = self.parse_hash(first_hash), self.parse_hash(second_hash)
        syndromes = tuple((a - b) % self.field_modulus for a, b in zip(first.syndrome, second.syndrome))
        expected = tuple((a - b) % self.sis_modulus for a, b in zip(first.sis_digest, second.sis_digest))
        decoded = self._decode_syndrome(syndromes)
        if decoded is None:
            return None
        signed = tuple(-1 if x == self.field_modulus - 1 else x for x in decoded)
        if any(x not in (-1, 0, 1) for x in signed) or sum(x != 0 for x in signed) > self.max_substitutions:
            return None
        return signed if self.linear_digest(signed) == expected else None

    def eval(self, first_hash, second_hash):
        return self.recover_signed_difference(first_hash, second_hash) is not None

    def recover_difference(self, signed_hash, candidate):
        check_bits(candidate, length=self.block_bits)
        difference = self.recover_signed_difference(signed_hash, self.hash(candidate))
        if difference is None:
            return None
        restored = [int(bit) + delta for bit, delta in zip(candidate, difference)]
        if any(bit not in (0, 1) for bit in restored):
            return None
        return ''.join(str(left ^ int(right)) for left, right in zip(restored, candidate))

    def public_parameters(self):
        return dict(type=TYPE, block_bits=self.block_bits,
                    max_substitutions=self.max_substitutions, field_modulus=self.field_modulus,
                    sis_modulus=self.sis_modulus, module_degree=self.module_degree,
                    module_rank=self.module_rank, matrix_seed=self.matrix_seed.hex())

    @classmethod
    def from_public_parameters(cls, data):
        if data.get('type') != TYPE:
            raise ValueError('unknown Module-SIS parameter format')
        return cls(data['block_bits'], data['max_substitutions'], data['field_modulus'],
                   data['sis_modulus'], data['module_degree'], data['module_rank'],
                   bytes.fromhex(data['matrix_seed']))

