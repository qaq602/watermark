"""SIS-instantiated Hamming RPPH from HLTW22, Figure 2.

The public hash is h(x) = (P*x mod Q, A*x mod q). P is a parity-check
matrix over the odd prime field F_Q. A is an Ajtai/SIS homomorphic
collision-resistant hash matrix over Z_q.
"""

from __future__ import annotations

from dataclasses import dataclass
from math import ceil, log2
import secrets

from .bits import check_bits


def _is_prime(value: int) -> bool:
    if value < 2:
        return False
    if value % 2 == 0:
        return value == 2
    divisor = 3
    while divisor * divisor <= value:
        if value % divisor == 0:
            return False
        divisor += 2
    return True


#用于进行矩阵运算 P·x = v以及A·x = w(对应行列乘加) 
def _matvec(matrix: tuple[tuple[int, ...], ...], vector: list[int], modulus: int) -> tuple[int, ...]:
    return tuple(sum(a * b for a, b in zip(row, vector)) % modulus for row in matrix)


def _solve_square(matrix: list[list[int]], rhs: list[int], modulus: int) -> list[int] | None:
    """Gaussian elimination over the prime field F_modulus."""
    size = len(rhs)
    augmented = [[value % modulus for value in row] + [rhs[i] % modulus]
                 for i, row in enumerate(matrix)]
    for column in range(size):
        pivot = next((row for row in range(column, size)
                      if augmented[row][column] % modulus), None)
        if pivot is None:
            return None
        augmented[column], augmented[pivot] = augmented[pivot], augmented[column]
        inverse = pow(augmented[column][column], -1, modulus)
        augmented[column] = [(value * inverse) % modulus for value in augmented[column]]
        for row in range(size):
            if row == column:
                continue
            factor = augmented[row][column]
            if factor:
                augmented[row] = [(left - factor * right) % modulus
                                  for left, right in zip(augmented[row], augmented[column])]
    return [augmented[i][-1] for i in range(size)]


def _berlekamp_massey(sequence: list[int], modulus: int) -> list[int]:
    """Return C with S_j + sum_i C_i*S_(j-i) = 0 over F_modulus."""
    length = len(sequence)
    connection = [1] + [0] * length
    previous = [1] + [0] * length
    linear_complexity, shift, last_discrepancy = 0, 1, 1
    for index in range(length):
        discrepancy = sequence[index]
        for offset in range(1, linear_complexity + 1):
            discrepancy += connection[offset] * sequence[index - offset]
        discrepancy %= modulus
        if discrepancy == 0:
            shift += 1
            continue
        saved = connection.copy()
        scale = discrepancy * pow(last_discrepancy, -1, modulus) % modulus
        for position in range(0, length + 1 - shift):
            connection[position + shift] = (
                connection[position + shift] - scale * previous[position]
            ) % modulus
        if 2 * linear_complexity <= index:
            linear_complexity = index + 1 - linear_complexity
            previous = saved
            last_discrepancy = discrepancy
            shift = 1
        else:
            shift += 1
    return connection[:linear_complexity + 1]


@dataclass(frozen=True)
class RPPHHash:
    """Structured value (v,w)=(P*x mod Q,A*x mod q)."""

    syndrome: tuple[int, ...]
    sis_digest: tuple[int, ...]


@dataclass(frozen=True)
class SISRPPH:
    """Figure-2 construction with a uniquely decodable GRS code.

    A 2t-by-n Vandermonde matrix is a parity-check matrix of a generalized
    Reed--Solomon code with distance 2t+1, hence it uniquely decodes t errors.
    Unique decoding is a special case of the paper's syndrome list decoding.
    """

    block_bits: int
    max_substitutions: int
    field_modulus: int
    sis_modulus: int
    sis_matrix: tuple[tuple[int, ...], ...]

    def __post_init__(self) -> None:
        n, t, Q, q = (self.block_bits, self.max_substitutions,
                      self.field_modulus, self.sis_modulus)
        if n < 3 or not 0 <= t < n / 2:
            raise ValueError("require n >= 3 and 0 <= t < n/2")
        if not _is_prime(Q) or Q <= n or Q == 2:
            raise ValueError("field_modulus must be an odd prime greater than n")
        if not _is_prime(q) or q <= 3:
            raise ValueError("sis_modulus must be an odd prime greater than 3")
        if not self.sis_matrix or any(len(row) != n for row in self.sis_matrix):
            raise ValueError("sis_matrix must be a non-empty m-by-n matrix")
        if any(not 0 <= value < q for row in self.sis_matrix for value in row):
            raise ValueError("SIS matrix entries must be canonical residues in Z_q")

    @classmethod
    def sample(cls, *, block_bits: int, max_substitutions: int,
               field_modulus: int, sis_modulus: int, sis_rows: int) -> "SISRPPH":
        """Sample public A uniformly from Z_q^(m*n); derive P from n,t,Q."""
        if sis_rows <= 0:
            raise ValueError("sis_rows must be positive")
        matrix = tuple(tuple(secrets.randbelow(sis_modulus) for _ in range(block_bits))
                       for _ in range(sis_rows))
        return cls(block_bits, max_substitutions, field_modulus, sis_modulus, matrix)

    @property
    def sis_rows(self) -> int:
        return len(self.sis_matrix)

    @property
    def syndrome_rows(self) -> int:
        return 2 * self.max_substitutions

    @property
    def field_element_bits(self) -> int:
        return max(1, ceil(log2(self.field_modulus)))

    @property
    def sis_element_bits(self) -> int:
        return ceil(log2(self.sis_modulus))

    @property
    def hash_bits(self) -> int:
        return self.syndrome_rows * self.field_element_bits + self.sis_rows * self.sis_element_bits

    @property
    def parity_check_matrix(self) -> tuple[tuple[int, ...], ...]:
        """P[r,j]=(j+1)^r mod Q, a 2t-by-n GRS parity-check matrix."""
        Q = self.field_modulus
        return tuple(tuple(pow(column + 1, row, Q) for column in range(self.block_bits))
                     for row in range(self.syndrome_rows))
    
    #计算两组整数
    def hash_structured(self, block: str) -> RPPHHash:
        check_bits(block, length=self.block_bits)
        vector = [int(bit) for bit in block]
        return RPPHHash(#输出结果封装进RPPHHash中 伴随式sydrome=v;sis摘要sis_digest=w。且上述两个字段都为整数元组
            #vector = [int(bit) for bit in block]向量是指输入的内容块中的二进制串所对应的逐bit整数向量矩阵
            #vector对应着需要生成摘要的内容块的bit(整数)矩阵，其用于进行计算
            _matvec(self.parity_check_matrix, vector, self.field_modulus),#v=P·x mod Q(P为奇偶校验阵，x是内容阵vector,Q是奇偶阵对应的模数)
            _matvec(self.sis_matrix, vector, self.sis_modulus),# w = A·x mode q(A为生成阵，x是内容阵vector,q是生成阵所对应的模数)
        )
    #sydrome=v用于纠错信息的检验 sis_digest=w为摘要的SIS(短整数)部分

    @staticmethod
    def _encode_elements(values: tuple[int, ...], width: int) -> str:
        return "".join(f"{value:0{width}b}" for value in values)

    @staticmethod
    def _decode_elements(bits: str, count: int, width: int, modulus: int) -> tuple[int, ...]:
        check_bits(bits, length=count * width)
        values = tuple(int(bits[index:index + width], 2)
                       for index in range(0, len(bits), width))
        if any(value >= modulus for value in values):
            raise ValueError("non-canonical field element in serialized RPPH hash")
        return values
    
    #把hash_structured计算得到的两组整数编码成一个比特字符串
    def serialize_hash(self, value: RPPHHash) -> str:
        if len(value.syndrome) != self.syndrome_rows or len(value.sis_digest) != self.sis_rows:
            raise ValueError("RPPH hash dimensions do not match public parameters")
        if any(not 0 <= item < self.field_modulus for item in value.syndrome):
            raise ValueError("non-canonical F_Q syndrome element")
        if any(not 0 <= item < self.sis_modulus for item in value.sis_digest):
            raise ValueError("non-canonical Z_q SIS digest element")
        return (self._encode_elements(value.syndrome, self.field_element_bits)
                + self._encode_elements(value.sis_digest, self.sis_element_bits))

    def parse_hash(self, bits: str) -> RPPHHash:
        check_bits(bits, length=self.hash_bits)
        boundary = self.syndrome_rows * self.field_element_bits
        return RPPHHash(
            self._decode_elements(bits[:boundary], self.syndrome_rows,
                                  self.field_element_bits, self.field_modulus),
            self._decode_elements(bits[boundary:], self.sis_rows,
                                  self.sis_element_bits, self.sis_modulus),
        )

    def hash(self, block: str) -> str:
        return self.serialize_hash(self.hash_structured(block))

    def _decode_syndrome(self, syndrome: tuple[int, ...]) -> tuple[int, ...] | None:
        """Unique-decode <=t GRS errors using Berlekamp--Massey."""
        t, Q, n = self.max_substitutions, self.field_modulus, self.block_bits
        if len(syndrome) != 2 * t:
            raise ValueError("wrong syndrome dimension")
        if all(value == 0 for value in syndrome):
            return (0,) * n
        #利用错误定位多项式是校验序列满足递推关系Sr+C1Sr-1+..+CwSr-w=0 mod Q
        #locator保存校验序列里的多项式系数
        locator = _berlekamp_massey(list(syndrome), Q)
        #weight是系数所对应的次数
        weight = len(locator) - 1
        #如果原文内容摘要与候选文本摘要的差异数为0或差异数超过t则返回None代表无需纠错或无法纠错
        if weight == 0 or weight > t:
            return None
        positions: list[int] = []
        for position in range(n):
            inverse_point = pow(position + 1, -1, Q)
            if sum(coefficient * pow(inverse_point, power, Q)
                   for power, coefficient in enumerate(locator)) % Q == 0:
                positions.append(position)
        if len(positions) != weight:
            return None
        vandermonde = [[pow(position + 1, row, Q) for position in positions]
                       for row in range(weight)]
        magnitudes = _solve_square(vandermonde, list(syndrome[:weight]), Q)
        if magnitudes is None:
            return None
        error = [0] * n
        for position, magnitude in zip(positions, magnitudes):
            error[position] = magnitude
        if _matvec(self.parity_check_matrix, error, Q) != syndrome:
            return None
        return tuple(error)
    
    #计算候选文本摘要与原始内容块只要间的差异性(进而通过查分恢复特性转换得到原始内容块与候选文本块间的差异性)
    def recover_signed_difference(self, first_hash: str, second_hash: str) -> tuple[int, ...] | None:
        """Recover e=x1-x2 in {-1,0,1}^n from h(x1),h(x2), else None."""
        #把字符串切分成整数再进行减法计算
        first, second = self.parse_hash(first_hash), self.parse_hash(second_hash)
        syndrome_difference = tuple((left - right) % self.field_modulus
                                    for left, right in zip(first.syndrome, second.syndrome))
        sis_difference = tuple((left - right) % self.sis_modulus
                               for left, right in zip(first.sis_digest, second.sis_digest))
        #伴随式sydrome_difference用于差分恢复 其最终结果包含[-1、0、1三种情况]
        decoded = self._decode_syndrome(syndrome_difference)
        #译码为空按说为超出了错误图鉴的纠错范围
        if decoded is None:
            return None
        signed = tuple(-1 if value == self.field_modulus - 1 else value for value in decoded)
        if any(value not in (-1, 0, 1) for value in signed):
            return None
        if _matvec(self.sis_matrix, list(signed), self.sis_modulus) != sis_difference:
            return None
        return signed
    
    #Eval函数用于在不暴露内容块明文信息的情况下实现原始内容块与候选文本间的相似度计算
    #eval的输入数据格式为0 1二进制比特串
    def eval(self, first_hash: str, second_hash: str) -> bool:
        """Figure-2 Eval: accept iff a matching <=t ternary difference exists."""
        difference = self.recover_signed_difference(first_hash, second_hash)
        return difference is not None and sum(value != 0 for value in difference) <= self.max_substitutions

    def recover_difference(self, signed_hash: str, candidate: str) -> str | None:
        """Return x XOR candidate from h(x) and clear candidate, as required by RDS."""
        check_bits(candidate, length=self.block_bits)
        difference = self.recover_signed_difference(signed_hash, self.hash(candidate))
        if difference is None:
            return None
        return "".join("1" if value else "0" for value in difference)

    def public_parameters(self) -> dict[str, object]:
        """JSON-compatible public description; P is deterministically derived."""
        return {
            "scheme": "HLTW22-SIS-RPPH-v1",
            "block_bits": self.block_bits,
            "max_substitutions": self.max_substitutions,
            "field_modulus": self.field_modulus,
            "sis_modulus": self.sis_modulus,
            "sis_matrix": [list(row) for row in self.sis_matrix],
        }

    @classmethod
    def from_public_parameters(cls, data: dict[str, object]) -> "SISRPPH":
        if data.get("scheme") != "HLTW22-SIS-RPPH-v1":
            raise ValueError("unsupported RPPH parameter format")
        raw_matrix = data.get("sis_matrix")
        if not isinstance(raw_matrix, list):
            raise ValueError("sis_matrix must be a JSON array")
        matrix = tuple(tuple(int(value) for value in row) for row in raw_matrix)
        return cls(int(data["block_bits"]), int(data["max_substitutions"]),
                   int(data["field_modulus"]), int(data["sis_modulus"]), matrix)

