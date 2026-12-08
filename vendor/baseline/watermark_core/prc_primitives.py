"""LDPC seed PRC and BCH arithmetic; Construction 5 is in prc5.py."""
from __future__ import annotations
from dataclasses import dataclass
from functools import lru_cache
import heapq
from math import ceil,isfinite
import secrets
from .bits import check_bits,xor_bits


def _random_bits(length: int) -> str:
    return "".join("1" if secrets.randbits(1) else "0" for _ in range(length))

def _apply_permutation(bits: str, permutation: tuple[int, ...]) -> str:
    return "".join(bits[index] for index in permutation)

def _invert_permutation(bits: str, permutation: tuple[int, ...]) -> str:
    restored = ["0"] * len(bits)
    for output_index, source_index in enumerate(permutation):
        restored[source_index] = bits[output_index]
    return "".join(restored)

def _random_permutation(length: int) -> tuple[int, ...]:
    values = list(range(length))
    secrets.SystemRandom().shuffle(values)
    return tuple(values)

def _parity(value: int) -> int:
    return value.bit_count() & 1

def _gf2_nullspace_basis(rows: tuple[int, ...], columns: int) -> tuple[int, ...]:
    """Return a basis of ker(P) as integer bit-vectors."""
    work = list(rows)
    pivot_columns: list[int] = []
    pivot_row = 0
    for column in range(columns):
        pivot = next((row for row in range(pivot_row, len(work))
                      if (work[row] >> column) & 1), None)
        if pivot is None:
            continue
        work[pivot_row], work[pivot] = work[pivot], work[pivot_row]
        for row in range(len(work)):
            if row != pivot_row and ((work[row] >> column) & 1):
                work[row] ^= work[pivot_row]
        pivot_columns.append(column)
        pivot_row += 1
        if pivot_row == len(work):
            break
    pivot_set = set(pivot_columns)
    free_columns = [column for column in range(columns) if column not in pivot_set]
    basis: list[int] = []
    for free in free_columns:
        vector = 1 << free
        for row, pivot in enumerate(pivot_columns):
            if (work[row] >> free) & 1:
                vector |= 1 << pivot
        if all(_parity(mask & vector) == 0 for mask in rows):
            basis.append(vector)
        else:
            raise RuntimeError("internal GF(2) nullspace failure")
    return tuple(basis)

def _linear_combination(columns: tuple[int, ...], selector: int) -> int:
    result = 0
    for index, column in enumerate(columns):
        if (selector >> index) & 1:
            result ^= column
    return result

@dataclass(frozen=True)
class LDPCZeroBitPRC:
    """Construction 2 with secret encoding and decoding state together."""

    block_length: int
    row_weight: int
    parity_rows: tuple[int, ...]
    generator_columns: tuple[int, ...]
    offset: int
    noise_rate: float
    zeta: float

    def __post_init__(self) -> None:
        n = self.block_length
        if n < 8 or not 0 < self.row_weight <= n:
            raise ValueError("invalid zero-bit PRC block or LDPC row weight")
        if not self.parity_rows or not self.generator_columns:
            raise ValueError("P and G must be non-empty")
        limit = 1 << n
        if any(not 0 <= row < limit for row in self.parity_rows):
            raise ValueError("invalid parity-check row")
        if any(row.bit_count() != self.row_weight for row in self.parity_rows):
            raise ValueError("each row of P must have exactly row_weight ones")
        if any(not 0 <= column < limit for column in self.generator_columns):
            raise ValueError("invalid generator column")
        if any(_parity(row & column) for row in self.parity_rows
               for column in self.generator_columns):
            raise ValueError("generator matrix violates P*G=0")
        if not 0 <= self.offset < limit or not 0 <= self.noise_rate < 0.5:
            raise ValueError("invalid z offset or Bernoulli noise rate")
        if not 0 < self.zeta < 0.5:
            raise ValueError("zeta must lie in (0,1/2)")

    @classmethod
    def keygen(cls, *, block_length: int, generator_bits: int,
               row_weight: int, parity_checks: int,
               noise_rate: float, zeta: float | None = None,
               max_attempts: int = 64) -> "LDPCZeroBitPRC":
        if any(type(v) is not int for v in (block_length, generator_bits, row_weight, parity_checks, max_attempts)):
            raise ValueError("zero-bit PRC dimensions must be integers")
        if block_length < 8 or not 0 < row_weight <= block_length or not 0 < generator_bits < block_length:
            raise ValueError("invalid zero-bit PRC block, row weight or generator dimension")
        if not isfinite(noise_rate) or not 0 <= noise_rate < 0.5:
            raise ValueError("zero_noise_rate must be finite and in [0,0.5)")
        actual_zeta = zeta if zeta is not None else parity_checks ** (-0.25) if parity_checks > 0 else 0
        if not isfinite(actual_zeta) or not 0 < actual_zeta < 0.5:
            raise ValueError("zero_zeta must be finite and in (0,0.5)")
        if generator_bits <= 0 or parity_checks <= 0 or max_attempts <= 0:
            raise ValueError("generator_bits and parity_checks must be positive")
        random = secrets.SystemRandom()
        for _ in range(max_attempts):
            rows = []
            for _row in range(parity_checks):
                positions = random.sample(range(block_length), row_weight)
                rows.append(sum(1 << position for position in positions))
            row_tuple = tuple(rows)
            basis = _gf2_nullspace_basis(row_tuple, block_length)
            if len(basis) < generator_bits:
                continue
            # Construction 2 samples every column independently and uniformly
            # from ker(P). A random selector over a basis is uniform in ker(P).
            selected = tuple(
                _linear_combination(basis, secrets.randbits(len(basis)))
                for _column in range(generator_bits)
            )
            return cls(block_length, row_weight, row_tuple, selected,
                       secrets.randbits(block_length), noise_rate,
                       actual_zeta)
        raise ValueError("could not sample P with the requested kernel dimension")

    #用于编码0bit字符串 0bit字符串并非编码数值为0的bit 而是指用户没有可选择的消息数据需要传递 消息空间只有一个固定消息
    #该函数不需要用户输入某些爱心噢进行编码 其只需generator自主生成
    def encode_one(self) -> str:
        #0bit PRC使用结构c = Gu⨁a⨁e G为生成矩阵 u为编码器内部随机选择的向量 a为固定偏移(下述offset) e为编码时加入的随机噪声
        selector = secrets.randbits(len(self.generator_columns))
        codeword = _linear_combination(self.generator_columns, selector) ^ self.offset
        noise = 0
        for position in range(self.block_length):
            if secrets.randbelow(10**9) < int(self.noise_rate * 10**9):
                noise |= 1 << position
        return f"{codeword ^ noise:0{self.block_length}b}"

    def decode_one(self, block: str) -> bool:
        #解码器不会尝试恢复编码器内部随机选择的向量u(所以把u换成摘要z+签名τ也无法实现解码器端的签名恢复) 而是计算校验不满足的数量
        syndrome_weight = self.syndrome_weight(block)

        # Construction 3 encodes a zero message bit as a uniform random
        # block. The detector must therefore reject uniform blocks, rather
        # than accept a broad Hamming ball around any generator codeword.
        # The radius-16 nearest-codeword patch caused false positive seed
        # bits and corrupted the Construction-5 PRG mask even without Qwen.
        threshold = (0.5 - self.zeta) * len(self.parity_rows)
        #如果权重小于阈值说明符合我们所要识别的编码分布 返回True
        return syndrome_weight < threshold

    def syndrome_weight(self, block: str) -> int:
        check_bits(block, length=self.block_length)
        received = int(block, 2) ^ self.offset
        return sum(_parity(row & received) for row in self.parity_rows)

    def to_dict(self) -> dict[str, object]:
        width = ceil(self.block_length / 4)
        return {
            "block_length": self.block_length,
            "row_weight": self.row_weight,
            "parity_rows": [f"{row:0{width}x}" for row in self.parity_rows],
            "generator_columns": [f"{column:0{width}x}" for column in self.generator_columns],
            "offset": f"{self.offset:0{width}x}",
            "noise_rate": self.noise_rate,
            "zeta": self.zeta,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "LDPCZeroBitPRC":
        return cls(
            int(data["block_length"]), int(data["row_weight"]),
            tuple(int(value, 16) for value in data["parity_rows"]),  # type: ignore[arg-type]
            tuple(int(value, 16) for value in data["generator_columns"]),  # type: ignore[arg-type]
            int(str(data["offset"]), 16), float(data["noise_rate"]), float(data["zeta"]),
        )

@dataclass(frozen=True)
class MultiBitPRC:#0bit PRC只能实现统计层面的水印嵌入 而多比特PRC可以实现数据的嵌入与恢复 其是在0bit PRC的基础上构建的
    """Construction 3: encode each bit with a zero-bit PRC or uniform block."""
    #0bit prc用于编码随机种子 message_bits为消编码签名的载荷
    zero_bit: LDPCZeroBitPRC
    #这里的message指的是随机种子seed所对应的编码 
    message_bits: int
    #保存随机置换后的顺序
    permutation: tuple[int, ...]

    def __post_init__(self) -> None:
        if self.message_bits <= 0:
            raise ValueError("message_bits must be positive")
        if tuple(sorted(self.permutation)) != tuple(range(self.codeword_bits)):
            raise ValueError("invalid multi-bit PRC permutation")

    @classmethod
    def keygen(cls, zero_bit: LDPCZeroBitPRC, message_bits: int) -> "MultiBitPRC":
        length = zero_bit.block_length * (message_bits + 1)
        return cls(zero_bit, message_bits, _random_permutation(length))

    @property
    def codeword_bits(self) -> int:
        return self.zero_bit.block_length * (self.message_bits + 1)

    def encode(self, message: str) -> str:
        check_bits(message, length=self.message_bits)
        #列表推导式结构 意思是遍历message中的每个bit 如果条件bit=="1"成立
        #就把该项对应的结果(0bit PRC)作为blocks的一项 否则把_random_bits的结果作为blocks的一项元素
        blocks = [
            #首先进行0bit编码 0bit编码无需消息输入 可以自主进行
            #推导式倒序执行 并非每次先生成一个零比特PRC编码块 而是当bit=="1"时 才执行该句
            self.zero_bit.encode_one() 
            #这里实际上进行0bit编码的是随机种子seed 因为若是使用message作为编码空间 最终的编码长度长达64x(1112+1)=71232
            #如果需要传递的消息位为1 那就输出0bit PRC生成的编码快
            if bit == "1"
            #如果要传递的消息位是0 那就输出均匀随机块
            else _random_bits(self.zero_bit.block_length) 
            for bit in message
        ]
        blocks.append(self.zero_bit.encode_one())  #末尾添加0bit PRC构成的有效标记块mandatory validity marker
        return _apply_permutation("".join(blocks), self.permutation)

    def decode(self, codeword: str) -> str | None:
        check_bits(codeword, length=self.codeword_bits)
        raw = _invert_permutation(codeword, self.permutation)
        n = self.zero_bit.block_length
        decoded = ["1" if self.zero_bit.decode_one(raw[i:i + n]) else "0"
                   for i in range(0, len(raw), n)]
        return None if decoded[-1] != "1" else "".join(decoded[:-1])

    def ranked_seed_candidates(self, codeword: str, *, limit: int = 32) -> tuple[list[str], dict]:
        """Bounded engineering list; only an external authenticator may accept it.

        This does not change zero-bit acceptance or strict Construction-3 decode.
        Syndromes nearest the existing decision threshold are flipped first.
        The marker is diagnostic in this path: Ed25519 authentication is mandatory.
        """
        check_bits(codeword, length=self.codeword_bits)
        if type(limit) is not int or not 1 <= limit <= 256:
            raise ValueError("seed candidate limit must be an integer in [1,256]")
        raw = _invert_permutation(codeword, self.permutation)
        n = self.zero_bit.block_length
        weights = [self.zero_bit.syndrome_weight(raw[i:i+n]) for i in range(0, len(raw), n)]
        threshold = (0.5 - self.zero_bit.zeta) * len(self.zero_bit.parity_rows)
        decisions = [int(w < threshold) for w in weights]
        base = int("".join(str(b) for b in decisions[:-1]), 2)
        boundary = ceil(threshold) - 0.5
        penalties = [abs(w - boundary) for w in weights[:-1]]
        heap = [(0.0, -1, 0)]
        candidates = []
        while heap and len(candidates) < limit:
            cost, last, flips = heapq.heappop(heap)
            candidates.append(f"{base ^ flips:0{self.message_bits}b}")
            for index in range(last + 1, self.message_bits):
                heapq.heappush(heap, (cost + penalties[index], index,
                                      flips ^ (1 << (self.message_bits - 1 - index))))
        return candidates, {"marker_passed": bool(decisions[-1]),
                            "seed_syndrome_weights": weights[:-1]}

    def to_dict(self) -> dict[str, object]:
        return {"zero_bit": self.zero_bit.to_dict(), "message_bits": self.message_bits,
                "permutation": list(self.permutation)}

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "MultiBitPRC":
        return cls(LDPCZeroBitPRC.from_dict(data["zero_bit"]),  # type: ignore[arg-type]
                   int(data["message_bits"]), tuple(int(x) for x in data["permutation"]))  # type: ignore[arg-type]

def _binary_polynomial_remainder(value: int, divisor: int) -> int:
    """Return value(x) mod divisor(x) over GF(2)."""
    divisor_degree = divisor.bit_length() - 1
    while value and value.bit_length() - 1 >= divisor_degree:
        shift = value.bit_length() - 1 - divisor_degree
        value ^= divisor << shift
    return value

@lru_cache(maxsize=16)
def _bch_field_tables(field_bits: int, primitive_polynomial: int
                      ) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Build immutable exponent/log tables for GF(2^m), with alpha = x."""
    #限制域大小，避免错误参数造成过大的查找表。默认 m=12。
    if not 2 <= field_bits <= 16:
        raise ValueError("BCH field_bits must lie in [2,16]")
    if (primitive_polynomial <= 0 or primitive_polynomial.bit_length() != field_bits + 1
            or not primitive_polynomial & 1):
        raise ValueError("BCH primitive polynomial must have degree m and constant term 1")
    order = (1 << field_bits) - 1
    exponent = [0] * order
    logarithm = [-1] * (order + 1)
    value = 1
    for power in range(order):
        if value == 0 or logarithm[value] != -1:
            raise ValueError("BCH polynomial is not primitive for the selected field")
        exponent[power] = value
        logarithm[value] = power
        #乘以 alpha=x；超出 m 位时，模本原多项式约简。
        value <<= 1
        if value & (1 << field_bits):
            value ^= primitive_polynomial
    if value != 1:
        raise ValueError("BCH polynomial does not generate the full multiplicative group")
    #重复指数表，非零元素相乘时可以直接使用 log(a)+log(b)，省去一次取模。
    return tuple(exponent + exponent), tuple(logarithm)

@lru_cache(maxsize=16)
def _bch_generator(field_bits: int, max_errors: int, primitive_polynomial: int) -> int:
    """Generator with roots alpha^1,...,alpha^(2t), closed under squaring."""
    exponent, logarithm = _bch_field_tables(field_bits, primitive_polynomial)
    order = (1 << field_bits) - 1
    visited: set[int] = set()
    generator = 1
    for first in range(1, 2 * max_errors + 1):
        if first in visited:
            continue
        #同一 2-分圆陪集中的根属于同一个 GF(2) 最小多项式，只处理一次。
        coset: list[int] = []
        current = first
        while current not in visited:
            visited.add(current)
            coset.append(current)
            current = (2 * current) % order
        minimal = [1]  #系数按常数项、x 项、x^2 项……的顺序保存。
        for root_power in coset:
            root = exponent[root_power]
            expanded = [0] * (len(minimal) + 1)
            for degree, coefficient in enumerate(minimal):
                if coefficient:
                    expanded[degree] ^= exponent[logarithm[coefficient] + logarithm[root]]
                expanded[degree + 1] ^= coefficient
            minimal = expanded
        if any(coefficient not in (0, 1) for coefficient in minimal):
            raise RuntimeError("BCH minimal polynomial has non-binary coefficients")
        #生成多项式 g(x) 是这些不同最小多项式的乘积。
        product = 0
        for degree, coefficient in enumerate(minimal):
            if coefficient:
                product ^= generator << degree
        generator = product
    return generator

@dataclass(frozen=True)
class BCHECC:
    """Systematic shortened primitive narrow-sense binary BCH, plus padding.

    Input/output are fixed-length '0'/'1' strings, most-significant bit first.
    Only the first bch_codeword_bits positions form the protected BCH word.
    At most max_errors flips there are correctable; padding is ignored.
    Above that radius decoding may fail OR return a different valid message.
    The caller must still authenticate the recovered signature payload.
    """

    message_bits: int
    codeword_bits: int  #完整载荷段长度，包括 BCH 码字以及末尾的对齐填充。
    max_errors: int = 190
    field_bits: int = 12
    primitive_polynomial: int = 0x1053  #x^12+x^6+x^4+x+1

    def __post_init__(self) -> None:
        parameters = (self.message_bits, self.codeword_bits, self.max_errors,
                      self.field_bits, self.primitive_polynomial)
        if any(type(value) is not int for value in parameters):
            raise ValueError("BCH parameters must be integers")
        if not 2 <= self.field_bits <= 16:
            raise ValueError("BCH field_bits must lie in [2,16]")
        if self.message_bits <= 0 or self.codeword_bits <= 0:
            raise ValueError("BCH message_bits and codeword_bits must be positive")
        if not 1 <= self.max_errors <= self.mother_codeword_bits // 2:
            raise ValueError("BCH max_errors is outside the supported range")
        if self.message_bits > self.mother_message_bits:
            raise ValueError(f"BCH mother code supports at most {self.mother_message_bits} message bits")
        if self.codeword_bits < self.bch_codeword_bits:
            raise ValueError(
                f"BCH tail needs at least {self.bch_codeword_bits} bits "
                f"({self.message_bits} message + {self.parity_bits} parity); "
                f"got {self.codeword_bits}. Lower bch_max_errors or increase the block size."
            )

    @property
    def generator_polynomial(self) -> int:
        return _bch_generator(self.field_bits, self.max_errors, self.primitive_polynomial)

    @property
    def parity_bits(self) -> int:
        return self.generator_polynomial.bit_length() - 1

    @property
    def mother_codeword_bits(self) -> int:
        return (1 << self.field_bits) - 1

    @property
    def mother_message_bits(self) -> int:
        return self.mother_codeword_bits - self.parity_bits

    @property
    def shortening_bits(self) -> int:
        return self.mother_message_bits - self.message_bits

    @property
    def bch_codeword_bits(self) -> int:
        return self.message_bits + self.parity_bits

    @property
    def padding_bits(self) -> int:
        return self.codeword_bits - self.bch_codeword_bits

    @property
    def designed_distance(self) -> int:
        return 2 * self.max_errors + 1

    def encode(self, message: str) -> str:
        check_bits(message, length=self.message_bits)
        #系统编码：c(x)=x^r*m(x)+(x^r*m(x) mod g(x))，其中 r=deg(g)。
        #二元域中加法就是异或，因而 c(x) 能被 g(x) 整除。
        #省略母码消息前端的 shortening_bits 个零，就得到缩短码。
        shifted = int(message, 2) << self.parity_bits
        parity = _binary_polynomial_remainder(shifted, self.generator_polynomial)
        payload = f"{shifted ^ parity:0{self.bch_codeword_bits}b}"
        return payload + "0" * self.padding_bits

    def _syndromes(self, received: int) -> list[int]:
        exponent, logarithm = _bch_field_tables(self.field_bits, self.primitive_polynomial)
        order = self.mother_codeword_bits
        #先取余不改变在 g(x) 各个根上的取值，却能缩短后面的计算。
        remainder = _binary_polynomial_remainder(received, self.generator_polynomial)
        positions: list[int] = []
        while remainder:
            lowest = remainder & -remainder
            positions.append(lowest.bit_length() - 1)
            remainder ^= lowest
        syndromes: list[int] = []
        for index in range(1, 2 * self.max_errors + 1):
            if index % 2 == 0:
                #二元码满足 S_(2j)=S_j^2；复用之前算过的伴随式。
                previous = syndromes[index // 2 - 1]
                value = exponent[(2 * logarithm[previous]) % order] if previous else 0
            else:
                #S_i=r(alpha^i)=e(alpha^i)，不需要预先知道错误图样 e。
                value = 0
                for position in positions:
                    value ^= exponent[(index * position) % order]
            syndromes.append(value)
        return syndromes

    def _error_locator(self, syndromes: list[int]) -> list[int]:
        """Berlekamp--Massey: return Lambda(x), constant coefficient first."""
        exponent, logarithm = _bch_field_tables(self.field_bits, self.primitive_polynomial)
        order = self.mother_codeword_bits
        size = len(syndromes) + 1
        locator = [1] + [0] * (size - 1)
        previous = locator.copy()
        degree, shift, last_discrepancy = 0, 1, 1
        for step in range(len(syndromes)):
            #当前递推式与新伴随式不一致的量，称为 discrepancy。
            discrepancy = syndromes[step]
            for index in range(1, degree + 1):
                coefficient, value = locator[index], syndromes[step - index]
                if coefficient and value:
                    discrepancy ^= exponent[logarithm[coefficient] + logarithm[value]]
            if discrepancy == 0:
                shift += 1
                continue
            saved = locator.copy()
            factor = exponent[(logarithm[discrepancy] - logarithm[last_discrepancy]) % order]
            for index in range(size - shift):
                if previous[index]:
                    locator[index + shift] ^= exponent[logarithm[factor] + logarithm[previous[index]]]
            if 2 * degree <= step:
                degree = step + 1 - degree
                previous, last_discrepancy, shift = saved, discrepancy, 1
            else:
                shift += 1
        return locator[:degree + 1]

    def _error_positions(self, locator: list[int]) -> list[int]:
        """Chien search: Lambda(alpha^(-j)) == 0 identifies a flipped x^j."""
        exponent, logarithm = _bch_field_tables(self.field_bits, self.primitive_polynomial)
        order = self.mother_codeword_bits
        #每扫描下一位置，各项指数减少其次数，避免重复做域乘法。
        terms = [[degree, logarithm[value]] for degree, value in enumerate(locator)
                 if degree and value]
        positions: list[int] = []
        for position in range(self.bch_codeword_bits):
            value = locator[0]
            for term in terms:
                value ^= exponent[term[1]]
                term[1] = (term[1] - term[0]) % order
            if value == 0:
                positions.append(position)
                if len(positions) == len(locator) - 1:
                    break
        return positions

    def _error_positions_numpy(self, locator: list[int]) -> list[int]:
        """Equivalent Chien search, vectorized for bounded seed-list decoding."""
        import numpy as np
        exponent, logarithm = _bch_field_tables(self.field_bits, self.primitive_polynomial)
        order = self.mother_codeword_bits
        exp = np.asarray(exponent, dtype=np.int64)
        positions = np.arange(self.bch_codeword_bits, dtype=np.int64)
        values = np.full(self.bch_codeword_bits, locator[0], dtype=np.int64)
        for degree, coefficient in enumerate(locator[1:], 1):
            if coefficient:
                values ^= exp[(logarithm[coefficient] - degree * positions) % order]
        return np.flatnonzero(values == 0).tolist()

    def decode(self, codeword: str) -> str | None:
        check_bits(codeword, length=self.codeword_bits)
        #填充不携带消息，也不参与 BCH 纠错；只读取受保护的 BCH 段。
        received = int(codeword[:self.bch_codeword_bits], 2)
        if _binary_polynomial_remainder(received, self.generator_polynomial) == 0:
            return codeword[:self.message_bits]
        locator = self._error_locator(self._syndromes(received))
        error_count = len(locator) - 1
        if not 1 <= error_count <= self.max_errors:
            return None
        try:
            positions = self._error_positions_numpy(locator)
        except ImportError:
            positions = self._error_positions(locator)
        #根数不足，也包括根落在被缩短删除的位置的情况，不能继续纠错。
        if len(positions) != error_count:
            return None
        corrected = received
        for position in positions:
            #错误位置从右往左计数；翻转相应位就是 c'=c xor e 的逆操作。
            corrected ^= 1 << position
        if _binary_polynomial_remainder(corrected, self.generator_polynomial) != 0:
            return None
        return f"{corrected >> self.parity_bits:0{self.message_bits}b}"

    def to_dict(self) -> dict[str, object]:
        return {"scheme": "BCH-shortened-binary-v1",
                "message_bits": self.message_bits, "codeword_bits": self.codeword_bits,
                "max_errors": self.max_errors, "field_bits": self.field_bits,
                "primitive_polynomial": self.primitive_polynomial}

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "BCHECC":
        if data.get("scheme") != "BCH-shortened-binary-v1":
            raise ValueError("unsupported BCH key format")
        return cls(int(data["message_bits"]), int(data["codeword_bits"]),
                   int(data["max_errors"]), int(data["field_bits"]),
                   int(data["primitive_polynomial"]))

