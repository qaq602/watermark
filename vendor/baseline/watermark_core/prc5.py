"""Construction 5, supplied paper section 6.2/page 40.

C = pi(SeedPRC(r) || (SHAKE256(r) xor BCH(M))). Strict decoding follows
the paper. Optional authenticated seed lists are explicitly engineering work.
Finite functional presets are not an asserted cryptographic security level.
"""
from dataclasses import dataclass
import hashlib
import heapq
import math
import secrets
from .bits import check_bits, xor_bits
from .prc_primitives import (BCHECC, LDPCZeroBitPRC, MultiBitPRC,
    _random_bits, _random_permutation, _apply_permutation, _invert_permutation,_linear_combination)

SCHEME = 'CG24-construction5-full-payload-v9'


def prg(seed, length):
    check_bits(seed)
    if not seed or length <= 0: raise ValueError('invalid PRG dimensions')
    data = b'QWM9-CG24-PRG\x00' + len(seed).to_bytes(4, 'big') + int(seed,2).to_bytes((len(seed)+7)//8,'big')
    raw = hashlib.shake_256(data).digest((length+7)//8)
    return ''.join(f'{x:08b}' for x in raw)[:length]


def invert_values(values, permutation):
    if len(values) != len(permutation): raise ValueError('wrong permutation length')
    result = [0.] * len(values)
    for i,j in enumerate(permutation): result[j] = values[i]
    return result


def encode_with_public_key(public,message):
    """Paper public encoder: needs G,z, permutations and ECC; never P."""
    if public.get('scheme')!=SCHEME+'-public':raise ValueError('wrong PRC public encoding key')
    ecc=BCHECC.from_dict(public['ecc']);check_bits(message,length=ecc.message_bits)
    seed_bits=public['seed_bits'];zero=public['zero_public'];n=zero['block_length']
    columns=tuple(int(x,16) for x in zero['generator_columns']);offset=int(zero['offset'],16)
    if not 1<=seed_bits<=256 or n<8 or not columns or any(not 0<=c<1<<n for c in columns) or not 0<=offset<1<<n:
        raise ValueError('invalid public seed generator')
    if not 0<=zero['noise_rate']<.5:raise ValueError('invalid encoding noise rate')
    def one():
        result=_linear_combination(columns,secrets.randbits(len(columns)))^offset
        for i in range(n):
            if secrets.randbelow(10**9)<int(zero['noise_rate']*10**9):result^=1<<i
        return f'{result:0{n}b}'
    seed=_random_bits(seed_bits)
    blocks=[one() if b=='1' else _random_bits(n) for b in seed]+[one()]
    head=_apply_permutation(''.join(blocks),tuple(public['seed_permutation']))
    tail=xor_bits(prg(seed,ecc.codeword_bits),ecc.encode(message))
    permutation=tuple(public['outer_permutation'])
    if tuple(sorted(public['seed_permutation']))!=tuple(range(n*(seed_bits+1))) or tuple(sorted(permutation))!=tuple(range(len(head)+len(tail))):
        raise ValueError('invalid public permutations')
    return _apply_permutation(head+tail,permutation)


@dataclass(frozen=True)
class Construction5:
    seed_prc: MultiBitPRC
    ecc: BCHECC
    permutation: tuple

    def __post_init__(self):
        if tuple(sorted(self.permutation)) != tuple(range(self.codeword_bits)):
            raise ValueError('invalid outer permutation')
        if self.ecc.codeword_bits <= self.seed_bits:
            raise ValueError('Construction 5 requires ECC block length > seed length')
        if self.ecc.padding_bits: raise ValueError('v9 uses no unprotected BCH padding')

    @property
    def message_bits(self): return self.ecc.message_bits
    @property
    def seed_bits(self): return self.seed_prc.message_bits
    @property
    def codeword_bits(self): return self.seed_prc.codeword_bits + self.ecc.codeword_bits

    @classmethod
    def keygen(cls, message_bits, *, seed_bits=16, zero_block_bits=64,
               zero_generator_bits=8, zero_checks=48, zero_noise=.01,
               zero_zeta=.25, bch_errors=128, field_bits=12, primitive=0x1053):
        from .prc_primitives import _bch_generator
        parity = _bch_generator(field_bits,bch_errors,primitive).bit_length()-1
        ecc = BCHECC(message_bits,message_bits+parity,bch_errors,field_bits,primitive)
        zero = LDPCZeroBitPRC.keygen(block_length=zero_block_bits,
            generator_bits=zero_generator_bits,row_weight=3,parity_checks=zero_checks,
            noise_rate=zero_noise,zeta=zero_zeta)
        head = MultiBitPRC.keygen(zero,seed_bits)
        return cls(head,ecc,_random_permutation(head.codeword_bits+ecc.codeword_bits))

    def encode(self, message):
        check_bits(message,length=self.message_bits)
        # Fresh randomness exactly once. No decoding-based rejection/retry.
        return encode_with_public_key(self.public_encoding_key(),message)

    def public_encoding_key(self):
        z=self.seed_prc.zero_bit;w=(z.block_length+3)//4
        return dict(scheme=SCHEME+'-public',seed_bits=self.seed_bits,
            zero_public=dict(block_length=z.block_length,noise_rate=z.noise_rate,
                generator_columns=[f'{c:0{w}x}' for c in z.generator_columns],offset=f'{z.offset:0{w}x}'),
            seed_permutation=list(self.seed_prc.permutation),ecc=self.ecc.to_dict(),outer_permutation=list(self.permutation))

    def decode(self, word):
        """Strict Construction-5 path: inverse pi, seed decode, PRG, ECC."""
        check_bits(word,length=self.codeword_bits)
        raw = _invert_permutation(word,self.permutation)
        boundary = self.seed_prc.codeword_bits
        seed = self.seed_prc.decode(raw[:boundary])
        if seed is None: return None
        return self.ecc.decode(xor_bits(raw[boundary:],prg(seed,self.ecc.codeword_bits)))

    def seed_candidates(self, raw_llr, limit):
        if type(limit) is not int or not 1 <= limit <= 256: raise ValueError('seed list limit 1..256')
        head = invert_values(raw_llr[:self.seed_prc.codeword_bits],self.seed_prc.permutation)
        zero = self.seed_prc.zero_bit; n = zero.block_length
        threshold = (.5-zero.zeta)*len(zero.parity_rows)
        decisions=[]; expected=[]
        for i in range(self.seed_bits+1):
            block = head[i*n:(i+1)*n]
            hard = ''.join('1' if x>0 else '0' for x in block)
            decisions.append(int(zero.decode_one(hard)))
            means = [-math.tanh(block[n-1-j]/2)*(-1 if (zero.offset>>j)&1 else 1) for j in range(n)]
            weight=0.
            for row in zero.parity_rows:
                product=1.; bits=row
                while bits:
                    low=bits&-bits;product*=means[low.bit_length()-1];bits^=low
                weight+=(1-product)/2
            expected.append(weight)
        base=int(''.join(str(x) for x in decisions[:-1]),2)
        penalties=[abs(x-threshold) for x in expected[:-1]]
        heap=[(0.,-1,0)]; candidates=[]
        while heap and len(candidates)<limit:
            cost,last,flips=heapq.heappop(heap)
            candidates.append(f'{base^flips:0{self.seed_bits}b}')
            for i in range(last+1,self.seed_bits):
                heapq.heappush(heap,(cost+penalties[i],i,flips^(1<<(self.seed_bits-1-i))))
        return candidates,dict(marker_passed=bool(decisions[-1]),expected_syndrome_weights=expected)

    def decode_authenticated(self, llr, authenticate, *, max_candidates=16):
        """BCH hard decisions from accumulated LLR; soft seed ordering + Ed25519.

        No enumerating 2**message_bits, no original payload or encode seed input.
        This extension does not inherit the strict paper decoder's theorem.
        """
        if len(llr)!=self.codeword_bits or any(not math.isfinite(x) for x in llr):
            raise ValueError('invalid codeword evidence')
        raw = invert_values(llr,self.permutation); boundary=self.seed_prc.codeword_bits
        hard = ''.join('1' if x>0 else '0' for x in raw[boundary:])
        seeds,meta=self.seed_candidates(raw,max_candidates)
        if max_candidates==1 and not meta['marker_passed']:
            return None,dict(**meta,status='strict_seed_marker_failed',seed_candidates_tested=0,
                             authenticated_candidate_rank=None,bch_payloads_decoded=0)
        decoded=0
        for rank,seed in enumerate(seeds,1):
            plain=self.ecc.decode(xor_bits(hard,prg(seed,self.ecc.codeword_bits)))
            if plain is not None:
                decoded+=1
                if authenticate(plain):
                    target=xor_bits(self.ecc.encode(plain),prg(seed,self.ecc.codeword_bits))
                    return plain,dict(**meta,status='authenticated',seed_candidates_tested=rank,
                        authenticated_candidate_rank=rank,bch_payloads_decoded=decoded,
                        tail_codeword=target)
        return None,dict(**meta,status='seed_or_BCH_or_authentication_failed',
                         seed_candidates_tested=len(seeds),authenticated_candidate_rank=None,
                         bch_payloads_decoded=decoded)

    def to_dict(self):
        return dict(scheme=SCHEME,seed_prc=self.seed_prc.to_dict(),ecc=self.ecc.to_dict(),
                    permutation=list(self.permutation))

    @classmethod
    def from_dict(cls,data):
        if data.get('scheme')!=SCHEME: raise ValueError('incompatible PRC format')
        return cls(MultiBitPRC.from_dict(data['seed_prc']),BCHECC.from_dict(data['ecc']),
                   tuple(data['permutation']))

