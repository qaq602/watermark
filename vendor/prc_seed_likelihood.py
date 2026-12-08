"""Finite seed-head likelihood decoder; same C5 wire format, engineering path.

For seed bit 1, y=G*u XOR offset XOR BSC(p), u uniform. For bit 0,
y is uniform. Enumerate the existing small generator space (16 bits),
not the message space; compute log(P(y|1)/P(y|0)). Encoder noise and an
assumed BSC channel compose as p=e+c-2ec. This improves finite functional
decoding; it is not a new cryptographic-security or LLM channel theorem.
"""
import heapq,math
from functools import lru_cache
from watermark_core.prc_primitives import _invert_permutation


@lru_cache(maxsize=4)
def _codebook(columns,offset):
    if len(columns)>18:raise ValueError('finite likelihood decoder supports at most 18 generator bits')
    values=[offset]
    for column in columns:values.extend([x^column for x in values])
    return tuple(values)


def block_log_likelihood(zero,block,channel_ber):
    if not 0<=channel_ber<.5:raise ValueError('assumed channel BER must be in [0,.5)')
    n=zero.block_length
    if len(block)!=n or set(block)-{'0','1'}:raise ValueError('invalid seed block')
    p=zero.noise_rate+channel_ber-2*zero.noise_rate*channel_ber
    value=int(block,2);counts=[0]*(n+1)
    for code in _codebook(zero.generator_columns,zero.offset):counts[(value^code).bit_count()]+=1
    if p==0:
        return math.log(counts[0])+(n-len(zero.generator_columns))*math.log(2) if counts[0] else -math.inf
    terms=[math.log(count)+d*math.log(p)+(n-d)*math.log1p(-p) for d,count in enumerate(counts) if count]
    peak=max(terms)
    return peak+math.log(sum(math.exp(x-peak) for x in terms))+(n-len(zero.generator_columns))*math.log(2)


@lru_cache(maxsize=128)
def _head_scores(zero,raw_head,permutation,channel_ber):
    head=_invert_permutation(raw_head,permutation);n=zero.block_length
    return tuple(block_log_likelihood(zero,head[i:i+n],channel_ber) for i in range(0,len(head),n))


def candidates(codec,raw_head,*,channel_ber=.07,limit=16):
    if not 1<=limit<=256:raise ValueError('candidate limit must be 1..256')
    scores=_head_scores(codec.seed_prc.zero_bit,raw_head,codec.seed_prc.permutation,channel_ber)
    base=int(''.join('1' if x>0 else '0' for x in scores[:-1]),2)
    # Infinite certainty only occurs with a noiseless encoder and channel.
    penalties=[min(abs(x),1e9) for x in scores[:-1]];heap=[(0.,-1,0)];seeds=[]
    while heap and len(seeds)<limit:
        cost,last,flips=heapq.heappop(heap);seeds.append(f'{base^flips:0{codec.seed_bits}b}')
        for i in range(last+1,codec.seed_bits):heapq.heappush(heap,(cost+penalties[i],i,flips^(1<<(codec.seed_bits-1-i))))
    return seeds,dict(assumed_channel_ber=channel_ber,marker_log_likelihood=scores[-1],seed_bit_log_likelihoods=list(scores[:-1]))

