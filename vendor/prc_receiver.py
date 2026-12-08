"""Shared received-word-only C5/BCH decoder for probes and bound chains."""
import time

from watermark_core.bits import check_bits, xor_bits
from watermark_core.prc5 import prg
from watermark_core.prc_primitives import _invert_permutation


def decode_word(codec, word, authenticate, *, max_candidates=16,
                seed_decoder='likelihood', channel_ber=.07):
    """Only a verified payload counts as reception; no encoder references."""
    if seed_decoder not in ('likelihood', 'parity'):
        raise ValueError('unknown seed decoder')
    if not 0 <= channel_ber < .5:
        raise ValueError('assumed channel BER must be in [0,.5)')
    if type(max_candidates) is not int or not 1 <= max_candidates <= 16:
        raise ValueError('seed candidates must be 1..16')
    check_bits(word)
    base = dict(received_bits=len(word), required_bits=codec.codeword_bits,
                sender_reference_used=False, seed_decoder=seed_decoder,
                assumed_channel_ber=channel_ber)
    if len(word) != codec.codeword_bits:
        return dict(base, accepted=False, strict_path=None,
                    status='incomplete_codeword' if len(word) < codec.codeword_bits
                    else 'unexpected_extra_tokens')
    started = time.perf_counter()
    raw = _invert_permutation(word, codec.permutation)
    boundary = codec.seed_prc.codeword_bits
    seed = codec.seed_prc.decode(raw[:boundary])
    strict_payload = None
    if seed is not None:
        strict_payload = codec.ecc.decode(xor_bits(
            raw[boundary:], prg(seed, codec.ecc.codeword_bits)))
    strict = dict(seed_marker_passed=seed is not None,
                  bch_returned_payload=strict_payload is not None,
                  signature_verified=strict_payload is not None and authenticate(strict_payload))
    payload = None
    target = None
    rank = None
    tested = decoded = 0
    path = False
    if strict['signature_verified']:
        payload = strict_payload
        target = xor_bits(codec.ecc.encode(payload), prg(seed, codec.ecc.codeword_bits))
        status = 'strict_authenticated'
        rank = tested = decoded = 1
        path = True
    elif seed_decoder == 'parity':
        payload, meta = codec.decode_authenticated(
            [4. if b == '1' else -4. for b in word], authenticate,
            max_candidates=max_candidates)
        status = meta['status']
        rank = meta['authenticated_candidate_rank']
        tested = meta['seed_candidates_tested']
        decoded = meta['bch_payloads_decoded']
        target = meta.get('tail_codeword')
    else:
        from prc_seed_likelihood import candidates
        seeds, _ = candidates(codec, raw[:boundary], channel_ber=channel_ber,
                              limit=max_candidates)
        for tested, candidate in enumerate(seeds, 1):
            plain = codec.ecc.decode(xor_bits(
                raw[boundary:], prg(candidate, codec.ecc.codeword_bits)))
            if plain is not None:
                decoded += 1
                if authenticate(plain):
                    payload = plain
                    rank = tested
                    target = xor_bits(codec.ecc.encode(plain),
                                      prg(candidate, codec.ecc.codeword_bits))
                    break
        status = ('likelihood_authenticated' if payload is not None else
                  'likelihood_seed_or_BCH_or_authentication_failed')
    result = dict(base, accepted=payload is not None, status=status, strict=strict,
                  strict_path=path, seed_candidate_rank=rank,
                  seed_candidates_tested=tested, bch_payloads_decoded=decoded,
                  decoded_payload_bits=payload,
                  decoder_seconds=time.perf_counter() - started)
    if target is not None:
        result['BCH_corrected_bits'] = sum(a != b for a, b in zip(raw[boundary:], target))
    return result

