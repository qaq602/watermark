"""Received-only C5/BCH decoder with retained pre-ECC signature candidates.

The vendored primitives remain unchanged. Systematic BCH stores the message
before parity; a candidate is extracted only after undoing permutation and
candidate-seed PRG masking. It is NOT a recovered valid signature by itself.
"""
import time
from watermark_core.bits import check_bits, xor_bits
from watermark_core.prc5 import prg
from watermark_core.prc_primitives import _invert_permutation


def decode_word(codec, word, authenticate, *, max_candidates=16,
                seed_decoder='likelihood', channel_ber=.07):
    if seed_decoder not in ('likelihood', 'parity') or not 0 <= channel_ber < .5:
        raise ValueError('invalid decoder settings')
    if type(max_candidates) is not int or not 1 <= max_candidates <= 16:
        raise ValueError('seed candidates must be 1..16')
    if seed_decoder == 'parity':
        from prc_receiver import decode_word as original_decode
        return original_decode(codec, word, authenticate, max_candidates=max_candidates,
                               seed_decoder=seed_decoder, channel_ber=channel_ber)
    check_bits(word)
    base = dict(received_bits=len(word), required_bits=codec.codeword_bits,
                sender_reference_used=False, seed_decoder=seed_decoder,
                assumed_channel_ber=channel_ber)
    trace=[]
    if len(word) != codec.codeword_bits:
        return dict(base, accepted=False, strict_path=None, bch_attempts=trace,
                    failure_stage='framing', status='incomplete_or_extra_codeword_bits')
    started=time.perf_counter()
    raw=_invert_permutation(word, codec.permutation)
    boundary=codec.seed_prc.codeword_bits
    digest_bits=codec.message_bits-512
    if digest_bits<1:
        raise ValueError('diagnostic adapter expects digest + 512-bit signature')

    def attempt(seed, path, rank):
        unmasked=xor_bits(raw[boundary:],prg(seed,codec.ecc.codeword_bits))
        systematic=unmasked[:codec.message_bits]
        record=dict(attempt_id=len(trace), seed_path=path, seed_candidate_rank=rank,
            seed_candidate_bits=seed, candidate_seed_is_sender_reference=False,
            pre_ecc_signature_hex=int(systematic[digest_bits:],2).to_bytes(64,'big').hex(),
            pre_ecc_digest_bits=systematic[:digest_bits], input_bch_word_bits=unmasked,
            pre_ecc_is_verified_recovery=False)
        trace.append(record)  # Retained even when BCH returns failure.
        plain=codec.ecc.decode(unmasked)
        valid=bool(plain is not None and authenticate(plain))
        record.update(bch_returned_payload=plain is not None,
            post_ecc_digest_bits=plain[:digest_bits] if plain is not None else None,
            post_ecc_signature_hex=int(plain[digest_bits:],2).to_bytes(64,'big').hex() if plain is not None else None,
            post_ecc_signature_verified=valid,
            failure_stage=None if valid else ('BCH_decode' if plain is None else 'signature_verification'))
        return plain, valid, record

    seed=codec.seed_prc.decode(raw[:boundary])
    plain=None; valid=False
    if seed is not None:
        plain,valid,_=attempt(seed,'strict',1)
    strict=dict(seed_marker_passed=seed is not None, bch_returned_payload=plain is not None,
                signature_verified=valid)
    payload=plain if valid else None
    accepted_seed=seed if valid else None
    rank=1 if valid else None
    tested=1 if valid else 0
    decoded=int(plain is not None)
    strict_path=valid
    if not valid:
        from prc_seed_likelihood import candidates
        seeds,_=candidates(codec,raw[:boundary],channel_ber=channel_ber,limit=max_candidates)
        decoded=0
        for tested,candidate in enumerate(seeds,1):
            plain,valid,_=attempt(candidate,'likelihood',tested)
            if plain is not None:
                decoded+=1
            if valid:
                payload=plain; accepted_seed=candidate; rank=tested
                break
    failure_stage=None
    if payload is None:
        failure_stage='signature_verification' if any(t['bch_returned_payload'] for t in trace) else 'BCH_decode_all_seed_candidates'
    result=dict(base, accepted=payload is not None, strict=strict, strict_path=strict_path,
        status=('strict_authenticated' if strict_path else 'likelihood_authenticated') if payload is not None else 'seed_or_BCH_or_authentication_failed',
        seed_candidate_rank=rank, seed_candidates_tested=tested, bch_payloads_decoded=decoded,
        decoded_payload_bits=payload, bch_attempts=trace, failure_stage=failure_stage,
        decoder_seconds=time.perf_counter()-started)
    if payload is not None:
        target=xor_bits(codec.ecc.encode(payload),prg(accepted_seed,codec.ecc.codeword_bits))
        result['BCH_corrected_bits']=sum(a!=b for a,b in zip(raw[boundary:],target))
    return result

