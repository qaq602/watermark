"""Per-block RPPH digest, Ed25519 authentication, and PRC/BCH coding.

Transport and whole-document acceptance are implemented in chain_watermark.py.
These experimental Module-SIS parameters have no assessed security level.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import secrets
import struct
import time

import bootstrap  # noqa: F401
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sis_rpph.module_sis import ModuleSISRPPH
from sis_rpph.bits import token_ids_to_bits, bits_to_token_ids, xor_bits
from watermark_core.prc5 import Construction5
from watermark_core.ring import next_prime
from prc_receiver_diagnostics import decode_word

PROTOCOL = 'module-sis-chain-block-v2'
MAGIC = b'PRCHID1\n'
HEADER = struct.Struct('>IQI')  # context bytes, visible UTF-8 bytes, PRC bits
MAX_CONTEXT_BYTES = 16 * 1024
MAX_BODY_BYTES = 1024 * 1024
MAX_FILE_BYTES = MAX_BODY_BYTES + MAX_CONTEXT_BYTES + 65536
BODY_CAPACITY = 5586
DOMAIN = b'MODULE-SIS-CHAIN-BLOCK-v2\x00'
CONTEXT_KEYS = {'protocol', 'profile_id', 'subject_id', 'document_id',
                'body_token_count', 'completion_kind', 'chain'}
COMPLETIONS = {'eos', 'max_new_tokens', 'imported_text', 'synthetic_fixture',
               'api_stop', 'api_length', 'api_incomplete'}


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(',', ':')).encode('utf-8')


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def strict_json(data):
    return json.loads(data, object_pairs_hook=unique_object,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('non-finite JSON')))


def tokenizer_identity(tok):
    backend = getattr(tok, 'backend_tokenizer', None)
    data = json.loads(backend.to_str()) if backend else {'vocab': tok.get_vocab()}
    data.pop('padding', None)
    data.pop('truncation', None)
    data['special_ids'] = sorted(tok.all_special_ids)
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def pack_bits(bits):
    if not isinstance(bits, str) or not bits or set(bits) - {'0', '1'}:
        raise ValueError('invalid bit string')
    padded = bits + '0' * (-len(bits) % 8)
    return int(padded, 2).to_bytes(len(padded) // 8, 'big')


def unpack_bits(data, count):
    if type(count) is not int or count < 1 or len(data) != (count + 7) // 8:
        raise ValueError('invalid packed bit length')
    full = ''.join(f'{value:08b}' for value in data)
    if '1' in full[count:]:
        raise ValueError('nonzero final padding bits')
    return full[:count]


@dataclass(frozen=True)
class Packet:
    context: dict
    body: str
    word: str

    def to_bytes(self):
        context = canonical(self.context)
        body = self.body.encode('utf-8')
        if not 1 <= len(context) <= MAX_CONTEXT_BYTES or len(body) > MAX_BODY_BYTES:
            raise ValueError('container size limit exceeded')
        tail = pack_bits(self.word)
        return MAGIC + HEADER.pack(len(context), len(body), len(self.word)) + context + body + tail

    @classmethod
    def from_bytes(cls, data):
        start = len(MAGIC) + HEADER.size
        if not isinstance(data, bytes) or not start <= len(data) <= MAX_FILE_BYTES:
            raise ValueError('invalid container size')
        if data[:len(MAGIC)] != MAGIC:
            raise ValueError('missing authentication container magic')
        context_size, body_size, bits = HEADER.unpack_from(data, len(MAGIC))
        if not 1 <= context_size <= MAX_CONTEXT_BYTES or body_size > MAX_BODY_BYTES or not 1 <= bits <= 65536:
            raise ValueError('invalid container framing')
        if len(data) != start + context_size + body_size + (bits + 7) // 8:
            raise ValueError('truncated container or unexpected trailing data')
        raw_context = data[start:start + context_size]
        context = strict_json(raw_context)
        if not isinstance(context, dict) or canonical(context) != raw_context:
            raise ValueError('context is not canonical JSON')
        start += context_size
        body = data[start:start + body_size].decode('utf-8', errors='strict')
        word = unpack_bits(data[start + body_size:], bits)
        return cls(context, body, word)


@dataclass
class Profile:
    data: dict
    rpph: ModuleSISRPPH
    codec: Construction5

    @classmethod
    def load(cls, data):
        if not isinstance(data, dict) or data.get('protocol') != PROTOCOL:
            raise ValueError('not a hidden-tail profile; old chain keys cannot be reused')
        material = {key: value for key, value in data.items() if key != 'profile_id'}
        expected = hashlib.shake_256(canonical(material)).hexdigest(32)
        if data.get('profile_id') != expected:
            raise ValueError('trusted profile fingerprint mismatch')
        rpph = ModuleSISRPPH.from_public_parameters(data['rpph'])
        codec = Construction5.from_dict(data['codec'])
        width = (data['vocab_size'] - 1).bit_length()
        if (data['body_capacity'] != BODY_CAPACITY or data['token_width'] != width
                or rpph.block_bits != width * BODY_CAPACITY
                or codec.message_bits != rpph.hash_bits + 512
                or rpph.max_substitutions != 18 or rpph.module_degree != 8
                or rpph.module_rank != 2 or rpph.sis_modulus != 65537
                or codec.ecc.max_errors != 190 or codec.seed_bits != 16
                or codec.seed_prc.codeword_bits != 2176):
            raise ValueError('profile is outside the registered functional preset')
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(data['ed25519_public_key']))
        return cls(data, rpph, codec)

    @property
    def profile_id(self):
        return self.data['profile_id']

    def feature(self, ids):
        if not 1 <= len(ids) <= BODY_CAPACITY:
            raise ValueError('visible body token count outside registered capacity')
        bits = token_ids_to_bits(ids, token_width=self.data['token_width'],
                                 vocab_size=self.data['vocab_size'])
        return bits + '0' * (self.rpph.block_bits - len(bits))

    def check_tokenizer(self, tok):
        if tokenizer_identity(tok) != self.data['tokenizer_fingerprint']:
            raise ValueError('receiver tokenizer does not match trusted profile')

    def check_context(self, context):
        if not isinstance(context, dict) or set(context) != CONTEXT_KEYS:
            raise ValueError('unexpected signed context fields')
        if (context['protocol'] != PROTOCOL or context['profile_id'] != self.profile_id
                or context['subject_id'] != self.data['subject_id']):
            raise ValueError('untrusted profile or subject')
        chain = context['chain']
        if (not isinstance(chain, dict) or set(chain) != {'index', 'count'}
                or type(chain['index']) is not int or type(chain['count']) is not int
                or not 1 <= chain['count'] <= 4096
                or not 0 <= chain['index'] < chain['count']):
            raise ValueError('invalid signed chain position')
        doc = context['document_id']
        if not isinstance(doc, str) or len(doc) != 32 or any(c not in '0123456789abcdef' for c in doc):
            raise ValueError('invalid document ID')
        if type(context['body_token_count']) is not int or not 1 <= context['body_token_count'] <= BODY_CAPACITY:
            raise ValueError('invalid signed body token count')
        if context['completion_kind'] not in COMPLETIONS:
            raise ValueError('invalid completion kind')


def create_profile(tok, *, vocab_size, subject_id, model_id):
    if not isinstance(subject_id, str) or not 1 <= len(subject_id) <= 128:
        raise ValueError('subject ID must have 1..128 characters')
    if type(vocab_size) is not int or vocab_size < 256:
        raise ValueError('invalid vocabulary size')
    width = (vocab_size - 1).bit_length()
    rpph = ModuleSISRPPH.sample(block_bits=BODY_CAPACITY * width, max_substitutions=18,
                              field_modulus=next_prime(BODY_CAPACITY * width),
                              sis_modulus=65537, module_degree=8, module_rank=2)
    codec = Construction5.keygen(rpph.hash_bits + 512, seed_bits=16, zero_block_bits=128,
                                zero_generator_bits=16, zero_checks=96,
                                bch_errors=190, field_bits=12, primitive=0x1053)
    private = Ed25519PrivateKey.generate()
    data = dict(protocol=PROTOCOL, model_id=model_id, subject_id=subject_id,
                body_capacity=BODY_CAPACITY, vocab_size=vocab_size, token_width=width,
                tokenizer_fingerprint=tokenizer_identity(tok), rpph=rpph.public_parameters(),
                codec=codec.to_dict(), ed25519_public_key=private.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex())
    data['profile_id'] = hashlib.shake_256(canonical(data)).hexdigest(32)
    return Profile.load(data), private


def signature_message(context, digest):
    encoded = canonical(context)
    return DOMAIN + len(encoded).to_bytes(4, 'big') + encoded + len(digest).to_bytes(4, 'big') + pack_bits(digest)


def seal_body(body, profile, private, tok, *, completion_kind, document_id=None, chain=None):
    profile.check_tokenizer(tok)
    if private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex() != profile.data['ed25519_public_key']:
        raise ValueError('signing key does not match trusted profile')
    ids = list(tok.encode(body, add_special_tokens=False))
    if '\ufffd' in body or tok.decode(ids, skip_special_tokens=False, clean_up_tokenization_spaces=False) != body:
        raise ValueError('body is not losslessly tokenizable')
    context = dict(protocol=PROTOCOL, profile_id=profile.profile_id,
                   subject_id=profile.data['subject_id'], document_id=document_id or secrets.token_hex(16),
                   body_token_count=len(ids), completion_kind=completion_kind,
                   chain=chain if chain is not None else dict(index=0, count=1))
    profile.check_context(context)
    started = time.perf_counter()
    digest = profile.rpph.hash(profile.feature(ids))
    digest_seconds = time.perf_counter() - started
    started = time.perf_counter()
    signature = private.sign(signature_message(context, digest))
    signature_seconds = time.perf_counter() - started
    payload = digest + ''.join(f'{value:08b}' for value in signature)
    started = time.perf_counter()
    word = profile.codec.encode(payload)  # Exactly one encoding; no oracle/retry.
    encode_seconds = time.perf_counter() - started
    return Packet(context, body, word), dict(
        original_signature_hex=signature.hex(), signed_digest_bits=digest,
        body_token_count=len(ids), feature_capacity_tokens=BODY_CAPACITY,
        digest_bits=len(digest), signature_bits=512, payload_bits=len(payload),
        prc_bits=len(word), prc_packed_bytes=(len(word) + 7) // 8,
        digest_seconds=digest_seconds, signature_seconds=signature_seconds,
        prc_encode_seconds=encode_seconds, llm_generated_authentication_tokens=0)


def verify_bytes(data, profile, tok):
    """Receiver input is only received bytes + trusted profile/tokenizer."""
    started = time.perf_counter()
    rpph = dict(attempted=False, status='not_run', bit_limit=profile.rpph.max_substitutions,
                expected_token_count=None, received_token_count=None, corrected_feature_bits=None,
                digest_bit_count=profile.rpph.hash_bits, signed_digest_bits=None,
                submitted_digest_bits=None, recomputed_digest_bits=None,
                recomputed_matches_signed=None)
    report = dict(protocol=PROTOCOL, scope='complete authenticated container, not visible-TXT watermark',
                  accepted=False, status='framing_failed', sender_reference_used=False,
                  signature_stage=dict(attempted=False, verified=False, checks=0),
                  issuer_identity=dict(verified=False),
                  subject_mapping=dict(verified=False), recovered_text=None,
                  rpph_receiver=rpph,
                  signature_recovery=dict(recovered=False, signature_hex=None,
                                          signature_sha256=None))
    try:
        packet = Packet.from_bytes(data)
        report['status'] = 'context_failed'
        profile.check_context(packet.context)
        profile.check_tokenizer(tok)
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile.data['ed25519_public_key']))

        def authenticate(payload):
            if len(payload) != profile.rpph.hash_bits + 512:
                return False
            digest = payload[:profile.rpph.hash_bits]
            try:
                profile.rpph.parse_hash(digest)
            except (TypeError, ValueError):
                return False
            report['signature_stage']['attempted'] = True
            report['signature_stage']['checks'] += 1
            try:
                signature = int(payload[profile.rpph.hash_bits:], 2).to_bytes(64, 'big')
                public.verify(signature, signature_message(packet.context, digest))
            except (InvalidSignature, TypeError, ValueError, OverflowError):
                return False
            report['signature_stage']['verified'] = True
            return True

        decoded = decode_word(profile.codec, packet.word, authenticate,
                              seed_decoder='likelihood', channel_ber=.07, max_candidates=16)
        payload = decoded.pop('decoded_payload_bits', None)
        # Diagnostic candidates do not affect decoder choice or authentication.
        for attempt in decoded.get('bch_attempts', []):
            try:
                candidate_digest=attempt['pre_ecc_digest_bits']
                profile.rpph.parse_hash(candidate_digest)
                public.verify(bytes.fromhex(attempt['pre_ecc_signature_hex']),
                              signature_message(packet.context, candidate_digest))
                attempt['pre_ecc_ed25519_valid']=True
            except (InvalidSignature, ValueError, TypeError):
                attempt['pre_ecc_ed25519_valid']=False
        report['prc_receiver'] = decoded
        report['status'] = 'prc_or_signature_failed'
        if payload is None:
            return report
        # Export the actual authenticated decoder output, before content validation.
        # Signatures are public verification artifacts, never private signing keys.
        digest = payload[:profile.rpph.hash_bits]
        rpph['signed_digest_bits'] = digest
        signature = int(payload[profile.rpph.hash_bits:], 2).to_bytes(64, 'big')
        report['signature_recovery'] = dict(recovered=True, signature_hex=signature.hex(),
            signature_sha256=hashlib.sha256(signature).hexdigest(), signature_bits=512,
            signed_digest_bits=digest, signed_context=packet.context,
            source='received PRC/BCH decoder output; authenticated before export')
        report['issuer_identity'] = dict(verified=True, subject_id=profile.data['subject_id'],
                                         profile_id=profile.profile_id,
                                         signed_document_id=packet.context['document_id'],
                                         source='Ed25519 signature and locally trusted profile')
        mark = time.perf_counter()
        ids = list(tok.encode(packet.body, add_special_tokens=False))
        report['body_tokenization_seconds'] = time.perf_counter() - mark
        rpph.update(expected_token_count=packet.context['body_token_count'],
                    received_token_count=len(ids))
        report['status'] = 'body_length_mismatch'
        if len(ids) != packet.context['body_token_count']:
            rpph['status'] = report['status']
            return report
        rpph['attempted'] = True
        candidate = profile.feature(ids)
        mark = time.perf_counter()
        candidate_hash = profile.rpph.hash(candidate)
        rpph['submitted_digest_bits'] = candidate_hash
        if candidate_hash == digest:
            restored = candidate
            recomputed_hash = candidate_hash
        else:
            difference = profile.rpph.recover_difference(digest, candidate)
            report['status'] = 'body_recovery_failed'
            if difference is None:
                return report
            restored = xor_bits(candidate, difference)
            recomputed_hash = profile.rpph.hash(restored)
        recomputed_matches_signed = recomputed_hash == digest
        rpph.update(recomputed_digest_bits=recomputed_hash, recomputed_matches_signed=recomputed_matches_signed)
        if not recomputed_matches_signed:
            return report
        boundary = len(ids) * profile.data['token_width']
        report['status'] = 'nonzero_recovered_padding'
        if '1' in restored[boundary:]:
            return report
        recovered = bits_to_token_ids(restored[:boundary], token_width=profile.data['token_width'],
                                     vocab_size=profile.data['vocab_size'])
        text = tok.decode(recovered, skip_special_tokens=False, clean_up_tokenization_spaces=False)
        report['status'] = 'recovered_text_roundtrip_failed'
        if list(tok.encode(text, add_special_tokens=False)) != recovered or '\ufffd' in text:
            return report
        report.update(accepted=True, status='authenticated', recovered_text=text,
                      recovered_feature_bit_changes=sum(a != b for a, b in zip(restored, candidate)),
                      body_recovery_seconds=time.perf_counter() - mark,
                      document_id=packet.context['document_id'],
                      natural_eos_claim=packet.context['completion_kind'] == 'eos',
                      api_natural_stop_claim=packet.context['completion_kind'] == 'api_stop',
                      subject_mapping=dict(verified=True, subject_id=profile.data['subject_id'],
                                           source='locally trusted profile, not packet-supplied key'))
        return report
    except (ValueError, TypeError, KeyError, UnicodeError, OverflowError) as exc:
        report['error'] = str(exc)
        return report
    finally:
        if rpph['attempted']:
            rpph.update(status=report['status'],
                        corrected_feature_bits=report.get('recovered_feature_bit_changes'))
        report['receiver_total_seconds'] = time.perf_counter() - started


class FixtureTokenizer:
    """Byte fixture for CPU protocol tests; NEVER represents actual Qwen output."""
    all_special_ids = []

    def get_vocab(self):
        return {f'byte-{i}': i for i in range(256)}

    def encode(self, text, add_special_tokens=False):
        return list(text.encode('utf-8'))

    def decode(self, ids, skip_special_tokens=False, clean_up_tokenization_spaces=False):
        return bytes(ids).decode('utf-8', errors='strict')

