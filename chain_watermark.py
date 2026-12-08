"""Delayed block authentication. Wire order: y1, y2|sig1, ..., END|sign.

Signatures are PRC/BCH-encoded RPPH digest + Ed25519 signature; public
RPPH alone does not authenticate an origin. No sampling modification.
"""
from __future__ import annotations
from dataclasses import dataclass
import secrets
import struct
import time
from hidden_tail import (Packet as BlockPacket, strict_json, seal_body as seal_block,
                         verify_bytes as verify_block, BODY_CAPACITY, MAX_BODY_BYTES)

MAGIC = b'MSISCHAIN2\n'
MAX_FRAME_BYTES = 2 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_BLOCKS = 4096
LENGTH = struct.Struct('>I')


def validate_frame(frame):
    if not isinstance(frame, dict) or set(frame) != {'kind', 'body', 'auth'}:
        raise ValueError('invalid frame fields')
    if frame['kind'] not in ('data', 'end') or not isinstance(frame['body'], str):
        raise ValueError('invalid frame kind or body')
    if frame['kind'] == 'end' and frame['body'] != '':
        raise ValueError('END must have an empty body')
    if frame['kind'] == 'data' and not frame['body']:
        raise ValueError('empty data block')
    if len(frame['body'].encode('utf-8')) > MAX_BODY_BYTES:
        raise ValueError('block too large')
    auth = frame['auth']
    if auth is not None:
        if not isinstance(auth, dict) or set(auth) != {'context', 'word'}:
            raise ValueError('invalid authentication tail')
        word = auth['word']
        if not isinstance(word, str) or not 1 <= len(word) <= 65536 or set(word) - {'0', '1'}:
            raise ValueError('invalid authentication word')


def encode_frame(frame):
    validate_frame(frame)
    # Explicit body-first framing: JSON ordering must not place auth before body.
    import json
    raw = json.dumps(dict(kind=frame['kind'], body=frame['body'], auth=frame['auth']),
                     ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode()
    if len(raw) > MAX_FRAME_BYTES:
        raise ValueError('frame too large')
    return LENGTH.pack(len(raw)) + raw


def iter_frames(stream):
    """Read bounded frames from a binary file/socket; never buffer the whole stream."""
    def read_exact(n):
        chunks = bytearray()
        while len(chunks) < n:
            part = stream.read(n - len(chunks))
            if not part:
                raise ValueError('truncated chain stream')
            chunks.extend(part)
        return bytes(chunks)
    if read_exact(len(MAGIC)) != MAGIC:
        raise ValueError('not a v2 chain stream')
    total = len(MAGIC)
    count = 0
    while True:
        first = stream.read(1)
        if not first:
            return
        size = LENGTH.unpack(first + read_exact(3))[0]
        total += 4 + size
        count += 1
        if not 1 <= size <= MAX_FRAME_BYTES or total > MAX_FILE_BYTES or count > MAX_BLOCKS + 1:
            raise ValueError('chain resource limit exceeded')
        try:
            frame = strict_json(read_exact(size))
        except RecursionError:
            raise ValueError('JSON frame nesting is too deep') from None
        validate_frame(frame)
        yield frame


@dataclass
class Packet:
    frames: list

    @property
    def body(self):
        return ''.join(frame['body'] for frame in self.frames if frame['kind'] == 'data')

    @property
    def context(self):
        return self.frames[1]['auth']['context']

    def to_bytes(self):
        wire = MAGIC + b''.join(encode_frame(frame) for frame in self.frames)
        if len(wire) > MAX_FILE_BYTES:
            raise ValueError('chain file too large')
        return wire

    @classmethod
    def from_bytes(cls, data):
        import io
        if not isinstance(data, bytes) or len(data) > MAX_FILE_BYTES:
            raise ValueError('invalid chain size')
        return cls(list(iter_frames(io.BytesIO(data))))


def split_body(body, tok, block_tokens=256):
    """Split at Unicode boundaries, re-tokenizing each independent block.

    A token slice can end inside a UTF-8 character or re-tokenize differently.
    Character boundaries avoid lossy replacement characters and preserve body.
    """
    if type(block_tokens) is not int or not 1 <= block_tokens <= BODY_CAPACITY:
        raise ValueError('block_tokens must be 1..5586')
    if not isinstance(body, str) or not body or len(body.encode('utf-8')) > MAX_FILE_BYTES:
        raise ValueError('empty or oversized body')
    start = 0
    blocks = []
    while start < len(body):
        # Search a Unicode prefix; final re-tokenization is checked by seal_block.
        end = min(len(body), start + block_tokens)
        while end > start and len(tok.encode(body[start:end], add_special_tokens=False)) > block_tokens:
            end = start + (end - start) // 2
        if end == start:
            raise ValueError('one character exceeds block token budget')
        blocks.append(body[start:end])
        if len(blocks) > MAX_BLOCKS:
            raise ValueError('too many blocks')
        start = end
    return blocks


def seal_body(body, profile, private, tok, *, completion_kind, document_id=None, block_tokens=256):
    blocks = split_body(body, tok, block_tokens)
    doc = document_id or secrets.token_hex(16)
    frames, delayed, timings = [], None, []
    for index, block in enumerate(blocks):
        packet, metrics = seal_block(block, profile, private, tok,
            completion_kind=completion_kind, document_id=doc,
            chain=dict(index=index, count=len(blocks)))
        frames.append(dict(kind='data', body=block, auth=delayed))
        delayed = dict(context=packet.context, word=packet.word)
        timings.append(metrics)
    frames.append(dict(kind='end', body='', auth=delayed))
    return Packet(frames), dict(block_count=len(blocks), block_tokens=block_tokens,
        blocks=timings, prc_bits=sum(t['prc_bits'] for t in timings),
        body_token_count=sum(t['body_token_count'] for t in timings),
        watermark_soft_bias=False, watermark_grouping=False)


class ChainReceiver:
    """One-block delayed verification. Only finish() can accept the full output.

    feed() consumes one parsed frame and authenticates the pending previous block.
    The caller must read to transport EOF and call finish(); END alone is not
    whole-document success, since unexpected trailing frames must be rejected.
    """
    def __init__(self, profile, tok, *, expected_document_id=None):
        self.profile, self.tok = profile, tok
        profile.check_tokenizer(tok)
        self.expected_document_id = expected_document_id
        self.pending = None
        self.received = 0
        self.reports, self.recovered = [], []
        self.binding = None
        self.ended = False
        self.error = None
        self.started = time.perf_counter()

    def feed(self, frame):
        if self.error:
            raise ValueError('receiver already failed')
        try:
            validate_frame(frame)
            if self.ended:
                raise ValueError('data after END')
            if self.received == 0:
                if frame['kind'] != 'data' or frame['auth'] is not None:
                    raise ValueError('first block must have no delayed signature')
                self.pending = frame['body']
                self.received = 1
                return None
            auth = frame['auth']
            if auth is None:
                raise ValueError('missing previous-block signature')
            ctx = auth['context']
            self.profile.check_context(ctx)
            chain = ctx['chain']
            expected_index = len(self.reports)
            if chain['index'] != expected_index:
                raise ValueError('out-of-order or duplicated signature')
            binding = (ctx['document_id'], chain['count'], ctx['completion_kind'])
            if self.binding is not None and binding != self.binding:
                raise ValueError('cross-document or inconsistent chain context')
            if self.expected_document_id is not None and ctx['document_id'] != self.expected_document_id:
                raise ValueError('unexpected document ID')
            if frame['kind'] == 'end':
                if expected_index != chain['count'] - 1 or self.received != chain['count']:
                    raise ValueError('premature END or missing data blocks')
            elif self.received >= chain['count']:
                raise ValueError('expected END after final block')
            report = verify_block(BlockPacket(ctx, self.pending, auth['word']).to_bytes(), self.profile, self.tok)
            report['block_index'] = expected_index
            self.reports.append(report)
            if not report['accepted']:
                raise ValueError('block authentication failed: ' + report['status'])
            self.binding = binding
            self.recovered.append(report['recovered_text'])
            if frame['kind'] == 'end':
                self.ended = True
                self.pending = None
            else:
                self.pending = frame['body']
                self.received += 1
            if self.received > MAX_BLOCKS:
                raise ValueError('too many blocks')
            return report
        except (ValueError, TypeError, KeyError, UnicodeError, OverflowError) as exc:
            self.error = str(exc)
            raise ValueError(self.error) from exc

    def finish(self):
        accepted = bool(not self.error and self.ended and self.binding
            and len(self.reports) == self.binding[1] == self.received
            and all(r['accepted'] for r in self.reports))
        stages = [r['signature_stage'] for r in self.reports]
        return dict(accepted=accepted, status='authenticated' if accepted else 'chain_incomplete_or_failed',
            error=self.error, scope='all blocks authenticated in delayed-signature container',
            blocks_received=self.received, blocks_verified=sum(r['accepted'] for r in self.reports),
            expected_blocks=self.binding[1] if self.binding else None,
            signatures_recovered=sum(r.get('signature_recovery', {}).get('recovered', False) for r in self.reports),
            signatures_verified=sum(r['signature_stage']['verified'] for r in self.reports),
            terminal_received=self.ended, blocks=self.reports,
            recovered_text=''.join(self.recovered) if accepted else None,
            document_id=self.binding[0] if accepted else None,
            subject_mapping=dict(verified=accepted, subject_id=self.profile.data['subject_id']),
            signature_stage=dict(attempted=any(s['attempted'] for s in stages),
                verified=accepted, checks=sum(s['checks'] for s in stages)),
            sender_reference_used=False, receiver_total_seconds=time.perf_counter()-self.started)


def verify_stream(stream, profile, tok, *, expected_document_id=None):
    receiver = ChainReceiver(profile, tok, expected_document_id=expected_document_id)
    try:
        for frame in iter_frames(stream):
            receiver.feed(frame)
    except (ValueError, TypeError, KeyError, UnicodeError, OverflowError) as exc:
        receiver.error = str(exc)
    return receiver.finish()


def verify_bytes(data, profile, tok):
    import io
    return verify_stream(io.BytesIO(data), profile, tok)

