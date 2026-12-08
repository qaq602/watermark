"""CLI for Module-SIS RPPH delayed block authentication (v2)."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import sys
import time
import shutil
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hidden_tail import (FixtureTokenizer, Profile, create_profile,
                         strict_json)
from chain_watermark import Packet, seal_body, verify_bytes, verify_stream, MAX_FILE_BYTES
from generation_backend import (add_generation_options, backend_config, make_generator,
                                natural_completion, preflight_generation)
from runtime_support import atomic_json, tokenizer_vocab_size
from text_registry import record_issuance, registry_path, verify_text


def save_json(path, value):
    atomic_json(path, value)


def read_message(path):
    with Path(path).open('rb') as stream:
        value = stream.read(MAX_FILE_BYTES + 1)
    if len(value) > MAX_FILE_BYTES:
        raise ValueError('message exceeds resource limit')
    return value


def load_profile(folder):
    return Profile.load(strict_json((Path(folder) / 'trusted_profile.json').read_bytes()))


def get_tokenizer(args):
    if getattr(args, 'fixture', False):
        return FixtureTokenizer()
    if not args.model_path:
        raise ValueError('--model-path is required outside explicit CPU fixture tests')
    from qwen_adapter import load_tokenizer
    return load_tokenizer(args.model_path)


def init(args):
    folder = Path(args.key_dir)
    if folder.exists():
        raise ValueError('Key directory already exists; existing keys will not be regenerated or overwritten')
    tok = get_tokenizer(args)
    if args.fixture:
        vocab, model_id = 151936, 'synthetic-byte-fixture-NOT-QWEN'
    else:
        vocab, model_id = tokenizer_vocab_size(args.model_path), 'Qwen2.5-0.5B-Instruct/local-declared'
    profile, private = create_profile(tok, vocab_size=vocab, subject_id=args.subject,
                                      model_id=getattr(args, 'profile_model_id', None) or model_id)
    private_bytes = private.private_bytes(serialization.Encoding.Raw,
                                         serialization.PrivateFormat.Raw, serialization.NoEncryption())
    path = folder / 'signer_private.json'
    folder.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix='.' + folder.name + '.', dir=folder.parent))
    try:
        save_json(temporary / 'trusted_profile.json', profile.data)
        save_json(temporary / 'signer_private.json', dict(protocol=profile.data['protocol'],
                  profile_id=profile.profile_id, ed25519_private_key=private_bytes.hex()))
        if folder.exists():
            raise ValueError('Key directory appeared during initialization; refusing to overwrite')
        temporary.rename(folder)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)
    print(json.dumps(dict(initialized=True, profile_id=profile.profile_id,
                          digest_bits=profile.rpph.hash_bits,
                          prc_bits=profile.codec.codeword_bits,
                          private_key_file=str(path)), ensure_ascii=False))


def load_signer(folder, profile):
    value = strict_json((Path(folder) / 'signer_private.json').read_bytes())
    if value['protocol'] != profile.data['protocol'] or value['profile_id'] != profile.profile_id:
        raise ValueError('private key belongs to a different experiment profile')
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(value['ed25519_private_key']))
    public_hex = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    if public_hex != profile.data['ed25519_public_key']:
        raise ValueError('Signing private key does not match the trusted profile public key')
    return private


def recovered_signatures(blocks):
    return [dict(block_index=block.get('block_index', 0),
                 signature_verified=block['signature_stage']['verified'],
                 block_authenticated=block['accepted'], **block.get('signature_recovery', {}))
            for block in blocks]


def write_receiver(folder, report):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=False)
    report = dict(report)
    recovered = report.pop('recovered_text', None)
    save_json(folder / 'detection.json', report)
    save_json(folder / 'recovered_signatures.json', recovered_signatures(report.get('blocks', [report])))
    (folder / 'recovered.txt').write_bytes((recovered or '').encode('utf-8'))


def seal_and_record(folder, body, profile, private, tok, generation, start, block_tokens=256, registry=None):
    (folder / 'visible.txt').write_bytes(body.encode('utf-8'))
    packet, timings = seal_body(body, profile, private, tok,
                                completion_kind=generation['completion_kind'], block_tokens=block_tokens)
    mark = time.perf_counter()
    wire = packet.to_bytes()
    timings['serialization_seconds'] = time.perf_counter() - mark
    mark = time.perf_counter()
    path = folder / 'message.prcmsg'
    path.write_bytes(wire)
    timings['message_write_seconds'] = time.perf_counter() - mark
    # Reopen the saved message; no sender IDs, payload, or true seed in reception.
    mark = time.perf_counter()
    received = read_message(path)
    timings['message_readback_seconds'] = time.perf_counter() - mark
    report = verify_bytes(received, profile, tok)
    write_receiver(folder / 'receiver', report)
    record = dict(
        protocol=profile.data['protocol'], complete=True,
        container_authenticated=report['accepted'],
        natural_completion_eligible=bool(report['accepted'] and natural_completion(generation)),
        generation=generation, stages=timings,
        independent_receiver_seconds=report['receiver_total_seconds'],
        message_bytes=len(wire), transport_sha256=hashlib.sha256(wire).hexdigest(),
        document_id=packet.context['document_id'],
        subject_mapping=report['subject_mapping'], errors=[],
        measurement_note='wall time excludes model load and final result.json write')
    if registry is not None and report['accepted']:
        if report['recovered_text'] != body or received != wire:
            raise ValueError('Stored credential differs from issued document')
        mark = time.perf_counter()
        credential_id = record_issuance(registry, profile, packet, wire)
        record['registry_write_seconds'] = time.perf_counter() - mark
        record['credential_id'] = credential_id
        (folder / 'credential_id.txt').write_text(credential_id + '\n', encoding='ascii')
    record['entry_wall_seconds_before_final_result_write'] = time.perf_counter() - start
    save_json(folder / 'result.json', record)
    return record


def generate_one(args, generator, profile, private, prompt, folder, seed):
    folder.mkdir(parents=True, exist_ok=False)
    save_json(folder / 'request.json', dict(prompt=prompt, seed=seed,
                                          max_new_tokens=args.max_new_tokens,
                                          generation_backend=backend_config(args)))
    start = time.perf_counter()
    try:
        text, generation = generator.generate(prompt, max_new_tokens=args.max_new_tokens,
                                               seed=seed, greedy=args.greedy)
        save_json(folder / 'generation.json', generation)
        return seal_and_record(folder, text, profile, private, generator.tokenizer, generation, start, args.block_tokens, registry_path(args))
    except (Exception, KeyboardInterrupt) as exc:
        record = dict(complete=False, container_authenticated=False,
                      natural_completion_eligible=False,
                      interrupted=isinstance(exc, KeyboardInterrupt),
                      errors=[dict(type=type(exc).__name__, message=str(exc))],
                      entry_wall_seconds_before_final_result_write=time.perf_counter() - start)
        from deepseek_adapter import DeepSeekAPIError
        record['fatal_backend_error'] = isinstance(exc, DeepSeekAPIError)
        save_json(folder / 'result.json', record)
        generation_file = folder / 'generation.json'
        if generation_file.exists():
            record['generation'] = strict_json(generation_file.read_bytes())
            save_json(folder / 'result.json', record)
        return record


def summarize(rows):
    attempted = len(rows)
    good = sum(r['natural_completion_eligible'] for r in rows)
    interval = None
    if attempted:
        z = 1.959963984540054
        p = good / attempted
        denominator = 1 + z * z / attempted
        center = (p + z * z / (2 * attempted)) / denominator
        radius = z * math.sqrt(p * (1 - p) / attempted + z * z / (4 * attempted**2)) / denominator
        interval = [max(0, center - radius), min(1, center + radius)]
    return dict(attempted=attempted, complete=sum(r['complete'] for r in rows),
                container_authenticated=sum(r['container_authenticated'] for r in rows),
                natural_completion_eligible=good,
                natural_eos_claims=sum(bool(r.get('generation', {}).get('natural_eos')) for r in rows),
                api_natural_stop_claims=sum(bool(r.get('generation', {}).get('api_natural_stop')) for r in rows),
                safety_limit_records=sum(r.get('generation', {}).get('completion_kind') in ('max_new_tokens', 'api_length') for r in rows),
                interrupted=sum(bool(r.get('interrupted')) for r in rows),
                errors=sum(bool(r['errors']) for r in rows),
                natural_authenticated_fraction_all_attempts=good / attempted if attempted else None,
                descriptive_wilson_95=interval,
                interval_note='descriptive only; fixed-key and sample dependence not adjusted',
                scope='new independent container experiment, not original TXT study')


def generate(args):
    if not 1 <= args.max_new_tokens <= 1048576:
        raise ValueError('safety limit must be 1..1048576; model context also applies')
    profile = load_profile(args.key_dir)
    private = load_signer(args.key_dir, profile)
    if Path(args.output).exists():
        raise ValueError('output already exists; use a new independent run directory')
    preflight_generation(args)
    mark = time.perf_counter()
    generator = make_generator(args)
    initialization_seconds = time.perf_counter() - mark
    model_load_seconds = initialization_seconds if backend_config(args) is None else None
    profile.check_tokenizer(generator.tokenizer)
    if args.command == 'generate':
        prompt = args.prompt if args.prompt is not None else Path(args.prompt_file).read_text(encoding='utf-8-sig')
        result = generate_one(args, generator, profile, private, prompt, Path(args.output), args.seed)
        result['model_load_seconds'] = model_load_seconds
        result['backend_initialization_seconds'] = initialization_seconds
        save_json(Path(args.output) / 'result.json', result)
        summary_keys = ('complete', 'container_authenticated', 'natural_completion_eligible', 'credential_id')
        print(json.dumps({key: result[key] for key in summary_keys if key in result}, ensure_ascii=False))
        if result.get('interrupted'):
            return 130
        return 0 if result['complete'] and result['container_authenticated'] else 2
    root = Path(args.output)
    root.mkdir(parents=True, exist_ok=False)
    save_json(root / 'run_settings.json', dict(vars(args), generation_backend=backend_config(args), model_load_seconds=model_load_seconds,
                                              backend_initialization_seconds=initialization_seconds,
                                              profile_id=profile.profile_id))
    rows = []
    save_json(root / 'summary.json', summarize(rows))
    with Path(args.prompts).open(encoding='utf-8-sig') as stream, (root / 'attempts.jsonl').open('w', encoding='utf-8') as log:
        for index, line in enumerate(stream):
            if args.limit is not None and index >= args.limit:
                break
            sample_id = f'case_{index:05d}'
            try:
                value = strict_json(line)
                prompt = value['prompt']
                if not isinstance(prompt, str) or not prompt.strip():
                    raise ValueError('prompt must be a nonempty string')
                result = generate_one(args, generator, profile, private, prompt,
                                      root / 'samples' / sample_id, args.seed + index)
            except Exception as exc:
                result = dict(complete=False, container_authenticated=False,
                              natural_completion_eligible=False,
                              errors=[dict(type=type(exc).__name__, message=str(exc))])
                failed = root / 'samples' / sample_id
                failed.mkdir(parents=True, exist_ok=True)
                save_json(failed / 'result.json', result)
            row = dict(sample_id=sample_id, **result)
            rows.append(row)
            log.write(json.dumps(row, ensure_ascii=False) + '\n')
            log.flush()
            summary = summarize(rows)
            save_json(root / 'summary.json', summary)
            print(json.dumps(dict(sample_id=sample_id, **summary)), flush=True)
            if result.get('interrupted'):
                return 130
            if result.get('fatal_backend_error'):
                return 2
    return 0 if rows and all(r['complete'] and r['container_authenticated'] for r in rows) else 2


def seal(args):
    tok = get_tokenizer(args)
    profile = load_profile(args.key_dir)
    private = load_signer(args.key_dir, profile)
    folder = Path(args.output)
    folder.mkdir(parents=True, exist_ok=False)
    body = Path(args.text_file).read_bytes().decode('utf-8')
    generation = dict(completion_kind='imported_text', natural_eos=False,
                      scope='imported visible text; no claim of a measured model EOS')
    result = seal_and_record(folder, body, profile, private, tok, generation, time.perf_counter(), args.block_tokens, registry_path(args))
    print(json.dumps(dict(container_authenticated=result['container_authenticated'],
                          credential_id=result.get('credential_id'))))
    return 0 if result['container_authenticated'] else 2


def query_text(args):
    if args.text is not None:
        submitted = args.text
    elif args.text_file == '-':
        submitted = sys.stdin.buffer.read(MAX_FILE_BYTES + 1).decode('utf-8')
    else:
        submitted = read_message(args.text_file).decode('utf-8')
    report = verify_text(args.registry, submitted, get_tokenizer(args),
                         credential_id=args.credential_id, include_details=bool(args.output))
    if args.output:
        folder = Path(args.output).expanduser().resolve()
        folder.mkdir(parents=True, exist_ok=False)
        detection = folder / 'detection.json'
        report['report_file'] = str(detection)
        if len(report['matches']) == 1:
            recovered = folder / 'recovered.txt'
            recovered.write_bytes(report['matches'][0]['recovered_text'].encode('utf-8'))
            report['recovered_text_file'] = str(recovered)
        candidates = report.pop('candidate_reports', [])
        signature_path = folder / 'recovered_signatures.json'
        report['recovered_signatures_file'] = str(signature_path)
        detailed = dict(report)
        if len(candidates) == 1:
            candidate = candidates[0]
            receiver = candidate['receiver'] or {}
            detailed = dict(receiver, **report, receiver_stage=candidate['receiver_stage'],
                            receiver_status=receiver.get('status', 'not_run'),
                            receiver_accepted=receiver.get('accepted', False))
            detailed.setdefault('blocks', [])
            save_json(signature_path, recovered_signatures(detailed['blocks']))
        else:
            detailed.update(blocks=[], candidate_reports=candidates)
            save_json(signature_path, [
                dict(credential_id=candidate['credential_id'], receiver_stage=candidate['receiver_stage'],
                     signatures=recovered_signatures((candidate['receiver'] or {}).get('blocks', [])))
                for candidate in candidates
            ])
        save_json(detection, detailed)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report['accepted'] else 2


def register_file(args):
    profile = load_profile(args.trust_dir)
    tok = get_tokenizer(args)
    wire = read_message(args.input)
    packet = Packet.from_bytes(wire)
    report = verify_bytes(wire, profile, tok)
    if not report['accepted'] or report['recovered_text'] != packet.body:
        raise ValueError('Import requires an authenticated original body')
    doc = record_issuance(args.registry, profile, packet, wire)
    print(json.dumps(dict(registered=True, document_id=doc, credential_id=doc, profile_id=profile.profile_id)))


def verify(args):
    profile = load_profile(args.trust_dir)
    tok = get_tokenizer(args)
    with Path(args.input).open('rb') as stream:
        report = verify_stream(stream, profile, tok, expected_document_id=args.expected_document_id)
    if args.expected_document_id and report['accepted'] and report.get('document_id') != args.expected_document_id:
        report.update(accepted=False, status='unexpected_document_id', recovered_text=None,
                      subject_mapping=dict(verified=False))
    write_receiver(args.output, report)
    print(json.dumps(dict(accepted=report['accepted'], status=report['status'],
                          signature_stage=report['signature_stage'],
                          subject_mapping=report['subject_mapping']), ensure_ascii=False))
    return 0 if report['accepted'] else 2


def render(args):
    body = Packet.from_bytes(read_message(args.input)).body
    if args.output:
        with Path(args.output).open('xb') as stream:
            stream.write(body.encode('utf-8'))
    else:
        # Keep redirected output byte-identical to the signed UTF-8 body.
        sys.stdout.flush()
        sys.stdout.buffer.write(body.encode('utf-8'))
        sys.stdout.buffer.flush()
    return 0


def demo(args):
    root = Path(args.output)
    root.mkdir(parents=True, exist_ok=False)
    tok = FixtureTokenizer()
    profile, private = create_profile(tok, vocab_size=151936, subject_id='fixture-only',
                                      model_id='synthetic-byte-fixture-NOT-QWEN')
    save_json(root / 'trusted_profile.json', profile.data)
    body = 'This is a synthetic CPU protocol fixture. It is not a Qwen generation.\n' * 5
    record = seal_and_record(root, body, profile, private, tok,
                             dict(completion_kind='synthetic_fixture', natural_eos=False,
                                  scope='synthetic CPU fixture; no model loaded'), time.perf_counter())
    print(json.dumps(dict(synthetic_fixture=True, container_authenticated=record['container_authenticated'],
                          prc_bits=record['stages']['prc_bits']), ensure_ascii=False))
    return 0 if record['container_authenticated'] else 2


def attack_check(args):
    from copy import deepcopy
    tok = get_tokenizer(args)
    profile = load_profile(args.trust_dir)
    wire = read_message(args.input)
    packet = Packet.from_bytes(wire)
    root = Path(args.output)
    root.mkdir(parents=True, exist_ok=False)
    if not verify_bytes(wire, profile, tok)['accepted']:
        raise ValueError('baseline is not authenticated')
    cases = [('clean', wire, True), ('byte_truncation', wire[:-1], False)]
    def add(name, frames):
        cases.append((name, Packet(frames).to_bytes(), False))
    frames = deepcopy(packet.frames); frames.pop(); add('missing_END', frames)
    frames = deepcopy(packet.frames); frames[0]['body'] = ''; frames[0]['body'] = 'X' * 100
    add('body_replacement', frames)
    frames = deepcopy(packet.frames); frames[1]['auth']['context']['document_id'] = secrets.token_hex(16)
    add('context_forgery', frames)
    frames = deepcopy(packet.frames); frames[1]['auth']['word'] = '0' * len(frames[1]['auth']['word'])
    add('destroy_signature', frames)
    frames = deepcopy(packet.frames); frames.append(frames[0]); add('trailing_frame', frames)
    if len(packet.frames) > 2:
        frames = deepcopy(packet.frames); frames[0], frames[1] = frames[1], frames[0]
        add('reordered_blocks', frames)
        frames = deepcopy(packet.frames); frames.pop(1); add('deleted_block', frames)
    rows = []
    for trial in range(args.trials):
        for name, data, expected in cases:
            result = verify_bytes(data, profile, tok)
            write_receiver(root / f'{trial:03d}_{name}', result)
            rows.append(dict(case=name, trial=trial, accepted=result['accepted'], expected=expected,
                             expectation_met=result['accepted'] == expected))
    save_json(root / 'summary.json', dict(rows=rows))
    return 0 if all(r['expectation_met'] for r in rows) else 2


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    q = sub.add_parser('init')
    q.add_argument('--key-dir', required=True)
    q.add_argument('--subject', required=True)
    q.add_argument('--profile-model-id', help='descriptive profile label; not provider provenance evidence')
    q.add_argument('--model-path', '--tokenizer-path', dest='model_path')
    q.add_argument('--fixture', action='store_true')
    for name in ('generate', 'batch'):
        q = sub.add_parser(name)
        q.add_argument('--key-dir', required=True)
        q.add_argument('--registry', help='SQLite path (default: beside the signing key directory)')
        q.add_argument('--model-path', '--tokenizer-path', dest='model_path', required=True,
                       help='authentication tokenizer directory; API backend does not load weights')
        add_generation_options(q)
        q.add_argument('--output', required=True)
        q.add_argument('--max-new-tokens', type=int, default=512)
        q.add_argument('--block-tokens', type=int, default=256)
        q.add_argument('--seed', type=int, default=20261019)
        q.add_argument('--greedy', action='store_true')
        q.add_argument('--device', choices=['auto', 'cuda', 'cpu'], default='auto')
        q.add_argument('--dtype', choices=['auto', 'float16', 'bfloat16', 'float32'], default='auto')
        if name == 'generate':
            group = q.add_mutually_exclusive_group(required=True)
            group.add_argument('--prompt')
            group.add_argument('--prompt-file')
        else:
            q.add_argument('--prompts', required=True, help='JSONL, one object with prompt per line')
            q.add_argument('--limit', type=int)
    q = sub.add_parser('seal')
    q.add_argument('--registry')
    q.add_argument('--block-tokens', type=int, default=256)
    q.add_argument('--key-dir', required=True)
    q.add_argument('--text-file', required=True)
    q.add_argument('--model-path', '--tokenizer-path', dest='model_path')
    q.add_argument('--fixture', action='store_true')
    q.add_argument('--output', required=True)
    q = sub.add_parser('verify-text', help='verify submitted plaintext with an optional credential ID')
    q.add_argument('--registry', required=True)
    q.add_argument('--credential-id', help='look up exactly this registered 32-character document ID')
    q.add_argument('--output', help='new directory for detection.json and a uniquely recovered text')
    q.add_argument('--model-path', '--tokenizer-path', dest='model_path')
    q.add_argument('--fixture', action='store_true')
    group = q.add_mutually_exclusive_group(required=True)
    group.add_argument('--text')
    group.add_argument('--text-file', help='UTF-8, or - for stdin')
    q = sub.add_parser('register-file', help='operator import of an existing credential')
    q.add_argument('--registry', required=True)
    q.add_argument('--trust-dir', required=True)
    q.add_argument('--input', required=True)
    q.add_argument('--model-path', '--tokenizer-path', dest='model_path')
    q.add_argument('--fixture', action='store_true')
    q = sub.add_parser('verify')
    q.add_argument('--trust-dir', required=True)
    q.add_argument('--input', required=True)
    q.add_argument('--model-path', '--tokenizer-path', dest='model_path')
    q.add_argument('--fixture', action='store_true')
    q.add_argument('--expected-document-id')
    q.add_argument('--output', required=True)
    q = sub.add_parser('render')
    q.add_argument('--input', required=True)
    q.add_argument('--output', help='optional new UTF-8 file; otherwise only visible body goes to stdout')
    q = sub.add_parser('demo')
    q.add_argument('--output', required=True)
    q = sub.add_parser('attack-check')
    q.add_argument('--trust-dir', required=True)
    q.add_argument('--input', required=True)
    q.add_argument('--model-path', '--tokenizer-path', dest='model_path')
    q.add_argument('--fixture', action='store_true')
    q.add_argument('--trials', type=int, default=3)
    q.add_argument('--seed', type=int, default=20261019)
    q.add_argument('--output', required=True)
    return p


def main():
    args = parser().parse_args()
    if hasattr(args, 'trials') and not 1 <= args.trials <= 10000:
        raise ValueError('--trials must be 1..10000')
    if hasattr(args, 'limit') and args.limit is not None and args.limit < 1:
        raise ValueError('--limit must be positive')
    return {'init': init, 'generate': generate, 'batch': generate, 'seal': seal,
            'verify': verify, 'verify-text': query_text, 'register-file': register_file, 'render': render, 'demo': demo, 'attack-check': attack_check}[args.command](args) or 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception as exc:
        print(json.dumps(dict(error_type=type(exc).__name__, error=str(exc)), ensure_ascii=False), file=sys.stderr)
        raise SystemExit(2)

