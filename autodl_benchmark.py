"""AutoDL runner and timing reports. Does not modify generation or crypto rules.

The worker wraps experiment.seal_body to measure the whole sender seal operation.
Existing serialization timing remains separate. No API keys enter reports/argv.
"""
from __future__ import annotations

import argparse
import collections
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import time
import uuid
import zipfile
import csv

ROOT = Path(__file__).resolve().parent
SCHEMA = 'autodl-watermark-speed-v1'


def save_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    try:
        with temporary.open('w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def read_json(path, fallback=None):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8-sig'))
    except FileNotFoundError:
        return fallback


def now():
    return datetime.now(timezone.utc).isoformat()


def number(value):
    return float(value) if type(value) in (int, float) and math.isfinite(value) and value >= 0 else None


def sum_known(values):
    values = list(values)
    return sum(values) if values and all(v is not None for v in values) else None


def load_prompts(path, limit=None):
    rows = []
    with Path(path).open(encoding='utf-8-sig') as stream:
        for line_no, line in enumerate(stream, 1):
            if limit is not None and len(rows) >= limit:
                break
            try:
                row = json.loads(line)
            except (ValueError, UnicodeError) as exc:
                raise ValueError(f'{path}: invalid JSON at line {line_no}') from exc
            if not isinstance(row, dict) or not isinstance(row.get('prompt'), str) or not row['prompt'].strip():
                raise ValueError(f'{path}: line {line_no} needs a nonempty prompt field')
            rows.append(row)
    if not rows:
        raise ValueError(f'No prompts in {path}')
    return rows


def environment():
    cpu = platform.processor()
    try:
        for line in Path('/proc/cpuinfo').read_text().splitlines():
            if line.startswith('model name'):
                cpu = line.split(':', 1)[1].strip()
                break
    except OSError:
        pass
    versions = {}
    for name in ('numpy', 'cryptography', 'transformers', 'tokenizers'):
        try:
            versions[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            versions[name] = None
    return dict(python=sys.executable, python_version=platform.python_version(), platform=platform.platform(), dependencies=versions,
                cpu_model=cpu, logical_cpus=os.cpu_count(),
                cpu_affinity_count=len(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else None,
                thread_environment={k: os.environ[k] for k in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS') if k in os.environ})


def check_deployment(args):
    # Explicit Linux paths bypass stale Windows local.settings.json paths.
    from experiment import load_profile, load_signer
    from qwen_adapter import load_tokenizer
    from deepseek_adapter import load_config
    tokenizer = Path(args.tokenizer_path).expanduser().resolve()
    keys = Path(args.key_dir).expanduser().resolve()
    config = Path(args.api_config).expanduser().resolve()
    load_config(argparse.Namespace(api_config=str(config)), require_key=True)
    profile = load_profile(keys)
    profile.check_tokenizer(load_tokenizer(tokenizer))
    load_signer(keys, profile)
    return tokenizer, keys, config, profile.profile_id


def install_sender_timer(experiment):
    original = experiment.seal_body

    def measured(*args, **kwargs):
        started = time.perf_counter()
        packet, stages = original(*args, **kwargs)
        stages['sender_seal_seconds'] = time.perf_counter() - started
        stages['sender_timing_schema'] = SCHEMA
        return packet, stages

    experiment.seal_body = measured
    return original


def worker(args):
    import experiment
    install_sender_timer(experiment)
    command = ['batch', '--backend', 'deepseek', '--model-path', args.tokenizer_path,
               '--key-dir', args.key_dir, '--api-config', args.api_config,
               '--prompts', args.prompts, '--output', args.output,
               '--max-new-tokens', str(args.max_new_tokens), '--block-tokens', str(args.block_tokens),
               '--seed', str(args.seed)]
    parsed = experiment.parser().parse_args(command)
    return experiment.generate(parsed) or 0


def run(args):
    root = Path(args.output).expanduser().resolve()
    if root.exists():
        raise ValueError('Output already exists; choose a new run folder')
    if args.limit_per_file is not None and args.limit_per_file < 1:
        raise ValueError('limit-per-file must be positive')
    if not 1 <= args.block_tokens <= 5586 or not 1 <= args.max_new_tokens <= 393216:
        raise ValueError('Invalid block size or output token budget')
    tokenizer, keys, config, profile_id = check_deployment(args)
    inputs = [(Path(f).expanduser().resolve(), load_prompts(f, args.limit_per_file)) for f in args.prompts]
    root.mkdir(parents=True, exist_ok=False)
    (root / 'inputs').mkdir()
    (root / 'logs').mkdir()
    # Retain public parameters for reproducibility; never copy signer_private.json.
    (root / 'trusted_profile.json').write_bytes((keys / 'trusted_profile.json').read_bytes())
    parts = []
    for index, (source, rows) in enumerate(inputs, 1):
        name = f'part{index}_{len(rows)}'
        snapshot = root / 'inputs' / (name + '.jsonl')
        with snapshot.open('w', encoding='utf-8', newline='\n') as stream:
            for row in rows:
                stream.write(json.dumps(row, ensure_ascii=False) + '\n')
        parts.append(dict(name=name, source_file=str(source), input_file=str(snapshot.relative_to(root)),
                          input_sha256=hashlib.sha256(snapshot.read_bytes()).hexdigest(), expected=len(rows)))
    meta = dict(schema=SCHEMA, status='running', reports_ready=False, archive_requested=args.archive_on_finish,
                started_utc=now(), controller_pid=os.getpid(),
                expected=sum(p['expected'] for p in parts), parts=parts, profile_id=profile_id,
                tokenizer_path=str(tokenizer), key_dir=str(keys), api_config_path=str(config),
                max_new_tokens=args.max_new_tokens, block_tokens=args.block_tokens, seed=args.seed,
                environment=environment(), warmup_api_calls=0,
                embedding_definition='sender_seal_seconds + serialization_seconds; excludes API generation, disk write and receiver verification',
                api_definition='API request wall time includes network, server queue/inference and retries; not pure model compute time',
                digest_definition='existing digest_seconds includes binary feature construction and RPPH hashing',
                signature_definition='existing signature_seconds includes signature-message construction and Ed25519 signing',
                prc_definition='existing prc_encode_seconds covers the composite BCH/SeedPRC codec')
    from deepseek_adapter import load_config
    meta['generation_backend'] = load_config(argparse.Namespace(api_config=str(config))).public()
    save_json(root / 'benchmark_metadata.json', meta)
    overall_started = time.perf_counter()
    child = None
    active_part = None
    part_started = None
    old_handler = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    interrupted = False
    try:
        for part in parts:
            output = root / part['name']  # experiment creates this directory itself.
            command = [sys.executable, '-u', str(Path(__file__).resolve()), '_worker',
                       '--tokenizer-path', str(tokenizer), '--key-dir', str(keys), '--api-config', str(config),
                       '--prompts', str(root / part['input_file']), '--output', str(output),
                       '--max-new-tokens', str(args.max_new_tokens), '--block-tokens', str(args.block_tokens),
                       '--seed', str(args.seed)]
            print(json.dumps(dict(event='part_started', part=part['name'], expected=part['expected']), ensure_ascii=False), flush=True)
            part['started_utc'] = now()
            started = time.perf_counter()
            active_part, part_started = part, started
            env = os.environ.copy()
            env.update(PYTHONUTF8='1', PYTHONIOENCODING='utf-8', PYTHONUNBUFFERED='1', HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1')
            with (root / 'logs' / (part['name'] + '.log')).open('w', encoding='utf-8', buffering=1) as log:
                child = subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace', bufsize=1)
                for line in child.stdout:
                    log.write(line)
                    try:
                        value = json.loads(line)
                    except ValueError:
                        print(line, end='', flush=True)
                        continue
                    if isinstance(value, dict) and 'sample_id' in value:
                        attempted = value.get('attempted', 0)
                        progress = dict(event='progress', part=part['name'], **value)
                        save_json(root / 'progress.json', progress)
                        if attempted <= 3 or attempted % args.progress_every == 0 or attempted == part['expected']:
                            print(json.dumps(progress, ensure_ascii=False), flush=True)
                    else:
                        print(line, end='', flush=True)
                part['exit_code'] = child.wait()
                child.stdout.close()
            child = None
            part['process_wall_seconds'] = time.perf_counter() - started
            part['finished_utc'] = now()
            active_part = None
            save_json(root / 'benchmark_metadata.json', meta)
            last = None
            attempts = output / 'attempts.jsonl'
            if attempts.exists():
                with attempts.open(encoding='utf-8') as stream:
                    for line in stream:
                        if line.strip():
                            last = json.loads(line)
            if part['exit_code'] not in (0, 2) or last is None or last.get('fatal_backend_error') or last.get('interrupted'):
                meta['status'] = 'stopped_early'
                break
            if last.get('sample_id') != f"case_{part['expected'] - 1:05d}":
                meta['status'] = 'stopped_early'
                break
        else:
            meta['status'] = 'finished' if all(p.get('exit_code') == 0 for p in parts) else 'finished_with_sample_errors'
    except KeyboardInterrupt:
        interrupted = True
        meta['status'] = 'interrupted'
        if child is not None:
            child.send_signal(signal.SIGINT)
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
    except Exception:
        meta['status'] = 'runner_failed'
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        raise
    finally:
        signal.signal(signal.SIGTERM, old_handler)
        if active_part is not None:
            active_part['process_wall_seconds'] = time.perf_counter() - part_started
            active_part['finished_utc'] = now()
            active_part['exit_code'] = child.returncode if child is not None else None
        if child is not None and child.stdout is not None:
            child.stdout.close()
        meta['finished_utc'] = now()
        meta['supervisor_wall_seconds_before_report'] = time.perf_counter() - overall_started
        save_json(root / 'benchmark_metadata.json', meta)
        report(root)
        meta['reports_ready'] = True
        save_json(root / 'benchmark_metadata.json', meta)
    print(json.dumps(dict(event='finished', output=str(root), status=meta['status']), ensure_ascii=False), flush=True)
    if args.archive_on_finish:
        archive(root)
    return 130 if interrupted else (0 if meta['status'] == 'finished' else 2)


METRICS = ('api_generation_seconds', 'watermark_embed_seconds', 'sender_seal_seconds',
           'serialization_seconds', 'feature_and_rpph_seconds', 'signature_message_and_ed25519_seconds',
           'prc_encode_seconds', 'message_write_seconds', 'receiver_seconds',
           'entry_wall_seconds_before_final_result_write')


def stats(values):
    values = sorted(v for x in values if (v := number(x)) is not None)
    if not values:
        return dict(n=0, mean=None, p50=None, p95=None, minimum=None, maximum=None, total=None)
    def quantile(q):
        pos = (len(values) - 1) * q
        low, high = math.floor(pos), math.ceil(pos)
        return values[low] + (values[high] - values[low]) * (pos - low)
    return dict(n=len(values), mean=sum(values)/len(values), p50=quantile(.5), p95=quantile(.95),
                minimum=values[0], maximum=values[-1], total=sum(values))


def write_csv(path, rows, fields):
    with Path(path).open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(rows)


def report(root):
    root = Path(root).expanduser().resolve()
    meta = read_json(root / 'benchmark_metadata.json')
    if not isinstance(meta, dict) or meta.get('schema') != SCHEMA:
        raise ValueError('Not an AutoDL benchmark directory')
    rows = []
    aggregate = root / 'generated_outputs.jsonl'
    with aggregate.open('w', encoding='utf-8', newline='\n') as aggregate_stream:
        for part in meta['parts']:
            if hashlib.sha256((root / part['input_file']).read_bytes()).hexdigest() != part['input_sha256']:
                raise ValueError('Saved prompt snapshot changed: ' + part['input_file'])
            prompts = load_prompts(root / part['input_file'])
            attempt_rows = {}
            attempts_path = root / part['name'] / 'attempts.jsonl'
            if attempts_path.exists():
                with attempts_path.open(encoding='utf-8') as stream:
                    for line in stream:
                        try:
                            item = json.loads(line)
                        except ValueError:
                            continue  # An interrupted final line is represented by its case folder below.
                        if isinstance(item, dict) and isinstance(item.get('sample_id'), str):
                            attempt_rows[item['sample_id']] = item
            for i, source in enumerate(prompts):
                sample_id = f'case_{i:05d}'
                folder = root / part['name'] / 'samples' / sample_id
                errors = []
                try:
                    result = read_json(folder / 'result.json', attempt_rows.get(sample_id, {}))
                    generation = result.get('generation') or read_json(folder / 'generation.json', {})
                    if not isinstance(result, dict) or not isinstance(generation, dict):
                        raise ValueError('Invalid sample record')
                except (ValueError, OSError, AttributeError):
                    result, generation = {}, {}
                    errors.append('sample_json_unreadable')
                body_path, wire_path = folder / 'visible.txt', folder / 'message.prcmsg'
                body = body_path.read_bytes().decode('utf-8') if body_path.is_file() else None
                stages = result.get('stages') or {}
                if not isinstance(stages, dict):
                    stages = {}
                    errors.append('invalid_stage_metrics')
                block_stages = stages.get('blocks') or []
                if not isinstance(block_stages, list) or any(not isinstance(b, dict) for b in block_stages):
                    block_stages = []
                    errors.append('invalid_block_metrics')
                usage = generation.get('provider_usage') or {}
                if not isinstance(usage, dict):
                    usage = {}
                seal_time = number(stages.get('sender_seal_seconds')) if stages.get('sender_timing_schema') == SCHEMA else None
                serialization = number(stages.get('serialization_seconds'))
                embedding = seal_time + serialization if seal_time is not None and serialization is not None else None
                present = folder.exists() or bool(result) or sample_id in attempt_rows
                artifacts = body is not None and wire_path.is_file()
                completed = bool(result.get('complete') and artifacts)
                if result.get('complete') and not artifacts:
                    errors.append('complete_claim_missing_artifacts')
                status = 'complete' if completed else ('generated_but_incomplete' if body is not None else ('failed_or_interrupted' if present else 'not_attempted'))
                natural = bool(completed and result.get('natural_completion_eligible'))
                error_values = result.get('errors') or []
                error_text = json.dumps(error_values + errors, ensure_ascii=False)
                row = dict(part=part['name'], sample_id=sample_id, prompt_id=source.get('id', ''), status=status,
                           attempted=present, complete=completed, container_authenticated=bool(result.get('container_authenticated')),
                           natural_completion_eligible=natural, completion_kind=generation.get('completion_kind'),
                           api_finish_reason=generation.get('api_finish_reason'), api_retries=generation.get('retries'),
                           body_chars=len(body) if body is not None else None,
                           body_utf8_bytes=len(body.encode('utf-8')) if body is not None else None,
                           canonical_body_tokens=stages.get('body_token_count'),
                           provider_completion_tokens=usage.get('completion_tokens'),
                           block_count=stages.get('block_count'), message_bytes=wire_path.stat().st_size if wire_path.is_file() else None,
                           api_generation_seconds=number(generation.get('generation_seconds')),
                           sender_seal_seconds=seal_time, serialization_seconds=serialization, watermark_embed_seconds=embedding,
                           feature_and_rpph_seconds=sum_known(number(b.get('digest_seconds')) for b in block_stages),
                           signature_message_and_ed25519_seconds=sum_known(number(b.get('signature_seconds')) for b in block_stages),
                           prc_encode_seconds=sum_known(number(b.get('prc_encode_seconds')) for b in block_stages),
                           message_write_seconds=number(stages.get('message_write_seconds')),
                           receiver_seconds=number(result.get('independent_receiver_seconds')),
                           entry_wall_seconds_before_final_result_write=number(result.get('entry_wall_seconds_before_final_result_write')),
                           visible_path=str(body_path.relative_to(root)) if body is not None else None,
                           watermark_path=str(wire_path.relative_to(root)) if wire_path.is_file() else None,
                           result_path=str((folder / 'result.json').relative_to(root)) if (folder / 'result.json').is_file() else None,
                           errors=error_text)
                rows.append(row)
                # Includes failures and unattempted input IDs; no failed or truncated output is discarded.
                aggregate_stream.write(json.dumps(dict(part=part['name'], sample_id=sample_id,
                    prompt_id=source.get('id'), prompt=source['prompt'], source_file=part['source_file'],
                    status=status, body=body, complete=completed,
                    container_authenticated=row['container_authenticated'], natural_completion_eligible=natural,
                    generation=generation, visible_path=row['visible_path'], watermark_path=row['watermark_path'],
                    result_path=row['result_path'], errors=error_values + errors), ensure_ascii=False) + '\n')
    write_csv(root / 'speed_samples.csv', rows, list(rows[0]) if rows else ['part', 'sample_id', 'status'])
    write_csv(root / 'watermark_files.csv', rows, ['part', 'sample_id', 'prompt_id', 'status', 'visible_path', 'watermark_path', 'message_bytes', 'result_path'])
    complete = [r for r in rows if r['complete']]
    natural = [r for r in complete if r['natural_completion_eligible']]
    first = set()
    steady = []
    for row in complete:
        if row['part'] in first:
            steady.append(row)
        first.add(row['part'])
    groups = {}
    flat = []
    for name, items in [('all_complete', complete), ('natural_authenticated', natural), ('excluding_first_complete_per_part', steady)]:
        metrics = {metric: stats(r.get(metric) for r in items) for metric in METRICS}
        measured = [r for r in items if number(r.get('watermark_embed_seconds')) is not None]
        duration = sum(r['watermark_embed_seconds'] for r in measured)
        token_rows = [r for r in measured if number(r.get('canonical_body_tokens')) is not None]
        token_time = sum(r['watermark_embed_seconds'] for r in token_rows)
        groups[name] = dict(records=len(items), metrics=metrics,
            active_embedding_documents_per_second=len(measured)/duration if duration > 0 else None,
            active_embedding_canonical_tokens_per_second=sum(r['canonical_body_tokens'] for r in token_rows)/token_time if token_time > 0 else None)
        for metric, value in metrics.items():
            flat.append(dict(group=name, metric=metric, unit='seconds', **value))
    process_wall = sum(p.get('process_wall_seconds', 0) for p in meta['parts'])
    summary = dict(schema=SCHEMA, run_status=meta['status'], expected=len(rows), attempted=sum(r['attempted'] for r in rows),
                   complete=len(complete), container_authenticated=sum(r['complete'] and r['container_authenticated'] for r in rows),
                   natural_authenticated=len(natural), status_counts=dict(collections.Counter(r['status'] for r in rows)),
                   generated_bodies_saved=sum(r['visible_path'] is not None for r in rows), watermark_files_saved=sum(r['watermark_path'] is not None for r in rows),
                   timing_coverage_complete=sum(r['watermark_embed_seconds'] is not None for r in complete),
                   worker_process_wall_seconds=process_wall,
                   observed_pipeline_documents_per_second=len(complete)/process_wall if process_wall > 0 else None,
                   groups=groups,
                   metric_definitions={k: meta[k] for k in ('embedding_definition', 'api_definition', 'digest_definition', 'signature_definition', 'prc_definition')},
                   notes=['Embedding time is a measured seal call plus separately measured serialization, not API latency or an end-to-end subtraction.',
                          'The feature/RPPH, signature and PRC columns are nested within sender sealing; do not add them again to embedding time.',
                          'API time includes retries. No provider-side logits/token IDs or pure inference timing are available.',
                          'Canonical token throughput uses the registered local tokenizer and summed block token counts, not DeepSeek provider tokens.',
                          'P50/P95 use linear interpolation at (n-1)*q; sample count is reported per metric.',
                          'All cases are retained. The natural-authenticated and first-case-excluded groups are reported separately.',
                          'This tests the existing structured authentication container; accepted authentication does not establish answer factuality.'])
    save_json(root / 'speed_summary.json', summary)
    write_csv(root / 'speed_summary.csv', flat, ['group', 'metric', 'unit', 'n', 'mean', 'p50', 'p95', 'minimum', 'maximum', 'total'])
    print(json.dumps(dict(event='report_saved', output=str(root), expected=len(rows), attempted=summary['attempted'],
                         complete=len(complete), natural_authenticated=len(natural),
                         embedding_seconds=groups['all_complete']['metrics']['watermark_embed_seconds']), ensure_ascii=False), flush=True)
    return summary


def archive(root):
    root = Path(root).expanduser().resolve()
    meta = read_json(root / 'benchmark_metadata.json')
    if not meta:
        raise ValueError('Not a benchmark run directory')
    if meta.get('status') == 'running' or not meta.get('reports_ready'):
        raise ValueError('The job or its reports are not finished; archive after reports_ready is true')
    target = root.with_name(root.name + '.zip')
    if target.exists():
        raise ValueError('Archive already exists; it will not be overwritten')
    lock = target.with_name(target.name + '.lock')
    descriptor = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(descriptor)
    temporary = target.with_name(target.name + '.' + uuid.uuid4().hex + '.tmp')
    try:
        with zipfile.ZipFile(temporary, 'x', zipfile.ZIP_DEFLATED, compresslevel=6) as output:
            for path in sorted(root.rglob('*')):
                if path.is_file():
                    output.write(path, root.name + '/' + str(path.relative_to(root)))
            launcher_log = root.with_name(root.name + '.launcher.log')
            if launcher_log.is_file():
                output.write(launcher_log, root.name + '/logs/launcher.log')
        if target.exists():
            raise ValueError('Archive appeared while packaging; refusing to overwrite')
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
        lock.unlink(missing_ok=True)
    print(json.dumps(dict(archive=str(target), bytes=target.stat().st_size), ensure_ascii=False))
    return target


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    for name in ('run', '_worker'):
        q = sub.add_parser(name)
        q.add_argument('--tokenizer-path', required=True)
        q.add_argument('--key-dir', required=True)
        q.add_argument('--api-config', required=True)
        q.add_argument('--prompts', nargs='+' if name == 'run' else None, required=True)
        q.add_argument('--output', required=True)
        q.add_argument('--max-new-tokens', type=int, default=128)
        q.add_argument('--block-tokens', type=int, default=64)
        q.add_argument('--seed', type=int, default=20261019)
        if name == 'run':
            q.add_argument('--limit-per-file', type=int)
            q.add_argument('--progress-every', type=int, default=100)
            q.add_argument('--archive-on-finish', action='store_true')
    for name in ('report', 'archive'):
        q = sub.add_parser(name)
        q.add_argument('--run-dir', required=True)
    return p


def main():
    args = parser().parse_args()
    if args.command == 'run':
        if args.progress_every < 1:
            raise ValueError('progress-every must be positive')
        return run(args)
    if args.command == '_worker':
        return worker(args)
    if args.command == 'report':
        report(args.run_dir)
    else:
        archive(args.run_dir)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception as exc:
        print(json.dumps(dict(error_type=type(exc).__name__, error=str(exc)), ensure_ascii=False), file=sys.stderr)
        raise SystemExit(2)
