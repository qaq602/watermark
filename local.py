"""DeepSeek API launcher: only the authentication tokenizer remains local."""
from __future__ import annotations

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid
from runtime_support import atomic_json, ensure_api_config, load_settings, interpreter_path

ROOT = Path(__file__).resolve().parent
SETTINGS = ROOT / 'local.settings.json'


def child_env():
    env = os.environ.copy()
    env.update(PYTHONUTF8='1', PYTHONIOENCODING='utf-8',
               HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1')
    return env


def run(command):
    return subprocess.run([str(x) for x in command], cwd=ROOT, env=child_env()).returncode


def read_settings():
    return load_settings(SETTINGS)


def configure(args):
    path = ensure_api_config(args.api_config)
    from deepseek_adapter import load_config
    from argparse import Namespace
    config = load_config(Namespace(api_config=str(path)))
    print(json.dumps(dict(api_key_file=str(path), api_key_line=2,
                         api_key_configured=bool(config.api_key), api_model=config.model,
                         live_api_tested=False), ensure_ascii=False, indent=2))
    return 0


def setup(args):
    old = read_settings() if SETTINGS.exists() else None
    python = interpreter_path(args.python_exe or (old or {}).get('python') or sys.executable)
    if not python.is_file():
        raise ValueError('Python interpreter does not exist; activate the intended environment or supply --python-exe')
    config = ensure_api_config(args.api_config or (old or {}).get('api_config'))
    from deepseek_adapter import load_config
    from argparse import Namespace
    load_config(Namespace(api_config=str(config)))
    tokenizer = Path(args.model_path).expanduser().resolve()
    if not tokenizer.is_dir():
        raise ValueError('Supply your existing authentication tokenizer directory; model weights are not needed')
    probe = subprocess.run([str(python), '-c',
        'import json; from runtime_support import dependency_report; print(json.dumps(dependency_report()))'],
        cwd=ROOT, env=child_env(), capture_output=True, text=True, encoding='utf-8', timeout=90)
    if probe.returncode or not json.loads(probe.stdout).get('ready'):
        raise ValueError('Missing or incompatible dependencies in the selected Python. Run that Python with -m pip install -r requirements-deepseek.txt; use local.py doctor for details')
    subject = args.subject or (old or {}).get('subject') or 'subject_01'
    data = (ROOT / 'data_deepseek').resolve()
    value = dict(version=1, backend='deepseek', model_path=str(tokenizer), python=str(python),
                 subject=subject, data_root=str(data), api_config=str(config), default_device='cpu')
    if old is not None and old != value:
        raise ValueError('Existing local settings differ; use a new package directory for an independent experiment')
    keys = data / 'keys'
    if not keys.exists():
        code = run([python, ROOT / 'experiment.py', 'init', '--model-path', tokenizer,
                    '--subject', subject, '--key-dir', keys, '--profile-model-id',
                    'canonical-tokenizer/Qwen2.5-0.5B-Instruct;generation=DeepSeek-API'])
        if code:
            return code
    else:
        # Validate all existing material; never regenerate keys during setup.
        check = '''import sys
from experiment import load_profile,load_signer
from qwen_adapter import load_tokenizer
from cryptography.hazmat.primitives import serialization
p=load_profile(sys.argv[1]); p.check_tokenizer(load_tokenizer(sys.argv[2]))
if p.data['subject_id']!=sys.argv[3]: raise ValueError('subject differs')
k=load_signer(sys.argv[1],p)
if k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()!=p.data['ed25519_public_key']: raise ValueError('signing key differs')
'''
        code = run([python, '-c', check, keys, tokenizer, subject])
        if code:
            return code
    atomic_json(SETTINGS, value)
    print(json.dumps(dict(configured=True, api_key_file=str(config), api_key_line=2,
                         tokenizer_path=str(tokenizer), local_model_weights_required=False,
                         live_api_tested=False, next='Fill api_key, then python local.py run --prompt "..."'),
                     ensure_ascii=False, indent=2))
    return 0


def main():
    if sys.version_info < (3, 10):
        raise ValueError('Python 3.10 or newer is required')
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    q = sub.add_parser('setup')
    q.add_argument('--tokenizer-path', '--model-path', dest='model_path', required=True)
    q.add_argument('--subject')
    q.add_argument('--python-exe')
    q.add_argument('--api-config')
    q = sub.add_parser('configure', help='create or inspect the local API config; no dependencies or tokenizer needed')
    q.add_argument('--api-config')
    for name in ('run', 'batch'):
        q = sub.add_parser(name)
        q.add_argument('--output')
        q.add_argument('--registry', help='path to the trusted credential database')
        q.add_argument('--max-new-tokens', type=int, default=512)
        q.add_argument('--block-tokens', type=int, default=64)
        q.add_argument('--seed', type=int, default=20261019,
                       help='local experiment identifier; NOT a supported provider sampling seed')
        q.add_argument('--api-model')
        q.add_argument('--api-config')
        if name == 'run':
            group = q.add_mutually_exclusive_group(required=True)
            group.add_argument('--prompt')
            group.add_argument('--prompt-file')
        else:
            q.add_argument('--prompts', required=True)
            q.add_argument('--limit', type=int)
    for name in ('verify', 'render', 'attack-check'):
        q = sub.add_parser(name)
        q.add_argument('--input', required=True)
        q.add_argument('--output')
        if name == 'verify':
            q.add_argument('--expected-document-id')
        if name == 'attack-check':
            q.add_argument('--trials', type=int, default=3)
    q = sub.add_parser('verify-text', help='verify submitted plaintext with an optional credential ID')
    q.add_argument('--registry')
    q.add_argument('--credential-id', help='look up exactly this registered 32-character document ID')
    q.add_argument('--output', help='new directory for detection.json and a uniquely recovered text')
    group = q.add_mutually_exclusive_group(required=True)
    group.add_argument('--text')
    group.add_argument('--text-file', help='UTF-8, or - for stdin')
    sub.add_parser('self-test')
    sub.add_parser('doctor')
    args = parser.parse_args()
    if args.command == 'setup':
        return setup(args)
    if args.command == 'configure':
        return configure(args)
    if args.command == 'self-test':
        return run([sys.executable, '-m', 'unittest', 'discover', '-v'])
    if args.command == 'doctor':
        try:
            settings = read_settings() if SETTINGS.exists() else None
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            settings = None
        python = (settings or {}).get('python', sys.executable)
        if not Path(python).is_file():
            print('Configured Python is missing; checking the current interpreter instead', file=sys.stderr)
            python = sys.executable
        check = '''import json,sys
from runtime_support import diagnose
s=json.loads(sys.argv[1]); r=diagnose((s or {}).get('api_config'),s)
print(json.dumps(r,ensure_ascii=False,indent=2)); raise SystemExit(0 if r['ready'] else 2)
'''
        return run([python, '-c', check, json.dumps(settings)])
    if args.command == 'render':
        command = [sys.executable, ROOT / 'experiment.py', 'render', '--input',
                   Path(args.input).expanduser().resolve()]
        if args.output:
            command += ['--output', Path(args.output).expanduser().resolve()]
        return run(command)
    settings = read_settings()
    python = settings['python']
    if args.command == 'verify-text':
        registry = Path(args.registry).expanduser().resolve() if args.registry else Path(settings['data_root']) / 'credentials.sqlite3'
        command = [python, ROOT / 'experiment.py', 'verify-text', '--registry', registry,
                   '--model-path', settings['model_path']]
        if args.credential_id is not None:
            command += ['--credential-id=' + args.credential_id]
        if args.output:
            command += ['--output', Path(args.output).expanduser().resolve()]
        if args.text is not None:
            return run(command + ['--text=' + args.text])
        text_file = '-' if args.text_file == '-' else Path(args.text_file).expanduser().resolve()
        return run(command + ['--text-file', text_file])
    output = Path(args.output).expanduser().resolve() if args.output else (
        Path(settings['data_root']) / 'runs' /
        f'{args.command}_{datetime.now():%Y%m%d_%H%M%S}_{uuid.uuid4().hex[:6]}')
    command = [python, ROOT / 'experiment.py']
    if args.command in ('run', 'batch'):
        command += ['generate' if args.command == 'run' else 'batch', '--backend', 'deepseek',
                    '--api-config', Path(args.api_config).expanduser().resolve() if args.api_config else settings['api_config'],
                    '--model-path', settings['model_path'],
                    '--key-dir', Path(settings['data_root']) / 'keys', '--output', output,
                    '--max-new-tokens', args.max_new_tokens, '--block-tokens', args.block_tokens,
                    '--seed', args.seed]
        if args.registry:
            command += ['--registry', Path(args.registry).expanduser().resolve()]
        if args.api_model:
            command += ['--api-model', args.api_model]
        if args.command == 'run':
            command += ['--prompt', args.prompt] if args.prompt is not None else [
                '--prompt-file', Path(args.prompt_file).expanduser().resolve()]
        else:
            command += ['--prompts', Path(args.prompts).expanduser().resolve()]
            if args.limit is not None:
                command += ['--limit', args.limit]
    else:
        command += [args.command, '--input', Path(args.input).expanduser().resolve()]
        if args.command != 'render':
            command += ['--trust-dir', Path(settings['data_root']) / 'keys',
                        '--model-path', settings['model_path'], '--output', output]
        elif args.output:
            command += ['--output', output]
        if args.command == 'verify' and args.expected_document_id:
            command += ['--expected-document-id', args.expected_document_id]
        if args.command == 'attack-check':
            command += ['--trials', args.trials]
    return run(command)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception as exc:
        print(f'{type(exc).__name__}: {exc}', file=sys.stderr)
        raise SystemExit(2)
