"""Windows-first, offline-model launcher; setup never changes the old study."""
from __future__ import annotations

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid
import venv

ROOT = Path(__file__).resolve().parent
DATA = ROOT / 'data_local'
SETTINGS = ROOT / 'local.settings.json'
LEGACY_MODEL = r'F:\qwen_watermark\models\qwen2.5-0.5b-instruct'
PROTOCOL = 'module-sis-chain-block-v2'
RUNTIME_PROBE = r'''
import importlib, importlib.metadata, json, sys
result = dict(python=sys.executable, python_version=list(sys.version_info[:3]),
              dependencies={}, cuda_available=False, gpu_name=None)
required = {'numpy':'>=1.24,<3','cryptography':'>=41','torch':'>=2.3',
            'transformers':'>=4.46,<5','safetensors':'>=0.4'}
for name, spec in required.items():
    try:
        module = importlib.import_module(name)
        version = importlib.metadata.version(name)
        from packaging.specifiers import SpecifierSet
        ok = version in SpecifierSet(spec)
        result['dependencies'][name] = dict(version=version, compatible=ok, required=spec)
        if name == 'torch':
            result['cuda_available'] = bool(module.cuda.is_available())
            if result['cuda_available']:
                result['gpu_name'] = module.cuda.get_device_name(0)
    except Exception as exc:
        result['dependencies'][name] = dict(compatible=False, required=spec,
                                           error=type(exc).__name__+': '+str(exc)[:350])
result['prerequisites_ready'] = (sys.version_info >= (3,10) and
    all(v['compatible'] for v in result['dependencies'].values()))
result['model_inference_tested'] = False
print(json.dumps(result))
'''


def child_env():
    env = os.environ.copy()
    env.update(PYTHONUTF8='1', PYTHONIOENCODING='utf-8',
               HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1')
    return env


def run_process(command, *, capture=False):
    result = subprocess.run([str(part) for part in command], cwd=ROOT, env=child_env(),
                            capture_output=capture, text=True, encoding='utf-8', errors='replace')
    if result.returncode:
        details = ((result.stdout or '') + '\n' + (result.stderr or '')).strip() if capture else ''
        raise RuntimeError(f'Command failed with exit code {result.returncode}. {details}')
    return result.stdout if capture else ''


def probe_runtime(python):
    try:
        result = subprocess.run([str(python), '-c', RUNTIME_PROBE], cwd=ROOT, env=child_env(),
                                capture_output=True, text=True, encoding='utf-8', errors='replace',
                                timeout=120)
        if result.returncode:
            raise RuntimeError(result.stderr.strip()[:500] or 'runtime probe failed')
        return json.loads(result.stdout)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        return dict(python=str(python), prerequisites_ready=False, error=str(exc),
                    model_inference_tested=False)


def model_check(path):
    result = dict(path=str(path) if path else None, local_files_ready=False,
                  model_weights_loaded=False, errors=[])
    if not path:
        result['errors'].append('No local model directory configured')
        return result
    root = Path(path).expanduser().resolve()
    result['path'] = str(root)
    try:
        if not root.is_dir():
            raise ValueError('Local model directory does not exist')
        for name in ('config.json', 'tokenizer.json', 'tokenizer_config.json'):
            if not (root / name).is_file():
                raise ValueError(f'Missing local model file: {name}')
        config = json.loads((root / 'config.json').read_text(encoding='utf-8'))
        expected = dict(model_type='qwen2', vocab_size=151936, hidden_size=896, num_hidden_layers=24)
        if any(config.get(key) != value for key, value in expected.items()):
            raise ValueError('Model architecture is not the expected Qwen2.5-0.5B preset')
        result['architecture'] = {key: config[key] for key in expected}
        indices = [root / name for name in ('model.safetensors.index.json', 'pytorch_model.bin.index.json')
                   if (root / name).is_file()]
        if indices:
            weight_map = json.loads(indices[0].read_text(encoding='utf-8'))['weight_map']
            if not isinstance(weight_map, dict) or not weight_map:
                raise ValueError('Invalid weight index')
            files = []
            for name in set(weight_map.values()):
                weight = (root / name).resolve()
                if not weight.is_relative_to(root):
                    raise ValueError('Weight index points outside the local model directory')
                files.append(weight)
        else:
            files = [root / name for name in ('model.safetensors', 'pytorch_model.bin')
                     if (root / name).is_file()]
        if not files or any(not p.is_file() or p.stat().st_size == 0 for p in files):
            raise ValueError('Model weights are missing, empty or incomplete')
        result.update(local_files_ready=True, weight_files=[p.name for p in files],
                      weight_bytes=sum(p.stat().st_size for p in files))
    except (OSError, ValueError, TypeError, KeyError) as exc:
        result['errors'].append(str(exc))
    return result


def load_settings(required=False):
    if not SETTINGS.exists():
        if required:
            raise ValueError('Run setup first: python local.py setup')
        return None
    value = json.loads(SETTINGS.read_text(encoding='utf-8'))
    if value.get('version') != 1 or not all(isinstance(value.get(k), str) and value[k]
            for k in ('model_path', 'python', 'subject', 'data_root')):
        raise ValueError('Invalid local.settings.json; do not replace existing keys')
    return value


def select_model(args, settings=None):
    return args.model_path or (settings or {}).get('model_path') or (LEGACY_MODEL if os.name == 'nt' else None)


def runtime_candidates(explicit=None, settings=None):
    if explicit:
        return [Path(explicit).expanduser().resolve()]
    values = []
    if settings:
        values.append(Path(settings['python']))
    values.append(Path(sys.executable))
    if os.name == 'nt':
        for folder in (ROOT / '.venv-local', ROOT.parent / '.venv', ROOT.parent / 'venv',
                       Path(r'F:\qwen_watermark\.venv'), Path(r'F:\qwen_watermark\venv')):
            path = folder / 'Scripts' / 'python.exe'
            if path.is_file():
                values.append(path)
    result = []
    for path in values:
        path = path.resolve()
        if path not in result:
            result.append(path)
    return result


def initialize_keys(python, model_path, subject, key_dir):
    if not key_dir.exists():
        run_process([python, ROOT / 'experiment.py', 'init', '--model-path', model_path,
                     '--key-dir', key_dir, '--subject', subject])
        return
    if not all((key_dir / name).is_file() for name in ('trusted_profile.json', 'signer_private.json')):
        raise ValueError('Incomplete existing key directory; refusing to overwrite or regenerate it')
    check = '''import sys
from experiment import load_profile,load_signer
from qwen_adapter import load_tokenizer
from cryptography.hazmat.primitives import serialization
p=load_profile(sys.argv[1]); p.check_tokenizer(load_tokenizer(sys.argv[2]))
assert p.data['subject_id']==sys.argv[3], 'existing subject differs'
k=load_signer(sys.argv[1],p)
assert k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()==p.data['ed25519_public_key'], 'signing key differs'
print('Existing independent keys validated; not regenerated.')
'''
    run_process([python, '-c', check, key_dir, model_path, subject])


def setup(args):
    old = load_settings()
    model = model_check(select_model(args, old))
    if not model['local_files_ready']:
        raise ValueError('; '.join(model['errors']) + '. Use --model-path with your existing local Qwen directory.')
    subject = args.subject or (old or {}).get('subject') or 'subject_01'
    if old and (os.path.normcase(old['model_path']) != os.path.normcase(model['path']) or old['subject'] != subject):
        raise ValueError('Existing deployment uses a different model path or subject; use a new package directory')
    if args.runtime == 'existing':
        reports = [probe_runtime(python) for python in runtime_candidates(args.python_exe, old)]
        ready = [item for item in reports if item.get('prerequisites_ready')]
        if not ready:
            print(json.dumps(dict(runtime_checks=reports), ensure_ascii=False, indent=2), file=sys.stderr)
            raise ValueError('No complete inference environment found. Activate the old Qwen environment or supply '
                             '--python-exe. For a separate CPU install use setup --runtime cpu.')
        python = Path(ready[0]['python'])
    else:
        folder = ROOT / '.venv-local'
        if folder.exists() and not (folder / 'pyvenv.cfg').is_file():
            raise ValueError('.venv-local exists but is not a virtual environment; refusing to overwrite')
        if not folder.exists():
            venv.EnvBuilder(with_pip=True, system_site_packages=False).create(folder)
        python = folder / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
        if not probe_runtime(python).get('prerequisites_ready'):
            run_process([python, '-m', 'pip', 'install', 'torch>=2.3', '--index-url',
                         'https://download.pytorch.org/whl/cpu'])
            run_process([python, '-m', 'pip', 'install', '-r', ROOT / 'requirements-local.txt'])
        ready = probe_runtime(python)
        if not ready.get('prerequisites_ready'):
            raise ValueError('New CPU environment did not pass dependency checks')
    data_root = Path((old or {}).get('data_root', str(DATA))).resolve()
    initialize_keys(python, model['path'], subject, data_root / 'keys')
    value = dict(version=1, model_path=model['path'], python=str(python.resolve()),
                 subject=subject, data_root=str(data_root), deployment_runtime=args.runtime,
                 default_device='cpu' if args.runtime == 'cpu' else 'auto')
    SETTINGS.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(dict(local_setup_complete=True, model_path=model['path'],
                          python=value['python'], data_root=str(data_root),
                          model_inference_tested=False, next='python local.py run --prompt "..."'),
                     ensure_ascii=False, indent=2))
    return 0


def doctor(args):
    settings = load_settings()
    candidates = runtime_candidates(args.python_exe, settings)
    reports = [probe_runtime(python) for python in candidates]
    model = model_check(select_model(args, settings))
    result = dict(target='your current machine, not AutoDL',
                  operating_system=os.name, launcher_python=sys.executable,
                  model=model, runtime_checks=reports, configured=settings is not None,
                  model_inference_tested=False,
                  note='Checks files and dependencies only; no model download or weight loading')
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if model['local_files_ready'] and any(r.get('prerequisites_ready') for r in reports) else 2


def new_output(data_root, prefix):
    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    return Path(data_root) / 'runs' / f'{prefix}_{stamp}_{uuid.uuid4().hex[:6]}'


def dispatch(args):
    if args.command == 'self-test':
        settings = load_settings()
        python = (settings or {}).get('python', sys.executable)
        run_process([python, '-m', 'unittest', '-v', 'test_chain_watermark', 'test_benchmark'])
        return 0
    settings = load_settings(required=True)
    python, model = settings['python'], settings['model_path']
    key_dir = Path(settings['data_root']) / 'keys'
    output = Path(args.output).expanduser().resolve() if args.output else new_output(settings['data_root'], args.command)
    if args.command in ('run', 'batch'):
        command = [python, ROOT / 'experiment.py', 'generate' if args.command == 'run' else 'batch',
                   '--backend', 'qwen',
                   '--model-path', model, '--key-dir', key_dir, '--output', output,
                   '--max-new-tokens', str(args.max_new_tokens), '--block-tokens', str(args.block_tokens), '--device',
                   args.device or settings.get('default_device', 'auto'),
                   '--dtype', args.dtype, '--seed', str(args.seed)]
        if args.greedy:
            command.append('--greedy')
        if args.command == 'run':
            if args.prompt is not None:
                command.extend(['--prompt', args.prompt])
            else:
                command.extend(['--prompt-file', Path(args.prompt_file).expanduser().resolve()])
        else:
            command.extend(['--prompts', Path(args.prompts).expanduser().resolve()])
            if args.limit is not None:
                command.extend(['--limit', str(args.limit)])
        result = subprocess.run([str(part) for part in command], cwd=ROOT, env=child_env())
        if result.returncode:
            print(f'Run failed or was interrupted; retained output: {output}', file=sys.stderr)
            return result.returncode
        print(f'Output directory: {output}', file=sys.stderr)
        if args.command == 'run':
            run_process([python, ROOT / 'experiment.py', 'render', '--input', output / 'message.prcmsg'])
        return 0
    command = [python, ROOT / 'experiment.py', args.command, '--input',
               Path(args.input).expanduser().resolve()]
    if args.command != 'render':
        command.extend(['--model-path', model, '--trust-dir', key_dir, '--output', output])
    elif args.output:
        command.extend(['--output', output])
    if args.command == 'verify' and args.expected_document_id:
        command.extend(['--expected-document-id', args.expected_document_id])
    if args.command == 'attack-check':
        command.extend(['--trials', str(args.trials)])
    result = subprocess.run([str(part) for part in command], cwd=ROOT, env=child_env())
    return result.returncode


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    for name in ('doctor', 'setup'):
        q = sub.add_parser(name)
        q.add_argument('--model-path')
        q.add_argument('--python-exe')
        if name == 'setup':
            q.add_argument('--subject')
            q.add_argument('--runtime', choices=['existing', 'cpu'], default='existing')
    for name in ('run', 'batch'):
        q = sub.add_parser(name)
        q.add_argument('--output')
        q.add_argument('--device', choices=['auto', 'cuda', 'cpu'])
        q.add_argument('--dtype', choices=['auto', 'float16', 'bfloat16', 'float32'], default='auto')
        q.add_argument('--max-new-tokens', type=int, default=512)
        q.add_argument('--block-tokens', type=int, default=256)
        q.add_argument('--seed', type=int, default=20261019)
        q.add_argument('--greedy', action='store_true')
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
    sub.add_parser('self-test')
    return p


def main():
    if sys.version_info < (3, 10):
        raise ValueError('Python 3.10 or newer is required')
    args = parser().parse_args()
    if args.command == 'setup':
        return setup(args)
    if args.command == 'doctor':
        return doctor(args)
    return dispatch(args)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception as exc:
        print(f'{type(exc).__name__}: {exc}', file=sys.stderr)
        raise SystemExit(2)

