"""Standard-library setup helpers; configuring a key never needs model dependencies."""
from __future__ import annotations

import importlib
import importlib.metadata
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent


def interpreter_path(value):
    # Resolving a venv's python symlink selects the base interpreter and loses its packages.
    return Path(os.path.abspath(os.path.expanduser(str(value))))


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(value, ensure_ascii=False, allow_nan=False, indent=2) + '\n'
    descriptor, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def ensure_api_config(path=None):
    path = Path(path or ROOT / 'deepseek.local.json').expanduser().resolve()
    if path.exists():
        if not path.is_file():
            raise ValueError('API configuration path is not a file')
        return path
    value = json.loads((ROOT / 'deepseek_config.example.json').read_text(encoding='utf-8-sig'))
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return path
    with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
        stream.write(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    return path


def load_settings(path=None):
    path = Path(path or ROOT / 'local.settings.json')
    if not path.is_file():
        raise ValueError('Not initialized: run python local.py setup --tokenizer-path YOUR_TOKENIZER_DIRECTORY')
    try:
        value = json.loads(path.read_text(encoding='utf-8-sig'))
    except (ValueError, OSError):
        raise ValueError('Invalid local.settings.json; restore the original file or use a new deployment directory') from None
    if (not isinstance(value, dict) or value.get('version') != 1 or value.get('backend') != 'deepseek'
            or not all(isinstance(value.get(k), str) and value[k].strip()
                       for k in ('model_path', 'python', 'subject', 'data_root', 'api_config'))):
        raise ValueError('Incomplete or incompatible local.settings.json; keep Qwen and DeepSeek deployments separate')
    return value


def dependency_report():
    result = dict(python=sys.executable, python_version=list(sys.version_info[:3]), dependencies={})
    for name, spec in {'numpy': '>=1.24,<3', 'cryptography': '>=41', 'transformers': '>=4.46,<5'}.items():
        try:
            from packaging.specifiers import SpecifierSet
            module = importlib.import_module(name)
            version = importlib.metadata.version(name)
            result['dependencies'][name] = dict(version=version, compatible=version in SpecifierSet(spec))
        except Exception as exc:
            result['dependencies'][name] = dict(compatible=False, error=type(exc).__name__)
    result['ready'] = sys.version_info >= (3, 10) and all(x['compatible'] for x in result['dependencies'].values())
    return result


def tokenizer_vocab_size(path):
    """Use the registered feature width, independent of model weight configuration."""
    config = Path(path) / 'config.json'
    if config.exists():
        try:
            value = json.loads(config.read_text(encoding='utf-8-sig'))
        except (ValueError, OSError):
            raise ValueError('Invalid config.json in the authentication tokenizer directory') from None
        if not isinstance(value, dict) or value.get('vocab_size') != 151936 or value.get('model_type') != 'qwen2':
            raise ValueError('Tokenizer directory config differs from the registered Qwen2 feature preset')
    # Qwen model output capacity is larger than the number of assigned vocabulary IDs.
    return 151936


def diagnose(config_path=None, settings=None):
    result = dependency_report()
    result.update(live_api_tested=False, configured=settings is not None,
                  tokenizer_matches=False, signing_key_matches=False, api_key_configured=False, errors=[])
    from deepseek_adapter import load_config
    from argparse import Namespace
    config_path = Path(config_path or ROOT / 'deepseek.local.json').expanduser().resolve()
    result['api_key_file'] = str(config_path)
    result['api_config_exists'] = config_path.is_file()
    try:
        config = load_config(Namespace(api_config=str(config_path)))
        result['api_key_configured'] = bool(config.api_key)
        result['api_model'] = config.model
    except ValueError as exc:
        result['errors'].append(str(exc))
    if not settings:
        result['errors'].append('Deployment not initialized; run local.py setup after installing dependencies')
    elif result['ready']:
        try:
            from experiment import load_profile, load_signer
            from qwen_adapter import load_tokenizer
            profile = load_profile(Path(settings['data_root']) / 'keys')
            profile.check_tokenizer(load_tokenizer(settings['model_path']))
            result['tokenizer_matches'] = True
            load_signer(Path(settings['data_root']) / 'keys', profile)
            result['signing_key_matches'] = True
        except (ValueError, OSError, KeyError, TypeError) as exc:
            result['errors'].append(type(exc).__name__ + ': ' + str(exc))
    result['ready'] = bool(result['ready'] and settings and result['tokenizer_matches']
                           and result['signing_key_matches'] and result['api_key_configured'] and not result['errors'])
    return result
