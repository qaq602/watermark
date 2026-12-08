"""Build a standalone source ZIP with a fresh BLANK local API config.

Runtime credentials, keys, experiment outputs and virtual environments are never
read into the archive. Invoke with --output PATH to select the destination.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parent
CONFIG_JSON={'deepseek_config.example.json','SOURCE_BASELINE.json','VALIDATION_DEEPSEEK.json','VENDOR_MANIFEST.json'}


def build(output):
    output=Path(output).expanduser().resolve()
    required=['local.py','experiment.py','deepseek_adapter.py','runtime_support.py',
              'generation_backend.py','requirements-deepseek.txt','deepseek_config.example.json',
              'QUICKSTART.md','vendor/token_protocol.py','vendor/sis_rpph/module_sis.py']
    missing=[p for p in required if not (ROOT/p).is_file()]
    if missing: raise ValueError('Missing package files: '+', '.join(missing))
    # Fixed root files and vendored code only: never traverse runtime data directories.
    payload={}
    for p in sorted(ROOT.iterdir()):
        if p.is_file() and (p.suffix in {'.py','.md','.cmd'} or p.name=='.gitignore'
                           or (p.name.startswith('requirements') and p.suffix=='.txt')
                           or p.name in CONFIG_JSON or (p.name.startswith('prompts.') and p.suffix=='.jsonl')):
            payload[p.name]=p.read_bytes()
    for p in sorted((ROOT/'vendor').rglob('*.py')):
        if '__pycache__' not in p.parts:
            payload[p.relative_to(ROOT).as_posix()]=p.read_bytes()
    config=json.loads(payload['deepseek_config.example.json'].decode('utf-8-sig'))
    if not isinstance(config,dict) or set(config)-{'api_key','model','base_url','temperature','timeout_seconds','max_retries'}:
        raise ValueError('Invalid API configuration template fields')
    config['api_key']=''
    # Even a mistakenly edited template must not carry a credential into the release.
    payload['deepseek_config.example.json']=(json.dumps(config,ensure_ascii=False,indent=2)+'\n').encode()
    payload['deepseek.local.json']=payload['deepseek_config.example.json']
    manifest={name:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()) for name,raw in payload.items()}
    payload['PACKAGE_MANIFEST.json']=(json.dumps(manifest,ensure_ascii=False,indent=2)+'\n').encode()
    output.parent.mkdir(parents=True,exist_ok=True)
    fd,temporary=tempfile.mkstemp(prefix='.'+output.name+'.',suffix='.tmp',dir=output.parent)
    os.close(fd)
    try:
        with zipfile.ZipFile(temporary,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as archive:
            for name,raw in payload.items(): archive.writestr('watermark_deepseek/'+name,raw)
        with zipfile.ZipFile(temporary) as archive:
            if archive.testzip() is not None: raise ValueError('Archive integrity check failed')
        os.replace(temporary,output)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)
    return dict(output=str(output),files=len(payload),bytes=output.stat().st_size,
                sha256=hashlib.sha256(output.read_bytes()).hexdigest(),api_key_blank=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',default=str(ROOT.parent/'dist'/'watermark_deepseek.zip'))
    print(json.dumps(build(parser.parse_args().output),ensure_ascii=False,indent=2))
