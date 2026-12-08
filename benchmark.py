"""Independent 10,000-sample benchmark modules. Run --help for each command."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from generation_backend import add_generation_options, apply_local_settings, preflight_generation
from runtime_support import load_settings, interpreter_path

ROOT=Path(__file__).resolve().parent


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='command',required=True)
    for command in ('build','init-fixture','generate','import-c4','import-human','run','report'):
        q=sub.add_parser(command)
        q.add_argument('--data',default='bench_data');q.add_argument('--local',action='store_true')
        q.add_argument('--fixture',action='store_true');q.add_argument('--resume',action='store_true')
        q.add_argument('--model-path','--tokenizer-path',dest='model_path');q.add_argument('--key-dir');q.add_argument('--output')
        q.add_argument('--seed',type=int,default=20261020)
        if command=='build': q.add_argument('--pool-size',type=int,default=20000)
        if command in ('generate','import-c4','import-human'): q.add_argument('--target',type=int,default=10000)
        if command=='generate':
            add_generation_options(q)
            q.add_argument('--registry', help='trusted registry for newly signed positive samples')
            q.add_argument('--kind',choices=['positive','unmarked'],required=True)
            q.add_argument('--max-attempts',type=int,default=20000)
            q.add_argument('--max-new-tokens',type=int,default=128)
            q.add_argument('--block-tokens',type=int,default=64)
            q.add_argument('--device',choices=['auto','cuda','cpu'],default=None)
            q.add_argument('--dtype',default='auto',choices=['auto','float16','bfloat16','float32'])
        if command=='import-c4':
            q.add_argument('--revision',required=True,help='pin an immutable 40-hex C4 commit SHA')
            q.add_argument('--c4-config',default='en');q.add_argument('--split',default='validation')
            q.add_argument('--buffer-size',type=int,default=10000);q.add_argument('--min-chars',type=int,default=100);q.add_argument('--max-chars',type=int,default=512)
        if command=='import-human': q.add_argument('--input',required=True)
        if command=='run':
            q.add_argument('--module',choices=['clean','within','attacks','negatives','wrongkey','lengths','all'],required=True)
            q.add_argument('--n',type=int,default=10000,help='source documents per module; for attacks this is the TOTAL across all three families')
            q.add_argument('--fixed-tokens',type=int,default=32)
            q.add_argument('--strict-length',action='store_true',help='only include equal total token length in II; exclusions remain visible')
            q.add_argument('--within-flips',type=int,default=None)
            q.add_argument('--block-tokens',type=int,default=64)
            q.add_argument('--length-grid',type=int,nargs='+',default=[1,2,4,8,16,32,64,128])
            q.add_argument('--length-samples',type=int,default=100)
            q.add_argument('--evidence-first',type=int,default=3)
            q.add_argument('--report-every',type=int,default=100)
    args=p.parse_args()
    if args.local and args.fixture: p.error('--local and --fixture cannot be combined')
    if args.command=='import-c4' and (len(args.revision)!=40 or any(c not in '0123456789abcdef' for c in args.revision)):
        p.error('use a pinned 40-hex C4 commit SHA, not main')
    if args.local:
        settings=load_settings(ROOT/'local.settings.json')
        python=interpreter_path(settings['python'])
        if os.path.normcase(str(python))!=os.path.normcase(str(interpreter_path(sys.executable))):
            from local import child_env
            env=child_env()
            # Corpus download is explicit; do not inherit model-offline flags for datasets import.
            if args.command=='import-c4': env.pop('HF_HUB_OFFLINE',None);env.pop('TRANSFORMERS_OFFLINE',None)
            return subprocess.run([str(python),str(Path(__file__).resolve()),*sys.argv[1:]],env=env).returncode
        apply_local_settings(args,settings)
        if hasattr(args,'device'): args.device=args.device or settings.get('default_device','auto')
    from benchmark_data import build,generate,import_c4,import_human
    if args.command=='build':
        if args.pool_size<1: p.error('pool size must be positive')
        return build(args)
    if args.command=='report':
        if not args.output: p.error('--output required')
        from benchmark_report import report
        result=report(args.output);print(json.dumps(dict(scope=result['scope'],counts=result['counts']),ensure_ascii=False));return 0
    if args.command=='import-c4':
        os.environ.pop('HF_HUB_OFFLINE',None);os.environ.pop('TRANSFORMERS_OFFLINE',None)
        return import_c4(args)
    if args.command=='import-human': return import_human(args)
    if args.command=='init-fixture':
        from experiment import init
        args.key_dir=args.key_dir or str(Path(args.data)/'keys_fixture')
        args.subject='BENCHMARK-FIXTURE-NOT-QWEN';args.fixture=True
        return init(args)
    if not args.key_dir:
        args.key_dir=str(Path(args.data)/'keys_fixture') if args.fixture else None
    if not args.key_dir or (not args.fixture and not args.model_path): p.error('use --local, or --fixture with initialized fixture keys')
    from experiment import load_profile,load_signer
    from hidden_tail import FixtureTokenizer
    profile=load_profile(args.key_dir)
    private=load_signer(args.key_dir,profile) if (args.command=='generate' and args.kind=='positive') or (args.command=='run' and args.module in ('negatives','lengths','all')) else None
    if args.fixture: tok=FixtureTokenizer()
    else:
        from qwen_adapter import load_tokenizer
        tok=load_tokenizer(args.model_path)
    profile.check_tokenizer(tok)
    if args.command=='generate':
        args.device=args.device or 'auto'
        if min(args.target,args.max_attempts,args.max_new_tokens,args.block_tokens)<1 or args.max_attempts<args.target: p.error('invalid generation limits; max-attempts must cover target')
        preflight_generation(args)
        return generate(args,profile,private,tok)
    if args.command=='run':
        if not args.output: p.error('--output required')
        args.within_flips=profile.codec.ecc.max_errors if args.within_flips is None else args.within_flips
        if not 0<=args.within_flips<=profile.codec.ecc.max_errors: p.error('--within-flips must be inside the BCH radius')
        if min(args.n,args.fixed_tokens,args.length_samples,args.report_every,args.block_tokens)<1 or args.evidence_first<0 or args.block_tokens>5586: p.error('invalid run size')
        if not args.length_grid or min(args.length_grid)<1 or max(args.length_grid)>5586: p.error('invalid length grid')
        from benchmark_suite import run
        run(args,profile,private,tok);return 0


if __name__=='__main__':
    try: raise SystemExit(main())
    except KeyboardInterrupt: raise SystemExit(130)
    except Exception as exc:
        print(type(exc).__name__+': '+str(exc),file=sys.stderr);raise SystemExit(2)

