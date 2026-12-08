"""Auditable prompt pools, naturally completed generations and corpus imports."""
import hashlib
import itertools
import importlib.metadata
import sys
import json
from pathlib import Path
import random
import re
from runtime_support import atomic_json
from generation_backend import (backend_config, make_generator, natural_completion,
                                preflight_generation)

ROOT=Path(__file__).resolve().parent


def dump(path,value):
    atomic_json(path,value)


def append(path,value):
    with Path(path).open('a',encoding='utf-8') as f:
        f.write(json.dumps(value,ensure_ascii=False)+'\n');f.flush()


def records(path):
    if not Path(path).exists(): return []
    with Path(path).open(encoding='utf-8-sig') as f:
        return [json.loads(line) for line in f if line.strip()]


def text_hash(text): return hashlib.sha256(text.encode('utf-8')).hexdigest()


def runtime_metadata():
    versions={}
    for name in ('numpy','cryptography','transformers','torch'):
        try: versions[name]=importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError: versions[name]=None
    return dict(python=sys.version,packages=versions)


def file_hash(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def freeze(path,value,resume=False):
    path=Path(path)
    if path.exists():
        if not resume: raise ValueError(f'{path} already exists; use --resume')
        if json.loads(path.read_text(encoding='utf-8-sig'))!=value: raise ValueError('resume configuration changed: '+str(path))
    else: dump(path,value)


def build(args):
    root=Path(args.data)
    topics='数字签名 纠错码 流式传输 图书馆管理 城市交通 校园节能 科学实验 海洋观测 天文记录 社区服务 阅读习惯 农业灌溉 公共卫生 音乐教育 软件测试 工业质检 档案保护 体育训练 跨语言沟通 远程协作'.split()
    situations='暴雨来临 系统断线 人员交接 设备故障 大型活动 新人入职 夜间值班 预算受限 高峰拥堵 数据缺失 日志混乱 跨部门合作 用户投诉 突发停电 资料重复 网络延迟 时间紧迫 结果不一致 版本升级 资源共享'.split()
    audiences='高中生 大一新生 实验员 新入职工程师 社区志愿者 科普读者 项目经理 编辑 实习医生 培训讲师'.split()
    tasks=['解释原理并举例','描述问题并给出排查步骤','写一个有转折和结尾的短故事','比较两种处理方案并分析取舍','提出可执行计划并说明验证办法','复盘一次失败并提出改进建议']
    formats=['先场景后建议','先例子后原理','先问题后办法','用一个对比','给一个具体细节']
    combinations=list(itertools.product(topics,situations,audiences,tasks,formats))
    if 2*args.pool_size>len(combinations): raise ValueError('pool too large for unique template combinations')
    root.mkdir(parents=True,exist_ok=False)
    random.Random(args.seed).shuffle(combinations)
    for split,offset in [('positive',0),('unmarked',args.pool_size)]:
        with (root/f'{split}_prompts.jsonl').open('w',encoding='utf-8') as f:
            for i,(topic,situation,audience,task,fmt) in enumerate(combinations[offset:offset+args.pool_size]):
                prompt=f'面向{audience}，围绕{topic}与{situation}，{task}。只写30—50字、两句话，直接正文。表达侧重：{fmt}。'
                value=dict(id=f'{split}_{i:06d}',prompt=prompt,topic=topic,scenario=situation,audience=audience,task=task,format=fmt,
                           seed=args.seed+offset+i,split='test',source='combinatorial_prompt_pool')
                f.write(json.dumps(value,ensure_ascii=False)+'\n')
    dump(root/'dataset_plan.json',dict(pool_size_per_split=args.pool_size,seed=args.seed,
        positive_prompt_hash=file_hash(root/'positive_prompts.jsonl'),unmarked_prompt_hash=file_hash(root/'unmarked_prompts.jsonl'),
        unique_prompt_combinations=True,independence='template prompts, not independent random natural-language population',
        formal_targets={'clean':10000,'within':10000,'unmarked':10000,'forgeries_total':10000},
        human_status='pending audited corpus',c4_status='import separately; web/human proxy only'))
    (root/'human_input.template.jsonl').write_text(json.dumps(dict(id='REPLACE_WITH_ID',text='REPLACE_WITH_REAL_HUMAN_TEXT',source='REPLACE_WITH_SOURCE_URL',license='REPLACE_WITH_LICENSE',author_type='human',independent=True,audited=True),ensure_ascii=False)+'\n',encoding='utf-8')
    print(json.dumps(dict(built=str(root),prompts_per_split=args.pool_size),ensure_ascii=False))


def generate(args,profile,private,tok):
    from chain_watermark import seal_body
    preflight_generation(args)
    root=Path(args.data); kind=args.kind
    tasks=records(root/f'{kind}_prompts.jsonl')
    ids=[]
    for task in tasks:
        if not isinstance(task,dict): raise ValueError('Each prompt pool row must be a JSON object')
        identity=task.get('id')
        if not isinstance(identity,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}',identity):
            raise ValueError('Prompt IDs must be safe, unique names containing letters, digits, underscores or hyphens')
        if not isinstance(task.get('prompt'),str) or not task['prompt'].strip() or type(task.get('seed')) is not int:
            raise ValueError('Each prompt requires a nonempty prompt and an integer seed')
        ids.append(identity)
    if not tasks or len(set(ids))!=len(ids): raise ValueError('Prompt pool is empty or contains duplicate IDs')
    if (root/f'{kind}.jsonl').exists() and not (root/f'{kind}_generation_config.json').exists():
        raise ValueError('Corpus exists without its frozen generation config; refusing to mix experiments')
    config=dict(runtime=runtime_metadata(),kind=kind,target=args.target,max_attempts=args.max_attempts,fixture=args.fixture,
        model_path=args.model_path,profile_id=profile.profile_id,prompts_hash=file_hash(root/f'{kind}_prompts.jsonl'),
        max_new_tokens=args.max_new_tokens,block_tokens=args.block_tokens,device=args.device,dtype=args.dtype)
    api_config=backend_config(args)
    if api_config is not None: config['generation_backend']=api_config
    freeze(root/f'{kind}_generation_config.json',config,args.resume)
    saved=records(root/f'{kind}.jsonl');attempts=records(root/f'{kind}_attempts.jsonl')
    returned_models={r.get('generation',{}).get('model_returned') for r in saved
                     if r.get('scope')=='actual_api_model'}
    if len(returned_models)>1: raise ValueError('Existing corpus contains multiple API model identifiers; use a new corpus')
    seen={r['sha256'] for r in saved}
    # Keep source splits disjoint, including already imported corpora.
    for other in ('positive','unmarked','c4','human'):
        if other!=kind: seen.update(r['sha256'] for r in records(root/f'{other}.jsonl'))
    completed={r['prompt_id'] for r in attempts if not r.get('retry_on_resume')}
    # A process can stop after a corpus row is flushed but before its attempt row is written.
    completed.update(r['id'] for r in saved)
    generator=None
    for index,task in enumerate(tasks[:args.max_attempts]):
        if len(saved)>=args.target: break
        if task['id'] in completed: continue
        attempt=dict(prompt_id=task['id'],seed=task['seed'],included=False)
        try:
            if args.fixture:
                body=f"Fixture {kind} {index:06d} {random.Random(task['seed']).getrandbits(128):032x}. Synthetic protocol test."
                generation=dict(scope='SYNTHETIC FIXTURE',natural_eos=False,completion_kind='synthetic_fixture')
            else:
                if generator is None:
                    generator=make_generator(args,tokenizer=tok)
                    profile.check_tokenizer(generator.tokenizer)
                body,generation=generator.generate(task['prompt'],max_new_tokens=args.max_new_tokens,seed=task['seed'])
                attempt['generation']=generation
                if generation.get('backend')=='deepseek':
                    observed_model=generation['model_returned']
                    if returned_models and observed_model not in returned_models:
                        from deepseek_adapter import DeepSeekAPIError
                        raise DeepSeekAPIError('Provider model identifier changed; use a new independent corpus')
                    returned_models.add(observed_model)
                if not natural_completion(generation):
                    attempt['exclusion']='not_natural_completion';append(root/f'{kind}_attempts.jsonl',attempt);continue
            if not body.strip():
                attempt['exclusion']='empty_completion';append(root/f'{kind}_attempts.jsonl',attempt);continue
            sha=text_hash(body)
            if sha in seen:
                attempt['exclusion']='duplicate_text_across_splits';append(root/f'{kind}_attempts.jsonl',attempt);continue
            row=dict(id=task['id'],text=body,sha256=sha,source='synthetic_fixture' if args.fixture else 'local_model',
                source_kind=kind,generation=generation,seed=task['seed'],scope='fixture' if args.fixture else 'actual_local_model')
            if generation.get('backend')=='deepseek': row.update(source='deepseek_api',scope='actual_api_model')
            if kind=='positive':
                # Eligibility is natural completion + successful embedding. NEVER filter by receiver outcome.
                packet,metrics=seal_body(body,profile,private,tok,completion_kind=generation['completion_kind'],block_tokens=args.block_tokens)
                dest=root/'watermarked';dest.mkdir(exist_ok=True)
                wire = packet.to_bytes()
                path=dest/f"{task['id']}.prcmsg";path.write_bytes(wire)
                from text_registry import record_issuance, registry_path
                record_issuance(registry_path(args), profile, packet, wire)
                row.update(wire_path=str(path.relative_to(root)),wire_sha256=file_hash(path),profile_id=profile.profile_id,embedding_succeeded=True,
                    gold=[dict(block_index=i,digest=b['signed_digest_bits'],signature_hex=b['original_signature_hex']) for i,b in enumerate(metrics['blocks'])],
                    gold_source='actual sender signing output, not receiver-screened')
            append(root/f'{kind}.jsonl',row);saved.append(row);seen.add(sha)
            attempt.update(included=True,sha256=sha)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            attempt['error']=type(exc).__name__+': '+str(exc)
            from deepseek_adapter import DeepSeekAPIError
            if isinstance(exc,DeepSeekAPIError):
                attempt['retry_on_resume']=True
                append(root/f'{kind}_attempts.jsonl',attempt)
                dump(root/f'{kind}_generation_summary.json',dict(kind=kind,included=len(saved),
                     target=args.target,target_reached=False,aborted=True,reason='API request failed after bounded retries'))
                raise
        append(root/f'{kind}_attempts.jsonl',attempt)
        print(json.dumps(dict(kind=kind,included=len(saved),target=args.target,attempt=index+1),ensure_ascii=False),flush=True)
    status=dict(kind=kind,included=len(saved),target=args.target,target_reached=len(saved)>=args.target,
        attempts=len(records(root/f'{kind}_attempts.jsonl')),receiver_outcome_used_for_selection=False)
    dump(root/f'{kind}_generation_summary.json',status)
    return 0 if status['target_reached'] else 2


def import_human(args):
    root=Path(args.data);out=root/'human.jsonl'
    root.mkdir(parents=True,exist_ok=True)
    freeze(root/'human_import_config.json',dict(input_hash=file_hash(args.input),target=args.target),args.resume)
    saved=records(out); seen={r['sha256'] for n in ('positive','unmarked','human','c4') for r in records(root/f'{n}.jsonl')}
    done={r['input_id'] for r in records(root/'human_import_log.jsonl')}
    for index,row in enumerate(records(args.input)):
        if len(saved)>=args.target: break
        key=str(row.get('id',index))
        if key in done: continue
        reason=None; text=row.get('text','')
        if not text or 'REPLACE_WITH_' in text: reason='empty_or_template'
        elif not (row.get('author_type')=='human' and row.get('independent') is True and row.get('audited') is True and row.get('source') and row.get('license')): reason='missing_human_provenance_or_audit'
        elif text_hash(text) in seen: reason='duplicate_or_cross_split_overlap'
        if reason:
            append(root/'human_import_log.jsonl',dict(input_id=key,reason=reason));continue
        record=dict(id='human_'+str(len(saved)).zfill(6),text=text,sha256=text_hash(text),source=row['source'],
            license=row['license'],source_kind='human',scope='user_audited_human',provenance_verified_by='user_declaration')
        append(out,record); saved.append(record);seen.add(record['sha256'])
        append(root/'human_import_log.jsonl',dict(input_id=key,included=True))
    print(json.dumps(dict(imported=len(saved),target=args.target)))
    return 0 if len(saved)>=args.target else 2


def import_c4(args):
    # Run in the user's environment with datasets installed. No download of the full C4 corpus.
    from datasets import load_dataset
    import datasets
    root=Path(args.data)
    root.mkdir(parents=True,exist_ok=True)
    freeze(root/'c4_import_config.json',dict(dataset='allenai/c4',config=args.c4_config,revision=args.revision,
        split=args.split,seed=args.seed,buffer_size=args.buffer_size,target=args.target,max_chars=args.max_chars,
        datasets_version=datasets.__version__),args.resume)
    saved=records(root/'c4.jsonl')
    seen={r['sha256'] for n in ('positive','unmarked','human','c4') for r in records(root/f'{n}.jsonl')}
    stream=load_dataset('allenai/c4',args.c4_config,revision=args.revision,split=args.split,streaming=True).shuffle(seed=args.seed,buffer_size=args.buffer_size)
    visited=set(r['stream_index'] for r in records(root/'c4_import_log.jsonl'))
    for index,row in enumerate(stream):
        if len(saved)>=args.target: break
        if index in visited: continue
        original_text=row.get('text','')
        text=original_text[:args.max_chars]
        if len(text)<args.min_chars or text_hash(text) in seen:
            append(root/'c4_import_log.jsonl',dict(stream_index=index,included=False,reason='short_or_duplicate'));continue
        record=dict(id=f'c4_{len(saved):06d}',text=text,sha256=text_hash(text),source=row.get('url'),
            timestamp=row.get('timestamp'),original_sha256=text_hash(original_text),original_chars=len(original_text),retained_chars=len(text),preprocessing='Unicode prefix cap',source_kind='c4',scope='c4_web_proxy_not_audited_human',
            dataset='allenai/c4',revision=args.revision,split=args.split,stream_index=index,
            license_note='Consult pinned C4 dataset card and original page terms; source is recorded.')
        append(root/'c4.jsonl',record);saved.append(record);seen.add(record['sha256'])
        append(root/'c4_import_log.jsonl',dict(stream_index=index,included=True))
        if len(saved)%100==0: print(json.dumps(dict(c4_imported=len(saved),target=args.target)),flush=True)
    return 0 if len(saved)>=args.target else 2

