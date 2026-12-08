"""Generate prompt samples and record received-only chain robustness experiments."""
from __future__ import annotations
import argparse
import copy
import csv
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
from runtime_support import atomic_json, load_settings, interpreter_path

ROOT = Path(__file__).resolve().parent


def json_write(path, value):
    atomic_json(path, value)


def ids_for(tok, text):
    return list(tok.encode(text, add_special_tokens=False))


def bit_distance(left, right):
    return sum((a ^ b).bit_count() for a, b in zip(left, right)) if len(left) == len(right) else None


def find_small_edit(body, tok, limit):
    """Search text edits by measured token feature distance, without verification queries."""
    original = ids_for(tok, body)
    for pos, char in enumerate(body[:256]):
        choices = [chr(ord(char)^1)] if 32 <= ord(char) <= 126 else []
        choices += list('的一是在不了人有我你中认证测试0123456789ABCabc，。！？,.;: ')
        for replacement in choices:
            if replacement == char or not replacement.isprintable():
                continue
            changed = body[:pos]+replacement+body[pos+1:]
            ids = ids_for(tok, changed)
            distance = bit_distance(original, ids)
            if distance is None or not 1 <= distance <= limit:
                continue
            if tok.decode(ids, skip_special_tokens=False, clean_up_tokenization_spaces=False) != changed:
                continue
            return changed, dict(character_position=pos, feature_bit_changes=distance,
                                 token_count_before=len(original), token_count_after=len(ids))
    return None, dict(reason='no lossless same-token-count text edit within feature distance budget')


def scenarios(packet, profile, tok, *, trials=1, seed=20261020):
    from chain_watermark import Packet
    yield 'clean', packet.to_bytes(), dict(kind='clean', expected_accept=True)
    t = profile.codec.ecc.max_errors
    positions = [i for i, source in enumerate(profile.codec.permutation)
                 if source >= profile.codec.seed_prc.codeword_bits]
    # The first and final signatures exercise both DATA and END carriers.
    targets = sorted({0, len(packet.frames)-2})
    for target in targets:
        carrier = target+1
        for trial in range(trials):
            for flips in (1, t, t+1):
                frames = copy.deepcopy(packet.frames)
                word = list(frames[carrier]['auth']['word'])
                rng = random.Random(seed + target*100003 + trial*1009 + flips)
                chosen = rng.sample(positions, flips)
                for pos in chosen:
                    word[pos] = '1' if word[pos] == '0' else '0'
                frames[carrier]['auth']['word'] = ''.join(word)
                # >t is outside the guarantee; record actual results instead of inventing a threshold.
                yield f'signature_b{target:03d}_{flips:03d}flips_t{trial:02d}', Packet(frames).to_bytes(), dict(
                    kind='encoded_signature_BCH_noise', target_block=target, carrier_frame=carrier,
                    bch_bit_flips=flips, bch_error_limit=t, seed_region_changed=False,
                    within_guaranteed_radius=flips <= t,
                    expected_accept=True if flips <= t else None,
                    flipped_wire_word_positions=chosen)
        # Target only systematic Ed25519 signature coordinates in the BCH word.
        signature_positions=[i for i,source in enumerate(profile.codec.permutation)
            if profile.codec.seed_prc.codeword_bits+profile.rpph.hash_bits <= source
            < profile.codec.seed_prc.codeword_bits+profile.codec.message_bits]
        for trial in range(trials):
            for flips in (1,t,t+1):
                frames=copy.deepcopy(packet.frames)
                word=list(frames[carrier]['auth']['word'])
                chosen=random.Random(seed+target*100003+trial*1009+flips+777).sample(signature_positions,flips)
                for pos in chosen:
                    word[pos]='1' if word[pos]=='0' else '0'
                frames[carrier]['auth']['word']=''.join(word)
                yield f'signature_only_b{target:03d}_{flips:03d}flips_t{trial:02d}', Packet(frames).to_bytes(), dict(
                    kind='signature_systematic_coordinates_only',target_block=target,carrier_frame=carrier,
                    bch_bit_flips=flips,raw_signature_bit_flips=flips,seed_region_changed=False,
                    expected_accept=True if flips<=t else None,flipped_wire_word_positions=chosen)
        # A valid new ECC encoding of an invalid cryptographic signature must fail.
        frames = copy.deepcopy(packet.frames)
        ids = ids_for(tok, frames[target]['body'])
        digest = profile.rpph.hash(profile.feature(ids))
        frames[carrier]['auth']['word'] = profile.codec.encode(digest+'0'*512)
        yield f'forged_signature_b{target:03d}', Packet(frames).to_bytes(), dict(
            kind='invalid_Ed25519_signature_valid_ECC', target_block=target,
            carrier_frame=carrier, expected_accept=False)
    changed, meta = find_small_edit(packet.frames[0]['body'], tok, profile.rpph.max_substitutions)
    if changed is not None:
        frames = copy.deepcopy(packet.frames); frames[0]['body'] = changed
        yield 'body_within_radius', Packet(frames).to_bytes(), dict(
            kind='body_feature_noise', target_block=0, expected_accept=True, **meta)
        word=list(frames[1]['auth']['word'])
        chosen=random.Random(seed).sample(positions,t)
        for pos in chosen:
            word[pos]='1' if word[pos]=='0' else '0'
        frames[1]['auth']['word']=''.join(word)
        yield 'combined_within_radius', Packet(frames).to_bytes(), dict(
            kind='body_and_encoded_signature_noise', target_block=0, carrier_frame=1,
            bch_bit_flips=t, expected_accept=True, **meta)
    else:
        yield 'body_within_radius', None, dict(kind='body_feature_noise', skipped=True, **meta)
    frames = copy.deepcopy(packet.frames)
    original_ids = ids_for(tok, frames[0]['body'])
    for repeat in (8, 32, 128):
        candidate = packet.frames[0]['body'] + ' [ALTERED]'*repeat
        candidate_ids = ids_for(tok, candidate)
        distance = bit_distance(original_ids, candidate_ids)
        if distance is None or distance > profile.rpph.max_substitutions:
            frames[0]['body'] = candidate
            break
    else:
        raise ValueError('could not construct body change outside radius')
    yield 'body_outside_radius', Packet(frames).to_bytes(), dict(kind='body_outside_radius',
        expected_accept=False, token_count_before=len(original_ids), token_count_after=len(candidate_ids),
        feature_bit_changes=distance)
    yield 'missing_END', Packet(copy.deepcopy(packet.frames[:-1])).to_bytes(), dict(
        kind='missing_END', expected_accept=False)
    yield 'byte_truncation', packet.to_bytes()[:-1], dict(kind='truncation', expected_accept=False)
    if len(packet.frames)>2:
        frames = copy.deepcopy(packet.frames); frames.pop(1)
        yield 'deleted_block', Packet(frames).to_bytes(), dict(kind='deleted_block', expected_accept=False)
        frames = copy.deepcopy(packet.frames); frames[1],frames[0] = frames[0],frames[1]
        yield 'reordered_blocks', Packet(frames).to_bytes(), dict(kind='reordered_blocks', expected_accept=False)


def check_sample(folder, packet, original, profile, tok, args):
    from chain_watermark import verify_stream, verify_bytes, Packet
    baseline = verify_bytes(packet.to_bytes(), profile, tok)
    if not baseline['accepted']:
        raise ValueError('clean baseline must authenticate before perturbation testing')
    original_signatures = {r['block_index']: r['signature_recovery']['signature_hex'] for r in baseline['blocks']}
    json_write(folder/'original_signatures.json', [dict(block_index=i, signature_hex=value)
        for i,value in original_signatures.items()])
    (folder/'original_signatures').mkdir()
    for index, value in original_signatures.items():
        (folder/'original_signatures'/f'signature_b{index:03d}.sig').write_bytes(bytes.fromhex(value))
    rows=[]
    for name, wire, mutation in scenarios(packet, profile, tok, trials=args.trials, seed=args.seed):
        case = folder/'cases'/name
        case.mkdir(parents=True, exist_ok=False)
        json_write(case/'mutation.json', mutation)
        if wire is None:
            row=dict(case=name, kind=mutation['kind'], skipped=True, reason=mutation['reason'])
            rows.append(row); json_write(case/'comparison.json', row)
            continue
        (case/'message.prcmsg').write_bytes(wire)
        try:
            visible=Packet.from_bytes(wire).body
            (case/'received.txt').write_bytes(visible.encode('utf-8'))
        except (ValueError, TypeError, KeyError, UnicodeError):
            visible=None
        # Verification sees only the received file, profile, tokenizer. No original text.
        with (case/'message.prcmsg').open('rb') as stream:
            report=verify_stream(stream, profile, tok)
        recovered=report.pop('recovered_text', None)
        json_write(case/'detection.json', report)
        # Compare signatures only AFTER the received-only verifier has returned.
        recovered_signatures=[]
        for block in report['blocks']:
            recovery=block.get('signature_recovery', {})
            value=recovery.get('signature_hex')
            if value is not None:
                (case/f"signature_b{block['block_index']:03d}.sig").write_bytes(bytes.fromhex(value))
            recovered_signatures.append(dict(block_index=block['block_index'],
                **recovery, signature_verified=block['signature_stage']['verified'],
                block_authenticated=block['accepted'],
                signature_matches_original=(value==original_signatures[block['block_index']]) if value is not None else None))
        json_write(case/'recovered_signatures.json', recovered_signatures)
        per_block=[]
        for index in range(len(packet.frames)-1):
            block=next((r for r in report['blocks'] if r['block_index']==index),None)
            item=dict(block_index=index,carrier_frame=index+1,
                processing_status='processed' if block is not None else 'not_reached',
                signature_recovered=False,signature_verified=False,block_authenticated=False,bch_attempts=[])
            if block is not None:
                recovery=block.get('signature_recovery',{})
                item.update(signature_recovered=recovery.get('recovered',False),
                    signature_verified=block['signature_stage']['verified'],block_authenticated=block['accepted'],
                    recovered_signature_hex=recovery.get('signature_hex'),
                    failure_stage=block.get('prc_receiver',{}).get('failure_stage'),
                    bch_attempts=copy.deepcopy(block.get('prc_receiver',{}).get('bch_attempts',[])))
                dest=case/'block_signatures'/f'block_{index:03d}'
                dest.mkdir(parents=True)
                reference=bytes.fromhex(original_signatures[index])
                for attempt in item['bch_attempts']:
                    value=bytes.fromhex(attempt['pre_ecc_signature_hex'])
                    attempt['pre_ecc_signature_bit_errors_vs_original']=sum((a^b).bit_count() for a,b in zip(value,reference))
                    label=f"attempt_{attempt['attempt_id']:02d}"
                    (dest/f'{label}_pre_ecc_UNVERIFIED.sig').write_bytes(value)
                    (dest/f'{label}_input_bch.bits.txt').write_text(attempt['input_bch_word_bits'],encoding='ascii')
                    if attempt['post_ecc_signature_hex'] is not None:
                        (dest/f'{label}_post_ecc_candidate.sig').write_bytes(bytes.fromhex(attempt['post_ecc_signature_hex']))
                if recovery.get('signature_hex'):
                    (dest/'post_ecc_VERIFIED.sig').write_bytes(bytes.fromhex(recovery['signature_hex']))
                json_write(dest/'result.json',item)
            per_block.append(item)
        json_write(case/'block_signature_results.json',per_block)
        json_write(case/'final_authentication.json',dict(accepted=report['accepted'],
            status=report['status'],blocks_verified=report['blocks_verified'],total_blocks=len(packet.frames)-1,
            signatures_recovered=report['signatures_recovered'],signatures_verified=report['signatures_verified'],
            terminal_processed_successfully=report['terminal_received'],error=report['error']))

        if recovered is not None:
            (case/'recovered.txt').write_bytes(recovered.encode('utf-8'))
        # Original text is used only AFTER verification for experiment scoring.
        equal=recovered == original if recovered is not None else None
        expected=mutation.get('expected_accept')
        target=mutation.get('target_block',0)
        target_report=next((r for r in report['blocks'] if r['block_index']==target), {})
        target_recovery=next((r for r in recovered_signatures if r['block_index']==target), {})
        signature_recovered=target_recovery.get('recovered', False)
        signature_verified=target_recovery.get('signature_verified', False)
        signature_matches=target_recovery.get('signature_matches_original')
        all_signatures_match=(len(recovered_signatures)==len(original_signatures) and
            all(r.get('signature_matches_original') is True for r in recovered_signatures))
        attempts=target_report.get('prc_receiver',{}).get('bch_attempts',[])
        primary_attempt=next((a for a in attempts if a['post_ecc_signature_verified']), attempts[0] if attempts else {})
        pre_errors=None
        if primary_attempt:
            reference=bytes.fromhex(original_signatures[target])
            value=bytes.fromhex(primary_attempt['pre_ecc_signature_hex'])
            pre_errors=sum((a^b).bit_count() for a,b in zip(reference,value))
        row=dict(case=name, kind=mutation['kind'], skipped=False, accepted=report['accepted'],
            expected_accept=expected,pre_ecc_candidate_available=bool(attempts),
            pre_ecc_signature_bit_errors=pre_errors,
            bch_attempt_count=len(attempts),failure_stage=target_report.get('prc_receiver',{}).get('failure_stage'),
            target_signature_recovered=signature_recovered, target_signature_verified=signature_verified,
            target_signature_matches_original=signature_matches,
            signatures_recovered=report['signatures_recovered'],
            signatures_verified=report['signatures_verified'], all_signatures_match_original=all_signatures_match,
            expectation_met=None if expected is None else report['accepted']==expected and (not expected or all_signatures_match),
            recovered_equals_original=equal, received_equals_original=visible==original if visible is not None else None,
            recovered_text_available=recovered is not None, blocks_verified=report['blocks_verified'],
            total_blocks=len(packet.frames)-1, terminal_received=report['terminal_received'],
            target_block=target, target_status=target_report.get('status'),
            corrected_bch_bits=target_report.get('prc_receiver',{}).get('BCH_corrected_bits'),
            recovered_feature_bits=target_report.get('recovered_feature_bit_changes'),
            receiver_status=report['status'], receiver_error=report['error'],
            bch_bit_flips=mutation.get('bch_bit_flips'))
        json_write(case/'comparison.json',row); rows.append(row)
        print(json.dumps(dict(sample=folder.name, case=name, accepted=row['accepted'],
            signature_recovered=signature_recovered, signature_verified=signature_verified,
            signature_matches_original=signature_matches, expectation_met=row['expectation_met']),ensure_ascii=False),flush=True)
    return rows


def save_summary(root, samples, scope):
    allrows=[dict(sample_id=s['sample_id'], **r) for s in samples for r in s.get('cases',[])]
    tested=[r for r in allrows if not r.get('skipped')]
    errors=[s for s in samples if s.get('error')]
    failures=[r for r in tested if r['expectation_met'] is False]
    summary=dict(scope=scope, samples=samples, sample_errors=len(errors),
        cases_tested=len(tested), cases_skipped=sum(r.get('skipped',False) for r in allrows),
        multi_block_samples=sum(s.get('block_count',0)>1 for s in samples),
        natural_eos_samples=sum(s.get('natural_eos') is True for s in samples),
        api_natural_stop_samples=sum(s.get('api_natural_stop') is True for s in samples),
        natural_completion_samples=sum(s.get('natural_completion') is True for s in samples),
        generation_limit_samples=sum(s.get('completion_kind') in ('max_new_tokens','api_length') for s in samples),
        required_expectation_failures=len(failures),
        outside_radius_observations=[r for r in tested if r.get('expected_accept') is None],
        all_required_checks_passed=bool(tested) and not errors and not failures)
    json_write(root/'summary.json',summary)
    fields=['sample_id','case','kind','skipped','accepted','expected_accept','expectation_met',
        'pre_ecc_candidate_available','pre_ecc_signature_bit_errors','bch_attempt_count','failure_stage',
        'target_signature_recovered','target_signature_verified','target_signature_matches_original',
        'signatures_recovered','signatures_verified','all_signatures_match_original',
        'recovered_equals_original','received_equals_original','recovered_text_available','blocks_verified',
        'total_blocks','terminal_received','target_block','bch_bit_flips','corrected_bch_bits',
        'recovered_feature_bits','target_status','receiver_status','receiver_error','reason']
    with (root/'summary.csv').open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore'); writer.writeheader(); writer.writerows(allrows)
    lines=['# 签名恢复实测结果', '',scope,'',
        '超出 BCH 纠错半径的案例只记录实际结果，不预设一定失败。失败案例不生成 recovered.txt。', '',
        '|样本|扰动|纠错前候选与原签名的差异bit|目标签名恢复|签名验签|与原签名一致|整段通过|已验证块/总块|BCH纠错数|',
        '|---|---|---|---|---|---|---|---|---|']
    for r in allrows:
        if r.get('skipped'):
            lines.append(f"|{r['sample_id']}|{r['case']}|跳过|—|—|—|—|—|—|")
        else:
            lines.append(f"|{r['sample_id']}|{r['case']}|{r['pre_ecc_signature_bit_errors']}|{r['target_signature_recovered']}|{r['target_signature_verified']}|{r['target_signature_matches_original']}|{r['accepted']}|{r['blocks_verified']}/{r['total_blocks']}|{r['corrected_bch_bits']}|")
    for s in errors:
        lines.extend(['',f"样本 {s['sample_id']} 执行错误：{s['error']}"])
    (root/'report.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    return summary


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--registry', help='trusted registry for newly issued original samples')
    parser.add_argument('--local',action='store_true',help='use local.settings.json and its Python runtime')
    parser.add_argument('--fixture',action='store_true',help='synthetic byte fixture; NOT actual model inference')
    parser.add_argument('--input',help='test an existing v2 .prcmsg without model generation')
    parser.add_argument('--model-path','--tokenizer-path',dest='model_path'); parser.add_argument('--key-dir')
    from generation_backend import (add_generation_options, apply_local_settings, make_generator,
                                    backend_config, natural_completion, preflight_generation, selected_backend)
    add_generation_options(parser)
    parser.add_argument('--output',required=True)
    parser.add_argument('--prompts',default=str(ROOT/'prompts.full_test.jsonl'))
    parser.add_argument('--limit',type=int,default=5)
    parser.add_argument('--block-tokens',type=int,default=64)
    parser.add_argument('--max-new-tokens',type=int,default=1024)
    parser.add_argument('--seed',type=int,default=20261020)
    parser.add_argument('--trials',type=int,default=1)
    parser.add_argument('--device',choices=['auto','cuda','cpu'],default=None)
    parser.add_argument('--dtype',default='auto',choices=['auto','float16','bfloat16','float32'])
    parser.add_argument('--greedy',action='store_true')
    args=parser.parse_args()
    if args.fixture and args.local:
        parser.error('--fixture and --local are mutually exclusive')
    if not 1<=args.limit<=1000 or not 1<=args.trials<=100 or not 1<=args.block_tokens<=5586 or args.max_new_tokens<1:
        parser.error('invalid limit, trials, block size or generation limit')
    if args.local:
        settings=load_settings(ROOT/'local.settings.json')
        python=interpreter_path(settings['python'])
        if os.path.normcase(str(python)) != os.path.normcase(str(interpreter_path(sys.executable))):
            from local import child_env
            return subprocess.run([str(python),str(Path(__file__).resolve()),*sys.argv[1:]],env=child_env()).returncode
        apply_local_settings(args,settings)
        args.device=args.device or settings.get('default_device','auto')
    args.device=args.device or 'auto'
    if not args.input: preflight_generation(args)
    # Heavy dependencies load only after switching to the configured runtime.
    from chain_watermark import Packet, seal_body
    from hidden_tail import FixtureTokenizer, create_profile
    from experiment import load_profile, load_signer, read_message
    root=Path(args.output).resolve(); root.mkdir(parents=True,exist_ok=False)
    scope='SYNTHETIC BYTE FIXTURE: no model loaded' if args.fixture else 'ACTUAL LOCAL MODEL GENERATION'
    if not args.fixture and selected_backend(args)=='deepseek': scope='ACTUAL HOSTED DEEPSEEK API GENERATION'
    if args.input:
        scope='EXISTING RECEIVED FILE: no new model generation'
    json_write(root/'run_settings.json',dict(vars(args),scope=scope,
               generation_backend=None if args.input else backend_config(args)))
    if args.fixture:
        tok=FixtureTokenizer()
        if args.input:
            if not args.key_dir:
                parser.error('--fixture --input requires --key-dir with its trusted fixture profile')
            profile=load_profile(args.key_dir); profile.check_tokenizer(tok); private=None
        else:
            profile,private=create_profile(tok,vocab_size=151936,subject_id='full-test-fixture',model_id='NOT-QWEN')
    else:
        if not args.key_dir or not args.model_path:
            parser.error('use --local, or supply --key-dir and --model-path')
        profile=load_profile(args.key_dir)
        from qwen_adapter import load_tokenizer
        tok=load_tokenizer(args.model_path)
        profile.check_tokenizer(tok)
        private=None if args.input else load_signer(args.key_dir,profile)
    json_write(root/'trusted_profile.json',profile.data)
    samples=[]
    if args.input:
        from chain_watermark import verify_bytes
        packet=Packet.from_bytes(read_message(args.input))
        baseline=verify_bytes(packet.to_bytes(),profile,tok)
        if not baseline['accepted']:
            raise ValueError('input baseline is not authenticated')
        if baseline['recovered_text'] != packet.body or any(
            r.get('prc_receiver',{}).get('BCH_corrected_bits',0) for r in baseline['blocks']):
            raise ValueError('controlled perturbations require a clean original input')
        tasks=[dict(id='existing',prompt='existing authenticated file')]
    else:
        tasks=[json.loads(line) for line in Path(args.prompts).read_text(encoding='utf-8-sig').splitlines() if line.strip()][:args.limit]
    generator=None
    for index, task in enumerate(tasks):
        sample_id=f'sample_{index:03d}'
        folder=root/sample_id; folder.mkdir()
        json_write(folder/'request.json',task)
        sample=dict(sample_id=sample_id,prompt_id=task.get('id'),prompt=task.get('prompt'))
        try:
            if args.input:
                body=packet.body
                generation=dict(scope=scope)
            elif args.fixture:
                body=('Synthetic protocol fixture ABC123. No language model was loaded.\n'*3)
                generation=dict(scope=scope,completion_kind='synthetic_fixture',natural_eos=False)
            else:
                if generator is None:
                    generator=make_generator(args,tokenizer=tok)
                    profile.check_tokenizer(generator.tokenizer)
                body,generation=generator.generate(task['prompt'],max_new_tokens=args.max_new_tokens,
                    seed=args.seed+index,greedy=args.greedy)
            if not args.input:
                packet,_=seal_body(body,profile,private,tok,completion_kind=generation['completion_kind'],
                                   block_tokens=args.block_tokens)
            (folder/'original.txt').write_bytes(body.encode('utf-8'))
            wire = packet.to_bytes()
            (folder/'message.prcmsg').write_bytes(wire)
            if not args.input:
                from text_registry import record_issuance, registry_path
                registry = (Path(args.registry or root/'credentials.sqlite3') if args.fixture else registry_path(args))
                record_issuance(registry, profile, packet, wire)
            json_write(folder/'generation.json',generation)
            sample.update(block_count=len(packet.frames)-1,natural_eos=generation.get('natural_eos'),
                natural_completion=natural_completion(generation),api_natural_stop=generation.get('api_natural_stop',False),
                completion_kind=generation.get('completion_kind'),
                original_sha256=hashlib.sha256(body.encode('utf-8')).hexdigest())
            sample['cases']=check_sample(folder,packet,body,profile,tok,args)
        except Exception as exc:
            sample['error']=type(exc).__name__+': '+str(exc)
            json_write(folder/'error.json',dict(error=sample['error']))
            from deepseek_adapter import DeepSeekAPIError
            sample['fatal_backend_error']=isinstance(exc,DeepSeekAPIError)
        samples.append(sample)
        summary=save_summary(root,samples,scope)
        if sample.get('fatal_backend_error'):
            break
    if not tasks:
        raise ValueError('no prompt samples')
    print(json.dumps(dict(output=str(root),all_required_checks_passed=summary['all_required_checks_passed'],
        cases_tested=summary['cases_tested'],sample_errors=summary['sample_errors']),ensure_ascii=False))
    return 0 if summary['all_required_checks_passed'] else 2


if __name__=='__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception as exc:
        print(type(exc).__name__+': '+str(exc),file=sys.stderr)
        raise SystemExit(2)

