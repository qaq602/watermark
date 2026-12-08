"""Large-sample evaluation with immutable configuration and resumable JSONL rows."""
import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import random
import time

from benchmark_data import append,dump,records,freeze,text_hash,file_hash,runtime_metadata
from benchmark_report import ATTACK_GROUPS,attack_plan
from generation_backend import natural_completion, real_natural_row


def exact_prefix(text,tok,length):
    ids=list(tok.encode(text,add_special_tokens=False))
    if len(ids)<length: return None
    try:
        result=tok.decode(ids[:length],skip_special_tokens=False,clean_up_tokenization_spaces=False)
        if '\ufffd' in result or list(tok.encode(result,add_special_tokens=False))!=ids[:length]: return None
        return result
    except (UnicodeError,ValueError): return None


def distance(a,b,tok):
    left=list(tok.encode(a,add_special_tokens=False));right=list(tok.encode(b,add_special_tokens=False))
    return sum((x^y).bit_count() for x,y in zip(left,right)) if len(left)==len(right) else None


def gold(packet,profile,private,tok):
    from hidden_tail import signature_message
    result=[]
    for index,frame in enumerate(packet.frames[:-1]):
        context=packet.frames[index+1]['auth']['context']
        digest=profile.rpph.hash(profile.feature(list(tok.encode(frame['body'],add_special_tokens=False))))
        signature=private.sign(signature_message(context,digest)).hex()
        result.append(dict(block_index=index,digest=digest,signature_hex=signature))
    return result


def unsigned_container(text,profile,tok,rng,block_tokens):
    from chain_watermark import Packet,split_body
    blocks=split_body(text,tok,block_tokens)
    frames=[];delayed=None;doc=f'{rng.getrandbits(128):032x}'
    for index,body in enumerate(blocks):
        context=dict(protocol=profile.data['protocol'],profile_id=profile.profile_id,subject_id=profile.data['subject_id'],
            document_id=doc,body_token_count=len(tok.encode(body,add_special_tokens=False)),completion_kind='imported_text',
            chain=dict(index=index,count=len(blocks)))
        frames.append(dict(kind='data',body=body,auth=delayed))
        delayed=dict(context=context,word=f'{rng.getrandbits(profile.codec.codeword_bits):0{profile.codec.codeword_bits}b}')
    frames.append(dict(kind='end',body='',auth=delayed))
    return Packet(frames)


def measured(report,expected=None):
    blocks=report.get('blocks',[])
    attempted=sum(r['signature_stage']['checks'] for r in blocks)
    valid_count=sum(r['signature_stage']['verified'] for r in blocks)
    correct=[]
    for index,reference in enumerate(expected or []):
        block=next((b for b in blocks if b['block_index']==index),{})
        attempts=block.get('prc_receiver',{}).get('bch_attempts',[])
        correct.append(any(a.get('post_ecc_signature_hex')==reference['signature_hex'] and
            a.get('post_ecc_digest_bits')==reference['digest'] for a in attempts))
    return dict(accepted=bool(report['accepted']),rejected=not report['accepted'],
        payload_exact=all(correct) and len(blocks)==len(expected) if expected else None,
        signature_valid=valid_count==len(expected) and len(blocks)==len(expected) if expected else None,
        subject_mapped=bool(report.get('subject_mapping',{}).get('verified')),
        payload_decoder_returned=any(a.get('bch_returned_payload') for b in blocks for a in b.get('prc_receiver',{}).get('bch_attempts',[])),
        signature_attempted=attempted,pure_signature_rejected=(valid_count==0) if attempted else None,
        signature_valid_count=valid_count,signatures_recovered=report.get('signatures_recovered',0),
        blocks_verified=report.get('blocks_verified',0),blocks_examined=len(blocks),
        terminal_processed_successfully=report.get('terminal_received',False),
        status=report.get('status'),failure_reason=report.get('error'),
        block_signature_results=[dict(block_index=b['block_index'],block_authenticated=b['accepted'],
            signature_verified=b['signature_stage']['verified'],signature_recovery=b.get('signature_recovery'),
            failure_stage=b.get('prc_receiver',{}).get('failure_stage'),
            bch_corrected_bits=b.get('prc_receiver',{}).get('BCH_corrected_bits')) for b in blocks])


def run(args,profile,private,tok):
    from chain_watermark import Packet,seal_body,verify_bytes
    from hidden_tail import create_profile,signature_message
    from full_test import find_small_edit
    from benchmark_report import report as render_report
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    selected={'clean','within','attacks','negatives','wrongkey','lengths'} if args.module=='all' else {args.module}
    root=Path(args.output);root.mkdir(parents=True,exist_ok=True)
    data=Path(args.data)
    corpora={name:records(data/f'{name}.jsonl') for name in ('positive','unmarked','c4','human')}
    # Select before measurement; never select based on clean verification success.
    for name in corpora: corpora[name]=corpora[name][:args.n]
    p=corpora['positive']
    if not p: raise ValueError('generate positive corpus before run')
    hashes={name:[r['sha256'] for r in values] for name,values in corpora.items()}
    integrity=True;seen=set()
    for name,values in corpora.items():
        for row in values:
            if text_hash(row['text'])!=row['sha256'] or row['sha256'] in seen:
                raise ValueError('corpus duplicate, changed content, or cross-split overlap: '+row['id'])
            seen.add(row['sha256'])
            if name in ('positive','unmarked') and not real_natural_row(row):
                integrity=False
    model_scopes={row.get('scope') for name in ('positive','unmarked') for row in corpora[name]}
    api_model_ids=sorted({(str(row['generation'].get('model_requested') or 'unknown'),str(row['generation'].get('model_returned') or 'unknown'))
                         for name in ('positive','unmarked') for row in corpora[name]
                         if row.get('scope')=='actual_api_model'})
    if len(api_model_ids)>1: integrity=False
    measured_scope=('actual_api_model' if model_scopes=={'actual_api_model'} else
                    'actual_local_model' if model_scopes=={'actual_local_model'} else 'mixed_model_sources')
    config=dict(runtime=runtime_metadata(),tokenizer_fingerprint=profile.data['tokenizer_fingerprint'],scope='synthetic_fixture' if args.fixture else measured_scope,source_integrity=integrity,
        api_model_identifiers=[dict(requested=a,returned=b) for a,b in api_model_ids],
        selected_text_hashes=hashes,profile_id=profile.profile_id,n_requested=args.n,
        fixed_tokens=args.fixed_tokens,strict_length=args.strict_length,t1=profile.rpph.max_substitutions,t2=profile.codec.ecc.max_errors,
        outside_flips=profile.codec.ecc.max_errors+1,within_flips=args.within_flips,
        seed=args.seed,block_tokens=args.block_tokens,token_width=profile.data['token_width'],
        prc_bits_per_block=profile.codec.codeword_bits,length_grid=args.length_grid,length_samples=args.length_samples,
        evidence_first=args.evidence_first,attack_sampling=attack_plan(args.n),
        corpus_status={k:dict(n=len(v),scope=sorted({r.get('scope','unknown') for r in v})) for k,v in corpora.items()},
        alignment=dict(generation='Local EOS or API stop without custom stop; safety-limit and incomplete generations excluded before embedding',
            clean='original Unicode-boundary blocks, per-block tokenization, sequential DATA/END',
            robustness='same original full watermarked messages, pairwise equal token length and preserved frame boundaries; optional strict common total length subset',
            insertion_deletion_resynchronization='none; explicit frames and signed lengths; no sliding-window/oracle alignment',
            hamming_unit='fixed-width token-ID feature bits, not words, characters or token substitutions',
            error_region='BCH payload only; seed, framing and context unchanged',
            within_sampling='one measured legal same-token-count edit per source, 1..t1 bits; t2 exact BCH flips',
            source_mapping='single locally trusted subject profile; not multi-subject classification',
            source_selection='embedding successful and natural completion, never clean-verifier screened'))
    config_path=root/'run_config.json'
    existing=records(root/'records.jsonl')
    if config_path.exists():
        if not args.resume: raise ValueError('existing result directory: use --resume')
        previous=json.loads(config_path.read_text(encoding='utf-8-sig'))
        if 'attack_sampling' not in previous:
            if any(row['group'] in ATTACK_GROUPS for row in existing):
                raise ValueError('legacy per-family attack results: use a new --output directory for mixed-total attacks; reuse the original --data corpus, no model regeneration needed')
            # Existing clean/within/negative results may safely acquire the new attack plan.
            previous['attack_sampling']=config['attack_sampling']
        for key,value in config.items():
            if key in ('selected_text_hashes','corpus_status'): continue
            if previous.get(key)!=value: raise ValueError('run configuration changed: '+key)
        for corpus,old_hashes in previous['selected_text_hashes'].items():
            if old_hashes and hashes[corpus]!=old_hashes:
                raise ValueError('previously measured corpus changed: '+corpus)
        # A previously absent negative corpus may be added for an independent module.
        dump(config_path,config)
    else: dump(config_path,config)
    done={r['record_id'] for r in existing}
    counts={}
    for row in existing: counts[row['group']]=counts.get(row['group'],0)+1
    wrong_path=root/'wrong_key_public_profile.json'
    if wrong_path.exists():
        from hidden_tail import Profile
        wrong=Profile.load(json.loads(wrong_path.read_text(encoding='utf-8-sig')))
    else:
        wrong,_=create_profile(tok,vocab_size=profile.data['vocab_size'],subject_id='wrong_authority',model_id=profile.data['model_id'])
        dump(wrong_path,wrong.data)
    rng=lambda identity: random.Random(int(hashlib.sha256(f'{args.seed}:{identity}'.encode()).hexdigest(),16))
    evidence_count=dict(counts)

    def emit(group,identity,wire=None,expected=None,meta=None,verify_profile=None,extra=None):
        bucket=('lengths' if group.startswith('length:') else 'clean' if group=='clean' else 'within' if group=='within' else 'attacks' if group in ('random_signature','codeword_destroy','far_forgery') else 'wrongkey' if group.startswith('wrong_key') else 'negatives')
        if bucket not in selected: return
        key=group+'|'+identity
        if key in done: return
        entry=dict(record_id=key,group=group,sample_id=identity,eligible=True)
        entry.update(meta or {})
        report=None; start=time.perf_counter()
        if entry.get('eligible') is False:
            append(root/'records.jsonl',entry);done.add(key);return
        try:
            if extra is not None: entry.update(extra)
            else:
                report=verify_bytes(wire,verify_profile or profile,tok)
                entry.update(measured(report,expected))
        except Exception as exc:
            entry.update(execution_error=type(exc).__name__+': '+str(exc),accepted=False,rejected=False,
                         payload_exact=False if expected else None,signature_valid=False if expected else None,subject_mapped=False)
        entry['receiver_seconds']=time.perf_counter()-start
        expected_positive=group in ('clean','within','model_signed_control','c4_signed_control','human_signed_control') or group.endswith(':signed')
        unexpected=bool(entry.get('execution_error')) or (entry.get('accepted') is not expected_positive and group!='codeword_destroy')
        evidence_count[group]=evidence_count.get(group,0)+1
        if report is not None and (evidence_count[group]<=args.evidence_first or unexpected):
            dest=root/'evidence'/group.replace(':','_')/identity
            dest.mkdir(parents=True,exist_ok=True)
            (dest/'received.prcmsg').write_bytes(wire)
            dump(dest/'detection.json',report)
            dump(dest/'original_signatures.json',expected)
            dump(dest/'metrics.json',entry)
            # Per-block before/after signature bytes, including failed BCH attempts.
            for block in report.get('blocks',[]):
                folder=dest/f"block_{block['block_index']:03d}";folder.mkdir(exist_ok=True)
                for a in block.get('prc_receiver',{}).get('bch_attempts',[]):
                    label=f"attempt_{a['attempt_id']:02d}"
                    (folder/f'{label}_pre_ecc_UNVERIFIED.sig').write_bytes(bytes.fromhex(a['pre_ecc_signature_hex']))
                    (folder/f'{label}_input_bch.bits.txt').write_text(a['input_bch_word_bits'],encoding='ascii')
                    if a['post_ecc_signature_hex']:
                        (folder/f'{label}_post_ecc_candidate.sig').write_bytes(bytes.fromhex(a['post_ecc_signature_hex']))
                value=block.get('signature_recovery',{}).get('signature_hex')
                if value: (folder/'post_ecc_VERIFIED.sig').write_bytes(bytes.fromhex(value))
        append(root/'records.jsonl',entry);done.add(key)
        counts[group]=counts.get(group,0)+1
        if len(done)%args.report_every==0:
            render_report(root);print(json.dumps(dict(records=len(done),groups=counts),ensure_ascii=False),flush=True)

    for index,row in enumerate(p if selected & {'clean','within','attacks','wrongkey'} else []):
        if row.get('profile_id')!=profile.profile_id: raise ValueError('positive corpus profile mismatch')
        identity=row['id'];full=Packet.from_bytes((data/row['wire_path']).read_bytes())
        cache=root/'gold_signatures'/f'{identity}.json';cache.parent.mkdir(exist_ok=True)
        if row.get('gold'): expected=row['gold']
        elif cache.exists(): expected=json.loads(cache.read_text(encoding='utf-8-sig'))
        elif private is not None: expected=gold(full,profile,private,tok)
        else: raise ValueError('missing sender gold; use new benchmark generate or pre-existing gold cache')
        if not cache.exists(): dump(cache,expected)
        if row.get('wire_sha256') and file_hash(data/row['wire_path'])!=row['wire_sha256']:
            raise ValueError('original watermarked message changed: '+identity)
        emit('clean',identity,full.to_bytes(),expected,dict(natural_eos=row['generation'].get('natural_eos',False),
             api_natural_stop=row['generation'].get('api_natural_stop',False),
             natural_completion=natural_completion(row['generation']),full_completion=True))
        if 'wrongkey' in selected:
            emit('wrong_key_profile',identity,full.to_bytes(),expected,verify_profile=wrong)
            wrong_pub=Ed25519PublicKey.from_public_bytes(bytes.fromhex(wrong.data['ed25519_public_key']))
            verified=0
            for block,reference_value in zip(full.frames[1:],expected):
                try:
                    wrong_pub.verify(bytes.fromhex(reference_value['signature_hex']),signature_message(block['auth']['context'],reference_value['digest']))
                    verified+=1
                except InvalidSignature: pass
            emit('wrong_key_crypto',identity,extra=dict(accepted=verified==len(expected),rejected=verified!=len(expected),
                signature_attempted=len(expected),pure_signature_rejected=verified==0,signature_valid_count=verified,
                component_only=True,correct_key_paired_control='clean'))
        if not selected & {'within','attacks'}: continue
        body=full.frames[0]['body'];packet=full;g=expected
        target_length=len(tok.encode(body,add_special_tokens=False))
        context=packet.frames[1]['auth']['context']
        changed,change=find_small_edit(body,tok,profile.rpph.max_substitutions) if 'within' in selected else (None,{'reason':'module_not_selected'})
        positions=[i for i,source in enumerate(profile.codec.permutation) if source>=profile.codec.seed_prc.codeword_bits]
        if args.strict_length and sum(len(tok.encode(f['body'],add_special_tokens=False)) for f in full.frames[:-1])!=args.fixed_tokens:
            changed=None;change={'reason':'not_in_global_strict_length_subset'}
        if changed is None:
            emit('within',identity,meta=dict(eligible=False,ineligible_reason=change['reason']))
        else:
            frames=copy.deepcopy(packet.frames);frames[0]['body']=changed;word=list(frames[1]['auth']['word'])
            for pos in rng('within:'+identity).sample(positions,args.within_flips): word[pos]='1' if word[pos]=='0' else '0'
            frames[1]['auth']['word']=''.join(word)
            assert sum(a!=b for a,b in zip(packet.frames[1]['auth']['word'],frames[1]['auth']['word']))==args.within_flips
            observed_distance=distance(body,changed,tok)
            assert len(tok.encode(changed,add_special_tokens=False))==target_length and 0<observed_distance<=profile.rpph.max_substitutions
            assert args.within_flips<=profile.codec.ecc.max_errors
            emit('within',identity,Packet(frames).to_bytes(),g,dict(feature_bit_hamming=observed_distance,
                extracted_codeword_errors=args.within_flips,candidate_tokens=target_length,reference_tokens=target_length,
                global_common_length=args.strict_length,full_original_report_reused=True,fixed_length_sample=True,source_document=identity,**change))
        if 'attacks' not in selected: continue
        # Assign BEFORE receiver measurement, exactly one family per original source.
        attack_group=ATTACK_GROUPS[index%len(ATTACK_GROUPS)]
        # Random signature replaced before valid ECC encoding; distinct from channel corruption.
        if attack_group=='random_signature':
            frames=copy.deepcopy(packet.frames)
            signature=f"{rng('random-signature:'+identity).getrandbits(512):0512b}"
            frames[1]['auth']['word']=profile.codec.encode(g[0]['digest']+signature)
            emit('random_signature',identity,Packet(frames).to_bytes(),g,dict(attack='random 512-bit signature, valid new ECC encoding'))
        # Exactly ONE outside-radius setting, t2+1, targeting signature systematic coordinates.
        elif attack_group=='codeword_destroy':
            frames=copy.deepcopy(packet.frames);word=list(frames[1]['auth']['word'])
            offset=profile.codec.seed_prc.codeword_bits+profile.rpph.hash_bits
            signature_positions=[i for i,source in enumerate(profile.codec.permutation) if offset<=source<offset+512]
            for pos in rng('destroy:'+identity).sample(signature_positions,profile.codec.ecc.max_errors+1): word[pos]='1' if word[pos]=='0' else '0'
            frames[1]['auth']['word']=''.join(word)
            emit('codeword_destroy',identity,Packet(frames).to_bytes(),g,dict(extracted_codeword_errors=profile.codec.ecc.max_errors+1,attack='single outside-radius value, signature coordinates'))
        # Preserve original valid signature; replace body by equal-length independent source.
        else:
            other=None
            for offset in range(1,min(len(p),32)):
                candidate=exact_prefix(p[(index+offset)%len(p)]['text'],tok,target_length)
                if candidate is not None and distance(body,candidate,tok)>profile.rpph.max_substitutions:
                    other=candidate;break
            if other is None:
                emit('far_forgery',identity,meta=dict(eligible=False,ineligible_reason='no equal-length far reference among next 31 sources'))
            else:
                frames=copy.deepcopy(packet.frames);frames[0]['body']=other
                emit('far_forgery',identity,Packet(frames).to_bytes(),g,dict(feature_bit_hamming=distance(body,other,tok),
                    candidate_tokens=target_length,reference_tokens=target_length,original_signature_retained=True))

    # Unwatermarked sources: raw text and format-matched random authentication tails are separate groups.
    for corpus,rows in ((('unmarked_model',corpora['unmarked']),('c4',corpora['c4']),('human',corpora['human'])) if 'negatives' in selected else []):
        for row in rows:
            identity=row['id'];text=row['text'];wire=text.encode('utf-8')
            emit(corpus+'_raw',identity,wire,meta=dict(source_kind=corpus,raw_container_presence_test=True))
            framed=unsigned_container(text,profile,tok,rng('negative:'+identity),args.block_tokens)
            emit(corpus+'_framed',identity,framed.to_bytes(),meta=dict(source_kind=corpus,format_matched_random_tail=True))
            signed,_=seal_body(text,profile,private,tok,completion_kind='imported_text',block_tokens=args.block_tokens)
            group='model_signed_control' if corpus=='unmarked_model' else corpus+'_signed_control'
            emit(group,identity,signed.to_bytes(),gold(signed,profile,private,tok),dict(paired_to=corpus+'_raw',authorized_reseal=True))

    # Paired length curves: signed positives, raw negatives, random-tail negatives, wrong authority.
    for corpus,rows in ((('model',p),('unmarked_model',corpora['unmarked']),('c4',corpora['c4']),('human',corpora['human'])) if 'lengths' in selected else []):
        for length in args.length_grid:
            used=0
            for row in rows:
                if used>=args.length_samples: break
                body=exact_prefix(row['text'],tok,length)
                if body is None: continue
                used+=1;identity=row['id']
                packet,_=seal_body(body,profile,private,tok,completion_kind='imported_text',block_tokens=length)
                expected=gold(packet,profile,private,tok)
                prefix=f'length:{corpus}:{length}'
                emit(prefix+':signed',identity,packet.to_bytes(),expected,dict(length_tokens=length,authorized_reseal=True))
                emit(prefix+':raw',identity,body.encode('utf-8'),meta=dict(length_tokens=length))
                framed=unsigned_container(body,profile,tok,rng(prefix+identity),length)
                emit(prefix+':framed',identity,framed.to_bytes(),meta=dict(length_tokens=length))
                emit(prefix+':wrongkey',identity,packet.to_bytes(),expected,dict(length_tokens=length),verify_profile=wrong)
    result=render_report(root)
    print(json.dumps(dict(output=str(root),scope=result['scope'],counts=result['counts']),ensure_ascii=False))
    return result

