"""Export a signed block's token-ID bits, edit them, and test RPPH recovery.

Only public trust material and local tokenizer files are read. No API call,
private key, re-signing, or authentication-payload re-encoding is used.
"""
from __future__ import annotations

import argparse
import copy
import csv
from datetime import datetime
import hashlib
import json
from pathlib import Path
import random
import re
import sys
import uuid

from chain_watermark import Packet, verify_bytes
from experiment import load_profile, read_message
from hidden_tail import FixtureTokenizer, strict_json
from runtime_support import ROOT, atomic_json, load_settings
from sis_rpph.bits import token_ids_to_bits, bits_to_token_ids, xor_bits


def read_bits(path):
    bits=''.join(Path(path).read_text(encoding='utf-8-sig').split())
    if not bits or set(bits)-{'0','1'}:
        raise ValueError('Bit files must contain only ASCII 0/1; whitespace is allowed')
    return bits


def trust(args, reference=None):
    reference=reference or {}
    fixture=bool(getattr(args,'fixture',False) or reference.get('fixture'))
    directory=getattr(args,'trust_dir',None) or reference.get('trust_dir')
    tokenizer=getattr(args,'tokenizer_path',None) or reference.get('tokenizer_path')
    if not directory or (not fixture and not tokenizer):
        settings=load_settings(ROOT/'local.settings.json')
        directory=directory or str(Path(settings['data_root'])/'keys')
        tokenizer=tokenizer or settings['model_path']
    profile=load_profile(directory)  # trusted_profile.json only; never signer_private.json
    if fixture:
        tok=FixtureTokenizer()
    else:
        from qwen_adapter import load_tokenizer
        tok=load_tokenizer(tokenizer)
    profile.check_tokenizer(tok)
    return profile,tok,dict(trust_dir=str(Path(directory).expanduser().resolve()),
        tokenizer_path=str(Path(tokenizer).expanduser().resolve()) if tokenizer else None,fixture=fixture)


def authenticated_reference(wire,profile,tok,index):
    report=verify_bytes(wire,profile,tok)
    if not report['accepted']:
        raise ValueError('Reference message is not fully authenticated: '+str(report.get('error')))
    packet=Packet.from_bytes(wire)
    if type(index) is not int or not 0<=index<len(packet.frames)-1:
        raise ValueError('block-index is outside the DATA block range; numbering starts at zero')
    body=packet.frames[index]['body']
    block=report['blocks'][index]
    if block['recovered_text']!=body or block.get('recovered_feature_bit_changes',0):
        raise ValueError('Use a clean reference block, before any body perturbation')
    payload=block['signature_recovery']
    if any(b.get('prc_receiver',{}).get('BCH_corrected_bits',0) for b in report['blocks']):
        raise ValueError('Use an original reference message without authentication-tail noise')
    ids=list(tok.encode(body,add_special_tokens=False))
    feature=profile.feature(ids)
    digest=payload['signed_digest_bits']
    if profile.rpph.hash(feature)!=digest:
        raise ValueError('Reference feature differs from its authenticated signed digest')
    return packet,body,ids,feature,digest


def export(args):
    folder=Path(args.output).expanduser().resolve()
    if folder.exists(): raise ValueError('Output directory exists; choose a new manual-test directory')
    profile,tok,location=trust(args)
    wire=read_message(args.input)
    packet,body,ids,feature,digest=authenticated_reference(wire,profile,tok,args.block_index)
    width=profile.data['token_width']
    bits=token_ids_to_bits(ids,token_width=width,vocab_size=profile.data['vocab_size'])
    folder.mkdir(parents=True,exist_ok=False)
    (folder/'reference.prcmsg').write_bytes(wire)
    (folder/'original.body.txt').write_bytes(body.encode('utf-8'))
    (folder/'original.bits.txt').write_text(bits+'\n',encoding='utf-8')
    (folder/'candidate.bits.txt').write_text(bits+'\n',encoding='utf-8')
    (folder/'original.feature.bits.txt').write_text(feature+'\n',encoding='utf-8')
    with (folder/'tokens.csv').open('w',encoding='utf-8-sig',newline='') as stream:
        writer=csv.writer(stream)
        writer.writerow(['token_index_0_based','token_id','binary','start_bit_inclusive','end_bit_inclusive'])
        for index,identifier in enumerate(ids):
            writer.writerow([index,identifier,f'{identifier:0{width}b}',index*width,(index+1)*width-1])
    reference=dict(**location,profile_id=profile.profile_id,document_id=packet.context['document_id'],
        block_index=args.block_index,body_token_count=len(ids),token_width=width,
        body_bits=len(bits),feature_bits=len(feature),rpph_radius=profile.rpph.max_substitutions,
        signed_digest_bits=digest,reference_sha256=hashlib.sha256(wire).hexdigest(),
        note='Edit candidate.bits.txt only; check re-authenticates the reference instead of trusting this digest field')
    atomic_json(folder/'reference.json',reference)
    return dict(output=str(folder),block_index=args.block_index,body_tokens=len(ids),body_bits=len(bits),
                feature_bits=len(feature),radius=profile.rpph.max_substitutions,
                edit_file=str(folder/'candidate.bits.txt'),api_called=False)


def flip(args):
    folder=Path(args.work_dir).expanduser().resolve()
    original=read_bits(folder/'original.bits.txt')
    if args.positions is not None:
        positions=args.positions
        if len(positions)!=len(set(positions)): raise ValueError('Do not repeat a bit position')
    else:
        if not 0<=args.count<=len(original): raise ValueError('count exceeds the editable body-bit range')
        positions=random.Random(args.seed).sample(range(len(original)),args.count)
    if any(not 0<=p<len(original) for p in positions): raise ValueError('Position outside body bits; numbering starts at zero')
    bits=list(original)
    for position in positions: bits[position]='1' if bits[position]=='0' else '0'
    (folder/'candidate.bits.txt').write_text(''.join(bits)+'\n',encoding='utf-8')
    return dict(candidate_file=str(folder/'candidate.bits.txt'),flipped_positions=sorted(positions),
                flipped_bits=len(positions),starts_from_original_each_time=True,api_called=False)


def decode_body(bits,width,vocab,tok):
    ids=bits_to_token_ids(bits,token_width=width,vocab_size=vocab)
    text=tok.decode(ids,skip_special_tokens=False,clean_up_tokenization_spaces=False)
    if not text or '\ufffd' in text or list(tok.encode(text,add_special_tokens=False))!=ids:
        raise ValueError('Candidate IDs cannot round-trip through text with the registered tokenizer')
    text.encode('utf-8')
    return text


def check(args):
    folder=Path(args.work_dir).expanduser().resolve()
    metadata=strict_json((folder/'reference.json').read_bytes())
    profile,tok,_=trust(args,metadata)
    wire=read_message(folder/'reference.prcmsg')
    if hashlib.sha256(wire).hexdigest()!=metadata['reference_sha256']:
        raise ValueError('Reference message changed; only edit candidate.bits.txt')
    if profile.profile_id!=metadata['profile_id']: raise ValueError('Trusted profile differs from export')
    packet,body,ids,original,digest=authenticated_reference(wire,profile,tok,metadata['block_index'])
    width=profile.data['token_width'];boundary=len(ids)*width
    if read_bits(folder/'original.bits.txt')!=original[:boundary]:
        raise ValueError('Original bit reference changed; only edit candidate.bits.txt')
    raw=read_bits(args.candidate or folder/'candidate.bits.txt')
    if len(raw)!=boundary:
        raise ValueError(f'Keep exactly {boundary} body bits; replacing bits is allowed, insertion/deletion is not')
    candidate=raw+'0'*(profile.rpph.block_bits-boundary)
    positions=[p for p,(a,b) in enumerate(zip(original,candidate)) if a!=b]
    candidate_hash=profile.rpph.hash(candidate)
    # This is the algorithm under test. It receives neither original bits nor flip positions.
    mask=profile.rpph.recover_difference(digest,candidate)
    restored=xor_bits(candidate,mask) if mask is not None else None
    exact=restored==original
    hash_match=restored is not None and profile.rpph.hash(restored)==digest
    first=profile.rpph.parse_hash(digest);second=profile.rpph.parse_hash(candidate_hash)
    result=dict(component_test_only=True,api_called=False,private_key_used=False,new_signature_created=False,
        reference_authenticated=True,reference_sha256=metadata['reference_sha256'],
        block_index=metadata['block_index'],token_width=width,body_tokens=len(ids),body_bits=boundary,
        feature_bits=profile.rpph.block_bits,rpph_radius=profile.rpph.max_substitutions,
        actual_flipped_bits=len(positions),flipped_positions=positions,
        within_radius=len(positions)<=profile.rpph.max_substitutions,
        candidate_digest_equals_reference=candidate_hash==digest,
        recovery_returned_mask=mask is not None,recovered_hash_matches_reference=hash_match,
        exact_feature_recovery=exact,
        grs_syndrome_delta=[(a-b)%profile.rpph.field_modulus for a,b in zip(first.syndrome,second.syndrome)],
        module_sis_delta=[(a-b)%profile.rpph.sis_modulus for a,b in zip(first.sis_digest,second.sis_digest)],
        status=('exactly_recovered' if exact else 'functional_failure_within_radius'
                if len(positions)<=profile.rpph.max_substitutions else 'outside_radius_observation'),
        candidate_text_usable=False,integrated_test_requested=args.write_message)
    text=None
    try:
        text=decode_body(raw,width,profile.data['vocab_size'],tok)
        result['candidate_text_usable']=True
    except (ValueError,UnicodeError,OverflowError,TypeError) as exc:
        result['candidate_text_reason']=str(exc)
    label=args.label or datetime.now().strftime('%Y%m%d_%H%M%S')+'_'+uuid.uuid4().hex[:6]
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',label): raise ValueError('Use letters, digits, underscores or hyphens in label')
    output=folder/'results'/label
    output.mkdir(parents=True,exist_ok=False)
    (output/'candidate.bits.txt').write_text(raw+'\n',encoding='utf-8')
    if restored is not None:
        (output/'recovered.bits.txt').write_text(restored[:boundary]+'\n',encoding='utf-8')
        (output/'recovery_mask.bits.txt').write_text(mask[:boundary]+'\n',encoding='utf-8')
        result['recovered_nonzero_padding']=any(b!='0' for b in restored[boundary:])
        result['recovered_signed_changes']=[dict(position=p,delta=int(restored[p])-int(candidate[p]))
                                            for p in range(len(candidate)) if restored[p]!=candidate[p]]
        if exact: (output/'recovered.body.txt').write_bytes(body.encode('utf-8'))
    if text is not None: (output/'candidate.body.txt').write_bytes(text.encode('utf-8'))
    if args.write_message:
        if text is None:
            result['integrated_test_status']='not_representable_as_canonical_text'
        else:
            frames=copy.deepcopy(packet.frames)
            frames[metadata['block_index']]['body']=text
            changed=Packet(frames).to_bytes()
            received=verify_bytes(changed,profile,tok)
            recovered=received.pop('recovered_text',None)
            (output/'candidate.prcmsg').write_bytes(changed)
            atomic_json(output/'receiver.json',received)
            if recovered is not None: (output/'receiver.recovered.txt').write_bytes(recovered.encode('utf-8'))
            result.update(component_test_only=False,integrated_test_status='executed',integrated_accepted=received['accepted'],
                auth_fields_unchanged=all(a['auth']==b['auth'] for a,b in zip(frames,packet.frames)),
                integrated_recovered_equals_original=recovered==packet.body)
    result['output']=str(output)
    atomic_json(output/'result.json',result)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('export');p.add_argument('--input',required=True)
    p.add_argument('--output',required=True);p.add_argument('--block-index',type=int,default=0)
    for name in ('flip','check'):
        p=sub.add_parser(name);p.add_argument('--work-dir',required=True)
        if name=='flip':
            group=p.add_mutually_exclusive_group(required=True)
            group.add_argument('--positions',type=int,nargs='+');group.add_argument('--count',type=int)
            p.add_argument('--seed',type=int,default=20261116)
        else:
            p.add_argument('--candidate');p.add_argument('--label');p.add_argument('--write-message',action='store_true')
    for name in ('export','check'):
        p=sub.choices[name]
        p.add_argument('--trust-dir');p.add_argument('--tokenizer-path')
        p.add_argument('--fixture',action='store_true',help='CPU byte fixture only, never actual model tokenization')
    args=parser.parse_args()
    result={'export':export,'flip':flip,'check':check}[args.command](args)
    print(json.dumps(result,ensure_ascii=False,indent=2))
    # Outside-radius rejection is an observation, not a failed experiment command.
    return 2 if result.get('status')=='functional_failure_within_radius' else 0


if __name__=='__main__':
    try: raise SystemExit(main())
    except (ValueError,OSError,KeyError,TypeError) as exc:
        print(type(exc).__name__+': '+str(exc),file=sys.stderr)
        raise SystemExit(2)
