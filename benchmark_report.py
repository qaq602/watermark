"""Conditional empirical rates, Wilson intervals, and offline HTML reporting."""
import csv
import html
import json
import math
from collections import defaultdict
from pathlib import Path

ATTACK_GROUPS=('random_signature','codeword_destroy','far_forgery')


def attack_plan(total):
    if total<1: raise ValueError('attack total must be positive')
    return dict(version='mixed_total_v1',total_requested=total,
        allocation={group:total//3+int(index<total%3) for index,group in enumerate(ATTACK_GROUPS)},
        assignment='source index modulo 3; one attack per original positive document; assigned before verification')


def wilson(k, n):
    if n == 0:
        return None
    z=1.959963984540054
    p=k/n; d=1+z*z/n
    center=(p+z*z/(2*n))/d
    half=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return [max(0.,center-half),min(1.,center+half)]


def rate(rows, field):
    usable=[r for r in rows if r.get('eligible',True) and not r.get('execution_error') and r.get(field) is not None]
    n=len(usable); k=sum(bool(r[field]) for r in usable)
    return dict(n=n,k=k,rate=k/n if n else None,ci95_wilson=wilson(k,n))


SPECS=[
    ('I','clean','payload_exact','载荷精确解码','>=',.99,10000),
    ('I','clean','signature_valid','全部分块签名验证','>=',.99,10000),
    ('I','clean','subject_mapped','可信主体映射','>=',.99,10000),
    ('I','clean','accepted','整段链式认证','>=',.99,10000),
    ('II','within','payload_exact','定长受扰载荷恢复','>=',.90,10000),
    ('II','within','accepted','定长受扰水印认证','>=',.90,10000),
    ('III','unmarked_model_raw','accepted','未加水印模型正文 FAR','<=',.001,10000),
    ('III','unmarked_model_framed','accepted','模型正文+随机尾部 FAR（补充）','<=',.001,10000),
    ('IV','attack_total','rejected','三类合计：完整签名水印认证拒绝','>=',.999,10000),
    ('IV','attack_total','pure_signature_rejected','三类合计：字面验签拒绝（到达验签者）','>=',.999,1),
    ('IV','random_signature','rejected','随机签名替换：完整认证拒绝（分类明细）','measure',None,1),
    ('IV','codeword_destroy','rejected','超过半径一个值：完整认证拒绝（分类明细）','measure',None,1),
    ('IV','far_forgery','rejected','等长远距离正文伪造：完整认证拒绝（分类明细）','measure',None,1),
    ('IV','random_signature','pure_signature_rejected','字面验签拒绝：随机签名（条件明细）','measure',None,1),
    ('IV','codeword_destroy','pure_signature_rejected','字面验签拒绝：码字破坏（条件明细）','measure',None,1),
    ('IV','far_forgery','pure_signature_rejected','字面验签拒绝：远距正文（条件明细）','measure',None,1),
    ('V','clean','rejected','正确密钥完整水印文本 FRR','measure',None,10000),
    ('V','c4_raw','accepted','C4网页代理正文 FAR','measure',None,10000),
    ('V','c4_framed','accepted','C4网页代理+随机尾部 FAR','measure',None,10000),
    ('V','human_raw','accepted','已审计人类正文 FAR','measure',None,10000),
    ('V','human_framed','accepted','已审计人类正文+随机尾部 FAR','measure',None,10000),
    ('V','model_signed_control','rejected','模型语料授权签封对照 FRR','measure',None,10000),
    ('V','c4_signed_control','rejected','C4授权签封对照 FRR','measure',None,10000),
    ('V','human_signed_control','rejected','人类语料授权签封对照 FRR','measure',None,10000),
    ('V','wrong_key_profile','accepted','错误可信profile FAR','measure',None,10000),
    ('V','wrong_key_crypto','accepted','错误公钥组件 FAR','measure',None,10000),
]


def report(output):
    root=Path(output)
    config=json.loads((root/'run_config.json').read_text(encoding='utf-8-sig'))
    rows=[]
    if (root/'records.jsonl').exists():
        with (root/'records.jsonl').open(encoding='utf-8') as f:
            rows=[json.loads(line) for line in f if line.strip()]
    groups=defaultdict(list)
    for row in rows: groups[row['group']].append(row)
    # Virtual aggregate only: never append aggregate rows to records.jsonl or double-count samples.
    attack_rows=[row for group in ATTACK_GROUPS for row in groups[group]]
    pooled=dict(rejected=rate(attack_rows,'rejected'),pure_signature_rejected=rate(attack_rows,'pure_signature_rejected'))
    plan=config.get('attack_sampling')
    layout_valid=bool(plan and plan.get('version')=='mixed_total_v1' and
        len({r['sample_id'] for r in attack_rows})==len(attack_rows) and
        all(len(groups[group])<=plan['allocation'][group] for group in ATTACK_GROUPS))
    attack_corpus_sufficient=pooled['rejected']['n']>=10000
    formal=config.get('scope') in ('actual_local_model','actual_api_model') and config.get('source_integrity',False)
    targets=[]
    for requirement,group,field,label,direction,threshold,minimum in SPECS:
        source=attack_rows if group=='attack_total' else groups[group]; result=rate(source,field)
        errors=sum(bool(r.get('execution_error')) for r in source)
        enough=result['n']>=minimum and (attack_corpus_sufficient if group=='attack_total' else True)
        point=(result['rate']>=threshold if direction=='>=' else result['rate']<=threshold) if threshold is not None and result['rate'] is not None else None
        ci=result['ci95_wilson']
        ci_pass=(ci[0]>=threshold if direction=='>=' else ci[1]<=threshold) if threshold is not None and ci else None
        status='NOT_RUN' if not source else 'LEGACY_OR_INVALID_ATTACK_LAYOUT' if group=='attack_total' and not layout_valid else 'INSUFFICIENT_N' if not enough else 'FIXTURE_ONLY' if not formal else 'EXECUTION_ERRORS' if errors else 'MEASURED' if threshold is None else 'PASS_EMPIRICAL' if point else 'FAIL_EMPIRICAL'
        targets.append(dict(requirement=requirement,group=group,metric=field,label=label,
            target=(direction+str(100*threshold)+'%') if threshold is not None else '测量',
            minimum_n=minimum,minimum_attack_corpus_n=10000 if group=='attack_total' else None,**result,execution_errors=errors,
            sample_size_sufficient=enough,empirical_target_met=point,
            ci_supports_target=ci_pass,status=status))
    signatures=[]
    for group in ('random_signature','codeword_destroy','far_forgery'):
        source=groups[group]
        reached=[r for r in source if r.get('signature_attempted') and not r.get('execution_error')]
        sig=rate(reached,'pure_signature_rejected')
        signatures.append(dict(group=group,all_samples=len(source),signature_stage_reached=len(reached),
            not_reached=len(source)-len(reached),**sig,
            note='条件验签拒绝率；未到验签阶段不计作Ed25519拒绝。远距正文可能保留有效原签名。'))
    lengths=[]
    for group,source in sorted(groups.items()):
        if not group.startswith('length:'): continue
        _,corpus,length,condition=group.split(':')
        stats=rate(source,'accepted')
        lengths.append(dict(corpus=corpus,tokens=int(length),condition=condition,**stats,
            visible_feature_bits=int(length)*config['token_width'],
            authentication_bits=config['prc_bits_per_block'],terminal_frames=1))
    minima=[]
    for corpus in sorted({r['corpus'] for r in lengths}):
        candidates=[r for r in lengths if r['corpus']==corpus and r['condition']=='signed' and r['n']>=config['length_samples']]
        empirical=[r['tokens'] for r in candidates if r['rate']>=.99]
        confident=[r['tokens'] for r in candidates if r['ci95_wilson'][0]>=.99]
        minima.append(dict(corpus=corpus,minimum_tested_length_99pct=min(empirical) if empirical else None,
            minimum_tested_length_ci_lower_99pct=min(confident) if confident else None,
            tested_grid=config['length_grid'],required_per_bin=config['length_samples'],
            note='仅针对本次已测试长度网格、完整签名尾部和END，非裸文本或普适最短长度。'))
    result=dict(scope=config['scope'],formal_qualification_eligible=formal,targets=targets,
        attack_summary=dict(plan=plan,total_rows=len(attack_rows),unique_source_documents=len({r['sample_id'] for r in attack_rows}),
            valid_samples=pooled['rejected']['n'],ineligible_samples=sum(not r.get('eligible',True) for r in attack_rows),
            execution_errors=sum(bool(r.get('execution_error')) for r in attack_rows),
            by_type={g:len(groups[g]) for g in ATTACK_GROUPS},layout_valid=layout_valid,
            minimum_total=10000,sample_size_sufficient=attack_corpus_sufficient,
            authentication_rejection=pooled['rejected'],literal_signature_rejection=pooled['pure_signature_rejected'],
            note='三类合计至少10000条有效攻击；每个原文只做一种攻击。总拒绝率为拒绝总数/有效攻击总数，不是三类百分比的算术平均。未到验签阶段不计入字面Ed25519拒绝分母。'),
        literal_signature_rejection=signatures,length_curves=lengths,minimum_lengths=minima,
        counts={k:len(v) for k,v in groups.items()},
        ineligible_reasons={k:sum(not r.get('eligible',True) for r in v) for k,v in groups.items()},
        alignment=config['alignment'],corpus_status=config.get('corpus_status'),
        confidence_note='95%双侧Wilson区间；固定密钥、所选prompt及复用原文造成依赖，区间仅作条件描述，非独立总体保证。',
        scope_note='认证容器中的PRC/BCH负载区纠错；不代表裸TXT可检测水印。C4不是逐条核实的人类语料。')
    from runtime_support import atomic_json
    atomic_json(root/'summary.json',result)
    fields=['requirement','group','metric','label','target','minimum_n','minimum_attack_corpus_n','n','k','rate','ci95_wilson','status','empirical_target_met','ci_supports_target','execution_errors']
    with (root/'targets_vs_results.csv').open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');writer.writeheader();writer.writerows(targets)
    def percent(v): return '待测' if v is None else f'{100*v:.4f}%'
    table=[];md=['# 测试目标与实测结果','',f"范围：{config['scope']}。真实模型是否具备资格：{formal}",'',
        '|目标|指标|目标值|实测分子/分母|实测率|95%区间|状态|','|---|---|---|---|---|---|---|']
    for r in targets:
        ci='—' if not r['ci95_wilson'] else ' ~ '.join(percent(v) for v in r['ci95_wilson'])
        md.append(f"|{r['requirement']}|{r['label']}|{r['target']}|{r['k']}/{r['n']}|{percent(r['rate'])}|{ci}|{r['status']}|")
        bar=0 if r['rate'] is None else 100*r['rate']
        table.append('<tr>'+''.join('<td>'+html.escape(str(v))+'</td>' for v in [r['requirement'],r['label'],r['target'],f"{r['k']}/{r['n']}",percent(r['rate']),ci,r['status']])+f'<td><progress max="100" value="{bar}"></progress></td></tr>')
    md+=['','## ④合计样本与分类分配','',json.dumps(result['attack_summary'],ensure_ascii=False,indent=2),
        '','## 单独的纯验签拒绝率','',*['- '+json.dumps(s,ensure_ascii=False) for s in signatures],
        '','## 最短可验证长度','',*['- '+json.dumps(m,ensure_ascii=False) for m in minima],
        '',result['confidence_note'],'',result['scope_note'],
        '', '负语料没有合法身份时FRR不适用；FRR来自同源文本的授权签封配对正对照。错误密钥应拒绝，不能把拒绝称为FRR。']
    (root/'report.md').write_text('\n'.join(md)+'\n',encoding='utf-8')
    document='''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>测试目标与实测结果</title>
<style>body{font:15px system-ui;max-width:1500px;margin:32px auto;padding:0 20px;color:#172033}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #d5dce5;padding:9px;text-align:left}th{background:#ecf1fa}tr:nth-child(even){background:#f7f9fc}progress{width:100px}pre{white-space:pre-wrap;background:#f3f5f8;padding:16px}input{padding:8px;width:420px;margin-bottom:12px}</style>
<h1>测试目标与实测结果</h1>'''+f'<p>范围：{html.escape(config["scope"])}。每项同时显示目标、实际分母、观测结果和状态；样本不足不能达标。</p>'+'''
<input id="search" placeholder="筛选目标、组别或状态"><table id="results"><thead><tr><th>目标</th><th>指标</th><th>目标值</th><th>分子/分母</th><th>实测率</th><th>95%区间</th><th>状态</th><th>比例</th></tr></thead><tbody>'''+''.join(table)+'''</tbody></table><h2>④三类合计样本与分类分配</h2><pre>'''+html.escape(json.dumps(result['attack_summary'],ensure_ascii=False,indent=2))+'''</pre><h2>纯验签拒绝与整段拒绝分别计量</h2><pre>'''+html.escape(json.dumps(signatures,ensure_ascii=False,indent=2))+'''</pre><h2>长度网格与最短可验证长度</h2><pre>'''+html.escape(json.dumps(dict(curves=lengths,minima=minima),ensure_ascii=False,indent=2))+'''</pre><p>'''+html.escape(result['confidence_note']+' '+result['scope_note'])+'''</p><script>document.getElementById('search').oninput=function(){for(const row of document.querySelectorAll('#results tbody tr'))row.hidden=!row.textContent.toLowerCase().includes(this.value.toLowerCase())};</script></html>'''
    (root/'report.html').write_text(document,encoding='utf-8')
    return result

