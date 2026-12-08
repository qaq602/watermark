import json
from pathlib import Path
import tempfile
import unittest
from benchmark_data import freeze
from benchmark_report import wilson,rate,report,attack_plan,ATTACK_GROUPS
from benchmark_suite import exact_prefix,distance,measured,gold
from hidden_tail import FixtureTokenizer,create_profile
from chain_watermark import seal_body,verify_bytes,Packet


class BenchmarkTests(unittest.TestCase):
    def test_zero_events_does_not_mean_zero_upper_confidence_bound(self):
        interval=wilson(0,10000)
        self.assertGreater(interval[1],0);self.assertLess(interval[1],.001)
        self.assertIsNone(wilson(0,0))

    def test_point_target_and_confidence_target_differ(self):
        self.assertLess(wilson(9900,10000)[0],.99)
        self.assertEqual(rate([dict(eligible=True,accepted=True)]*99+[dict(eligible=True,accepted=False)],'accepted')['rate'],.99)

    def test_unreached_signature_stage_is_not_crypto_rejection(self):
        result=rate([dict(pure_signature_rejected=None)]*10,'pure_signature_rejected')
        self.assertEqual(result['n'],0);self.assertIsNone(result['rate'])

    def test_resume_rejects_changed_configuration(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'config.json';freeze(path,dict(seed=1));freeze(path,dict(seed=1),resume=True)
            with self.assertRaises(ValueError): freeze(path,dict(seed=2),resume=True)

    def test_pairwise_length_and_unicode_prefix(self):
        tok=FixtureTokenizer()
        self.assertEqual(exact_prefix('ABC DEF',tok,3),'ABC');self.assertIsNone(exact_prefix('你好',tok,1))
        self.assertEqual(distance('ABC','BBC',tok),2);self.assertIsNone(distance('ABC','ABCD',tok))

    def test_prepared_prompts_are_unique_disjoint_and_at_least_10000(self):
        root=Path(__file__).parent/'benchmark_dataset'/'prepared'
        if not root.exists(): self.skipTest('run benchmark build first')
        sets=[]
        for kind in ('positive','unmarked'):
            rows=[json.loads(line) for line in (root/f'{kind}_prompts.jsonl').read_text().splitlines()]
            values={r['prompt'] for r in rows};self.assertGreaterEqual(len(rows),10000)
            self.assertEqual(len(rows),len(values));sets.append(values)
            self.assertTrue(all('30—50字' in r['prompt'] for r in rows))
        self.assertFalse(sets[0]&sets[1])

    def test_sender_gold_content_rejection_and_signature_rejection_are_distinct(self):
        import copy
        tok=FixtureTokenizer();profile,private=create_profile(tok,vocab_size=151936,subject_id='test',model_id='fixture')
        packet,metrics=seal_body('A useful signed fixture body.',profile,private,tok,completion_kind='synthetic_fixture')
        expected=gold(packet,profile,private,tok)
        self.assertEqual(expected[0]['signature_hex'],metrics['blocks'][0]['original_signature_hex'])
        frames=copy.deepcopy(packet.frames);frames[0]['body']+=' changed'
        result=measured(verify_bytes(Packet(frames).to_bytes(),profile,tok),expected)
        self.assertTrue(result['payload_exact']);self.assertTrue(result['signature_valid'])
        self.assertFalse(result['accepted']);self.assertFalse(result['pure_signature_rejected'])

    def test_report_never_labels_small_fixture_as_10000_sample_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            config=dict(scope='synthetic_fixture',source_integrity=False,length_samples=500,length_grid=[1,32],
                token_width=18,prc_bits_per_block=5586,alignment={},corpus_status={})
            (root/'run_config.json').write_text(json.dumps(config))
            rows=[dict(record_id=str(i),group='clean',eligible=True,payload_exact=True,signature_valid=True,
                subject_mapped=True,accepted=True) for i in range(8)]
            (root/'records.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
            result=report(root);self.assertFalse(result['formal_qualification_eligible'])
            clean=[r for r in result['targets'] if r['group']=='clean' and r['requirement']=='I']
            self.assertTrue(all(r['status']=='INSUFFICIENT_N' for r in clean))
            self.assertTrue(all(r['empirical_target_met'] for r in clean))
            self.assertTrue((root/'report.html').is_file())

    def test_mixed_10000_attack_total_and_rejection_boundary(self):
        """10,000 statistical fixtures, no claim of model inference or real attacks."""
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            config=dict(scope='actual_local_model',source_integrity=True,length_samples=100,length_grid=[1],
                token_width=18,prc_bits_per_block=5586,alignment={},corpus_status={},attack_sampling=attack_plan(10000))
            (root/'run_config.json').write_text(json.dumps(config))
            self.assertEqual(config['attack_sampling']['allocation'],
                dict(random_signature=3334,codeword_destroy=3333,far_forgery=3333))
            rows=[dict(record_id=f'{ATTACK_GROUPS[i%3]}|source_{i}',sample_id=f'source_{i}',
                group=ATTACK_GROUPS[i%3],eligible=True,accepted=i<10,rejected=i>=10,
                signature_attempted=0 if i%3==1 else 1,
                pure_signature_rejected=None if i%3==1 else i%3==0) for i in range(10000)]
            path=root/'records.jsonl'
            path.write_text(''.join(json.dumps(r)+'\n' for r in rows))
            result=report(root)
            aggregate=next(r for r in result['targets'] if r['group']=='attack_total' and r['metric']=='rejected')
            self.assertEqual((aggregate['n'],aggregate['k']),(10000,9990))
            self.assertEqual(aggregate['status'],'PASS_EMPIRICAL')
            self.assertFalse(aggregate['ci_supports_target'])
            self.assertEqual(result['attack_summary']['by_type'],config['attack_sampling']['allocation'])
            self.assertEqual(sum(result['counts'].values()),10000)
            self.assertEqual(len(path.read_text().splitlines()),10000)
            details=[r for r in result['targets'] if r['requirement']=='IV' and r['group'] in ATTACK_GROUPS]
            self.assertTrue(all(r['minimum_n']==1 and r['target']=='测量' for r in details))
            literal=next(r for r in result['targets'] if r['group']=='attack_total' and r['metric']=='pure_signature_rejected')
            self.assertEqual(literal['n'],6667)
            self.assertEqual(literal['status'],'FAIL_EMPIRICAL')
            # Eleven accepted attacks must fail the 99.9% point criterion.
            rows[10].update(accepted=True,rejected=False)
            path.write_text(''.join(json.dumps(r)+'\n' for r in rows))
            second=report(root)
            aggregate=next(r for r in second['targets'] if r['group']=='attack_total' and r['metric']=='rejected')
            self.assertEqual(aggregate['status'],'FAIL_EMPIRICAL')
            # Ineligible attempts cannot be used to fill the requested corpus.
            rows[10]['eligible']=False
            path.write_text(''.join(json.dumps(r)+'\n' for r in rows))
            third=report(root)
            aggregate=next(r for r in third['targets'] if r['group']=='attack_total' and r['metric']=='rejected')
            self.assertEqual(aggregate['n'],9999)
            self.assertEqual(aggregate['status'],'INSUFFICIENT_N')

    def test_legacy_attack_layout_is_not_relabelled_as_new_protocol(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            config=dict(scope='actual_local_model',source_integrity=True,length_samples=100,length_grid=[1],
                token_width=18,prc_bits_per_block=5586,alignment={},corpus_status={})
            (root/'run_config.json').write_text(json.dumps(config))
            rows=[dict(record_id=f'{g}|same_source',sample_id='same_source',group=g,eligible=True,rejected=True) for g in ATTACK_GROUPS]
            (root/'records.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
            result=report(root)
            aggregate=next(r for r in result['targets'] if r['group']=='attack_total' and r['metric']=='rejected')
            self.assertEqual(aggregate['status'],'LEGACY_OR_INVALID_ATTACK_LAYOUT')


if __name__=='__main__': unittest.main()

