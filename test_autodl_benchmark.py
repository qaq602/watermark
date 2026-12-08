"""Offline checks for timing boundaries, partial results and archive completeness."""
import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest
import zipfile
import subprocess
import sys
from unittest import mock
from argparse import Namespace

import autodl_benchmark as bench


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'run'
        (self.root / 'inputs').mkdir(parents=True)
        self.prompts = [dict(id=f'input_{i}', prompt=f'离线问题{i}') for i in range(5)]
        self.input_file = self.root / 'inputs' / 'part1_5.jsonl'
        self.input_file.write_text(''.join(json.dumps(p, ensure_ascii=False) + '\n' for p in self.prompts), encoding='utf-8')
        self.meta = dict(schema=bench.SCHEMA, status='finished_with_sample_errors', reports_ready=True,
            parts=[dict(name='part1_5', input_file='inputs/part1_5.jsonl',
                        input_sha256=hashlib.sha256(self.input_file.read_bytes()).hexdigest(),
                        expected=5, source_file='offline.jsonl', process_wall_seconds=9)],
            embedding_definition='seal + serialization', api_definition='API wall',
            digest_definition='feature + RPPH', signature_definition='message + Ed25519', prc_definition='BCH + SeedPRC')
        bench.save_json(self.root / 'benchmark_metadata.json', self.meta)
        for i, seal, natural in [(0, .1, True), (1, .3, False)]:
            folder = self.root / 'part1_5' / 'samples' / f'case_{i:05d}'
            folder.mkdir(parents=True)
            (folder / 'visible.txt').write_bytes(f'正文{i}'.encode())
            (folder / 'message.prcmsg').write_bytes(b'offline-fixture-' + bytes([i]))
            value = dict(complete=True, container_authenticated=True, natural_completion_eligible=natural,
                errors=[], generation=dict(backend='deepseek', generation_seconds=2, completion_kind='api_stop' if natural else 'api_length',
                                           api_finish_reason='stop' if natural else 'length', provider_usage={'completion_tokens': 8}),
                independent_receiver_seconds=.04, entry_wall_seconds_before_final_result_write=2.5,
                stages=dict(sender_seal_seconds=seal, sender_timing_schema=bench.SCHEMA,
                    serialization_seconds=.02, message_write_seconds=.003, block_count=2, body_token_count=30,
                    blocks=[dict(digest_seconds=.01, signature_seconds=.002, prc_encode_seconds=.02),
                            dict(digest_seconds=.01, signature_seconds=.002, prc_encode_seconds=.02)]))
            bench.save_json(folder / 'result.json', value)
        failed = self.root / 'part1_5' / 'samples' / 'case_00002'
        failed.mkdir()
        bench.save_json(failed / 'result.json', dict(complete=False, errors=[{'type': 'OfflineAPIError'}]))
        partial = self.root / 'part1_5' / 'samples' / 'case_00003'
        partial.mkdir()
        bench.save_json(partial / 'request.json', {'prompt': '离线问题3'})

    def test_failed_truncated_and_unattempted_records_are_retained(self):
        summary = bench.report(self.root)
        self.assertEqual((summary['expected'], summary['attempted'], summary['complete'], summary['natural_authenticated']), (5, 4, 2, 1))
        outputs = [json.loads(line) for line in (self.root / 'generated_outputs.jsonl').read_text().splitlines()]
        self.assertEqual(len(outputs), 5)
        self.assertEqual(outputs[1]['body'], '正文1')
        self.assertEqual(outputs[1]['generation']['completion_kind'], 'api_length')
        self.assertEqual(outputs[4]['status'], 'not_attempted')
        self.assertIsNone(outputs[4]['body'])
        self.assertEqual(outputs[2]['errors'][0]['type'], 'OfflineAPIError')
        metrics = summary['groups']['all_complete']['metrics']
        self.assertAlmostEqual(metrics['watermark_embed_seconds']['mean'], .22)
        self.assertAlmostEqual(metrics['feature_and_rpph_seconds']['mean'], .02)
        self.assertEqual(summary['groups']['excluding_first_complete_per_part']['records'], 1)
        self.assertAlmostEqual(summary['observed_pipeline_documents_per_second'], 2/9)

    def test_missing_full_timer_is_not_replaced_with_core_component_sum(self):
        for i in range(2):
            p = self.root / 'part1_5' / 'samples' / f'case_{i:05d}' / 'result.json'
            value = bench.read_json(p)
            value['stages'].pop('sender_seal_seconds')
            bench.save_json(p, value)
        summary = bench.report(self.root)
        self.assertEqual(summary['complete'], 2)
        self.assertEqual(summary['timing_coverage_complete'], 0)
        self.assertIsNone(summary['groups']['all_complete']['metrics']['watermark_embed_seconds']['mean'])

    def test_archive_retains_sample_bytes_and_excludes_sibling_files(self):
        bench.report(self.root)
        (self.root.parent / 'private-outside-run.json').write_text('offline-private-fixture')
        target = bench.archive(self.root)
        with zipfile.ZipFile(target) as z:
            self.assertIsNone(z.testzip())
            for path in self.root.rglob('*'):
                if path.is_file():
                    self.assertEqual(z.read(self.root.name + '/' + str(path.relative_to(self.root))), path.read_bytes())
            self.assertFalse(any('private-outside-run' in n for n in z.namelist()))
        with self.assertRaises(ValueError):
            bench.archive(self.root)

    def test_changed_input_snapshot_is_rejected(self):
        self.input_file.write_text('{}\n')
        with self.assertRaisesRegex(ValueError, 'snapshot changed'):
            bench.report(self.root)

    def test_quantiles_and_missing_data(self):
        actual = bench.stats([None, False, float('nan'), 1, 2, 3])
        self.assertEqual(actual['n'], 3)
        self.assertAlmostEqual(actual['p95'], 2.9)
        self.assertIsNone(bench.stats([])['mean'])


class RealContainerTimingTests(unittest.TestCase):
    def test_measured_sealing_preserves_actual_crypto_and_saved_artifacts(self):
        import experiment
        from hidden_tail import FixtureTokenizer, create_profile
        tok = FixtureTokenizer()
        profile, private = create_profile(tok, vocab_size=151936, subject_id='offline-autodl-timer-test',
                                          model_id='synthetic-byte-fixture-NOT-QWEN')
        original = bench.install_sender_timer(experiment)
        self.addCleanup(setattr, experiment, 'seal_body', original)
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            body = '只用于离线验证。'
            generation = dict(backend='offline_fixture', completion_kind='synthetic_fixture', natural_eos=False)
            result = experiment.seal_and_record(folder, body, profile, private, tok, generation, time.perf_counter(), 64)
            self.assertTrue(result['container_authenticated'])
            self.assertFalse(result['natural_completion_eligible'])
            self.assertEqual((folder / 'visible.txt').read_bytes(), body.encode())
            self.assertEqual((folder / 'receiver/recovered.txt').read_bytes(), body.encode())
            stages = result['stages']
            self.assertEqual(stages['sender_timing_schema'], bench.SCHEMA)
            nested = sum(b[k] for b in stages['blocks'] for k in ('digest_seconds', 'signature_seconds', 'prc_encode_seconds'))
            self.assertGreaterEqual(stages['sender_seal_seconds'], nested)
            self.assertGreater(stages['serialization_seconds'], 0)

    def test_batch_worker_saves_generation_body_watermark_and_receiver(self):
        import experiment
        from hidden_tail import FixtureTokenizer, create_profile
        from cryptography.hazmat.primitives import serialization
        tok = FixtureTokenizer()
        profile, private = create_profile(tok, vocab_size=151936, subject_id='offline-worker-test',
                                          model_id='synthetic-byte-fixture-NOT-QWEN')
        class OfflineGenerator:
            tokenizer = tok
            def generate(self, prompt, **kwargs):
                return '这是离线测试正文。', dict(backend='offline_fixture', completion_kind='synthetic_fixture',
                    natural_eos=False, generation_seconds=.01, test_fixture=True)
        original = experiment.seal_body
        self.addCleanup(setattr, experiment, 'seal_body', original)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            keys = root / 'keys'
            keys.mkdir()
            bench.save_json(keys / 'trusted_profile.json', profile.data)
            bench.save_json(keys / 'signer_private.json', dict(protocol=profile.data['protocol'], profile_id=profile.profile_id,
                ed25519_private_key=private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                        serialization.NoEncryption()).hex()))
            prompts = root / 'prompts.jsonl'
            prompts.write_text(json.dumps({'id': 'offline_1', 'prompt': '离线问题'}) + '\n')
            args = Namespace(tokenizer_path=str(root), key_dir=str(keys), api_config=str(root/'unused.json'),
                             prompts=str(prompts), output=str(root/'output'), max_new_tokens=128, block_tokens=64, seed=1)
            with mock.patch.object(experiment, 'preflight_generation'), \
                 mock.patch.object(experiment, 'make_generator', return_value=OfflineGenerator()), \
                 mock.patch.object(experiment, 'backend_config', return_value={'backend': 'offline_fixture'}):
                self.assertEqual(bench.worker(args), 0)
            folder = root / 'output/samples/case_00000'
            for name in ('request.json', 'generation.json', 'visible.txt', 'message.prcmsg', 'result.json', 'receiver/detection.json', 'receiver/recovered.txt'):
                self.assertTrue((folder/name).is_file(), name)
            result = bench.read_json(folder/'result.json')
            self.assertTrue(result['container_authenticated'])
            self.assertFalse(result['natural_completion_eligible'])
            self.assertIn('sender_seal_seconds', result['stages'])

    def test_two_part_controller_creates_all_reports_and_archive_offline(self):
        from hidden_tail import FixtureTokenizer, create_profile
        from cryptography.hazmat.primitives import serialization
        tok = FixtureTokenizer()
        profile, private = create_profile(tok, vocab_size=151936, subject_id='offline-controller-test',
                                          model_id='synthetic-byte-fixture-NOT-QWEN')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            keys = root / 'keys'
            keys.mkdir()
            bench.save_json(keys/'trusted_profile.json', profile.data)
            bench.save_json(keys/'signer_private.json', dict(protocol=profile.data['protocol'], profile_id=profile.profile_id,
                ed25519_private_key=private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                        serialization.NoEncryption()).hex()))
            config = root/'api.json'
            bench.save_json(config, {'api_key': 'offline-test-not-a-provider-key'})
            files = []
            for part, count in [(1, 2), (2, 1)]:
                path = root/f'input{part}.jsonl'
                path.write_text(''.join(json.dumps({'id': f'offline_{part}_{i}', 'prompt': '离线测试问题'})+'\n' for i in range(count)))
                files.append(str(path))
            fake_worker = root/'offline_worker.py'
            fake_worker.write_text(
                'import sys\n'
                f'sys.path.insert(0, {str(bench.ROOT)!r})\n'
                'import experiment, autodl_benchmark as b\n'
                'from hidden_tail import FixtureTokenizer\n'
                'class G:\n'
                ' tokenizer=FixtureTokenizer()\n'
                ' def generate(self,prompt,**kwargs):\n'
                '  return "离线测试正文。",dict(backend="offline_fixture",completion_kind="synthetic_fixture",natural_eos=False,generation_seconds=.01,test_fixture=True)\n'
                'experiment.make_generator=lambda args:G()\n'
                'raise SystemExit(b.main())\n', encoding='utf-8')
            real_popen = subprocess.Popen
            def offline_popen(command, **kwargs):
                command = list(command)
                if len(command) >= 3 and Path(command[2]).name == 'autodl_benchmark.py':
                    command[2] = str(fake_worker)
                return real_popen(command, **kwargs)
            args = bench.parser().parse_args(['run', '--tokenizer-path', str(root), '--key-dir', str(keys),
                '--api-config', str(config), '--prompts', *files, '--output', str(root/'output'), '--archive-on-finish'])
            with mock.patch.object(bench, 'check_deployment', return_value=(root, keys, config, profile.profile_id)), \
                 mock.patch.object(bench.subprocess, 'Popen', side_effect=offline_popen):
                self.assertEqual(bench.run(args), 0)
            summary = bench.read_json(root/'output/speed_summary.json')
            self.assertEqual((summary['expected'], summary['attempted'], summary['complete']), (3, 3, 3))
            self.assertEqual(summary['natural_authenticated'], 0)
            self.assertEqual(summary['groups']['excluding_first_complete_per_part']['records'], 1)
            self.assertTrue(bench.read_json(root/'output/benchmark_metadata.json')['reports_ready'])
            self.assertTrue((root/'output.zip').is_file())


if __name__ == '__main__':
    unittest.main()
