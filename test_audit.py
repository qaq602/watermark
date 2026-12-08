"""Regression tests for deployment, malformed inputs, resume and excluded records."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from runtime_support import atomic_json, ensure_api_config, diagnose
from hidden_tail import FixtureTokenizer, create_profile
from test_deepseek import response, FakeResponse
from deepseek_adapter import APIConfig, DeepSeekAPIError, DeepSeekGenerator


class AuditTests(unittest.TestCase):
    def test_config_creation_does_not_require_tokenizer_or_overwrite_key(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'nested' / 'deepseek.local.json'
            self.assertEqual(ensure_api_config(path), path)
            self.assertEqual(json.loads(path.read_text())['api_key'], '')
            path.write_text('{"api_key":"local-test-placeholder"}')
            ensure_api_config(path)
            self.assertEqual(json.loads(path.read_text())['api_key'], 'local-test-placeholder')

    def test_doctor_before_setup_reports_missing_state_without_crashing(self):
        with tempfile.TemporaryDirectory() as folder:
            report = diagnose(Path(folder) / 'not-created.json')
            self.assertFalse(report['ready'])
            self.assertFalse(report['configured'])
            self.assertFalse(report['live_api_tested'])

    def test_atomic_json_keeps_previous_file_when_serialization_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'state.json'
            atomic_json(path, dict(valid=True))
            with self.assertRaises(ValueError): atomic_json(path, dict(value=float('nan')))
            self.assertEqual(json.loads(path.read_text()), dict(valid=True))

    def test_package_includes_blank_config_and_excludes_local_secrets(self):
        import build_package
        import zipfile
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)/'source';root.mkdir()
            for name in ['local.py','experiment.py','deepseek_adapter.py','runtime_support.py',
                         'generation_backend.py','requirements-deepseek.txt','QUICKSTART.md',
                         'vendor/token_protocol.py','vendor/sis_rpph/module_sis.py']:
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text('# source\n')
            (root/'deepseek_config.example.json').write_text(json.dumps(dict(api_key='NEVER-PACKAGE-THIS',model='deepseek-v4-flash')))
            for name in ['deepseek.local.json','local.settings.json','private_notes.txt','.env']:
                (root/name).write_text('NEVER-PACKAGE-THIS')
            secret=root/'data_deepseek'/'keys';secret.mkdir(parents=True)
            (secret/'signer_private.json').write_text('NEVER-PACKAGE-THIS')
            archive=Path(folder)/'release.zip'
            with patch.object(build_package,'ROOT',root): build_package.build(archive)
            with zipfile.ZipFile(archive) as z:
                self.assertEqual(json.loads(z.read('watermark_deepseek/deepseek.local.json'))['api_key'],'')
                for name in z.namelist():
                    self.assertNotIn(b'NEVER-PACKAGE-THIS',z.read(name))
                    self.assertNotIn('/keys/',name)

    def test_signing_key_mismatch_fails_before_generation(self):
        from experiment import load_signer
        from cryptography.hazmat.primitives import serialization
        tok = FixtureTokenizer()
        profile, _ = create_profile(tok, vocab_size=151936, subject_id='audit-key', model_id='fixture')
        _, other = create_profile(tok, vocab_size=151936, subject_id='other-key', model_id='fixture')
        raw = other.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                  serialization.NoEncryption()).hex()
        with tempfile.TemporaryDirectory() as folder:
            atomic_json(Path(folder) / 'signer_private.json', dict(protocol=profile.data['protocol'],
                        profile_id=profile.profile_id, ed25519_private_key=raw))
            with self.assertRaisesRegex(ValueError, 'does not match'): load_signer(folder, profile)

    def test_deeply_nested_received_json_returns_rejection(self):
        from chain_watermark import MAGIC, LENGTH, verify_bytes
        tok = FixtureTokenizer()
        profile, _ = create_profile(tok, vocab_size=151936, subject_id='audit-json', model_id='fixture')
        raw = b'[' * 2000 + b'0' + b']' * 2000
        report = verify_bytes(MAGIC + LENGTH.pack(len(raw)) + raw, profile, tok)
        self.assertFalse(report['accepted'])
        self.assertTrue(report['error'])

    def test_duplicate_api_json_fields_and_bad_finish_reason_fail_closed(self):
        raw = b'{"choices":[],"choices":[]}'
        for value in (raw, json.dumps(response(reason=[])).encode()):
            generator = DeepSeekGenerator(config=APIConfig('test-placeholder',max_retries=0),
                tokenizer=FixtureTokenizer(), opener=lambda *a, **k: io.BytesIO(value))
            with self.subTest(value=value), self.assertRaises(DeepSeekAPIError): generator.generate('prompt')

    def test_http_retry_after_is_honored_without_real_sleep(self):
        from urllib.error import HTTPError
        responses = iter([HTTPError('https://api.deepseek.com',429,'',{'Retry-After':'4'},io.BytesIO()),response()])
        delays = []
        def opener(*args, **kwargs):
            item=next(responses)
            if isinstance(item,Exception): raise item
            return FakeResponse(item)
        generator=DeepSeekGenerator(config=APIConfig('test-placeholder',max_retries=1),
                                   tokenizer=FixtureTokenizer(),opener=opener,sleep=delays.append)
        generator.generate('prompt')
        self.assertEqual(delays,[4.0])

    def test_batch_resume_retries_prompt_after_api_failure(self):
        from benchmark_data import generate, records
        tok=FixtureTokenizer()
        profile,private=create_profile(tok,vocab_size=151936,subject_id='audit-resume',model_id='fixture')
        _,audit=DeepSeekGenerator(config=APIConfig('test-placeholder'),tokenizer=tok,
                                 opener=lambda *a,**k: FakeResponse(response())).generate('prompt')
        class Generator:
            tokenizer=tok
            def generate(self,*a,**k): return 'Resumed complete answer.',audit
        with tempfile.TemporaryDirectory() as folder, patch.dict('os.environ',{'DEEPSEEK_API_KEY':'test-placeholder'}):
            root=Path(folder)
            (root/'positive_prompts.jsonl').write_text(json.dumps(dict(id='same_prompt',prompt='prompt',seed=1)))
            args=SimpleNamespace(data=folder,kind='positive',target=1,max_attempts=1,fixture=False,
                model_path='tokenizer',max_new_tokens=128,block_tokens=64,device='cpu',dtype='auto',
                resume=False,backend='deepseek',api_config=str(root/'api.json'),api_model=None)
            with patch('benchmark_data.make_generator') as make:
                make.return_value.tokenizer=tok
                make.return_value.generate.side_effect=DeepSeekAPIError('mock API failure')
                with self.assertRaises(DeepSeekAPIError): generate(args,profile,private,tok)
            args.resume=True
            with patch('benchmark_data.make_generator',return_value=Generator()), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(generate(args,profile,private,tok),0)
            self.assertEqual(len(records(root/'positive.jsonl')),1)
            self.assertEqual([r['prompt_id'] for r in records(root/'positive_attempts.jsonl')],['same_prompt','same_prompt'])

    def test_within_exclusion_is_recorded_instead_of_duplicate_keyword_crash(self):
        from benchmark_suite import run
        from chain_watermark import seal_body
        from benchmark_data import text_hash, file_hash, records
        tok=FixtureTokenizer()
        profile,private=create_profile(tok,vocab_size=151936,subject_id='audit-exclusion',model_id='fixture')
        with tempfile.TemporaryDirectory() as folder:
            data=Path(folder)/'data';data.mkdir()
            text='A fixture body for an excluded within-radius edit.'
            packet,metrics=seal_body(text,profile,private,tok,completion_kind='synthetic_fixture',block_tokens=64)
            wire=data/'body.prcmsg';wire.write_bytes(packet.to_bytes())
            row=dict(id='sample',text=text,sha256=text_hash(text),scope='fixture',profile_id=profile.profile_id,
                     wire_path='body.prcmsg',wire_sha256=file_hash(wire),generation=dict(natural_eos=False),
                     gold=[dict(block_index=i,digest=b['signed_digest_bits'],signature_hex=b['original_signature_hex'])
                           for i,b in enumerate(metrics['blocks'])])
            (data/'positive.jsonl').write_text(json.dumps(row)+'\n')
            args=SimpleNamespace(output=str(Path(folder)/'out'),data=str(data),module='within',n=1,
                fixture=True,fixed_tokens=16,strict_length=False,within_flips=190,seed=1,block_tokens=64,
                length_grid=[1],length_samples=1,evidence_first=0,report_every=100,resume=False)
            with patch('full_test.find_small_edit',return_value=(None,dict(reason='mock no valid edit'))), \
                    contextlib.redirect_stdout(io.StringIO()):
                run(args,profile,private,tok)
            rows=records(Path(args.output)/'records.jsonl')
            self.assertEqual(len(rows),1)
            self.assertFalse(rows[0]['eligible'])
            self.assertEqual(rows[0]['ineligible_reason'],'mock no valid edit')


if __name__=='__main__': unittest.main()
