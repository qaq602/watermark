"""Offline API contract and authentication integration tests; no live API calls."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from deepseek_adapter import APIConfig, DeepSeekAPIError, DeepSeekGenerator, load_config
from generation_backend import backend_config, natural_completion, real_natural_row
from hidden_tail import FixtureTokenizer, create_profile


def response(body='A complete answer.', reason='stop', **message_extra):
    return dict(id='mock-response', model='mock-provider-flash-version', created=1,
                choices=[dict(finish_reason=reason, message=dict(role='assistant', content=body, **message_extra))],
                usage=dict(prompt_tokens=7, completion_tokens=4, total_tokens=11))


class FakeResponse(io.BytesIO):
    def __init__(self, value):
        super().__init__(json.dumps(value, ensure_ascii=False).encode('utf-8'))


class DeepSeekTests(unittest.TestCase):
    def generator(self, *replies, retries=0):
        self.requests = []
        self.sleeps = []
        replies = iter(replies)

        def opener(request, timeout):
            self.requests.append((request, timeout))
            result = next(replies)
            if isinstance(result, Exception):
                raise result
            return FakeResponse(result)

        return DeepSeekGenerator(config=APIConfig('unit-test-placeholder', max_retries=retries),
                                 tokenizer=FixtureTokenizer(), opener=opener, sleep=self.sleeps.append)

    def test_exact_api_contract_no_local_sampling_parameters(self):
        generator = self.generator(response())
        body, audit = generator.generate('请解释数字签名', max_new_tokens=128, seed=123)
        request, timeout = self.requests[0]
        payload = json.loads(request.data)
        self.assertEqual(request.full_url, 'https://api.deepseek.com/chat/completions')
        self.assertEqual(payload, dict(model='deepseek-v4-flash', messages=[dict(role='user', content='请解释数字签名')],
                                      stream=False, max_tokens=128, temperature=.7, thinking=dict(type='disabled')))
        self.assertEqual(body, 'A complete answer.')
        self.assertTrue(natural_completion(audit))
        self.assertFalse(audit['natural_eos'])
        self.assertFalse(audit['provider_token_ids_available'])
        self.assertFalse(audit['seed_sent_to_provider'])
        self.assertEqual(audit['model_returned'], 'mock-provider-flash-version')
        self.assertEqual(audit['provider_usage']['completion_tokens'], 4)
        self.assertNotEqual(audit['canonical_visible_tokens'], 4)
        self.assertNotIn('unit-test-placeholder', json.dumps(audit))

    def test_only_final_content_becomes_authenticated_text(self):
        text, audit = self.generator(response('正文\n  保留空格', reasoning_content='exclude this')).generate('prompt')
        self.assertEqual(text, '正文\n  保留空格')
        self.assertNotIn('exclude this', json.dumps(audit))

    def test_length_is_never_natural_completion(self):
        _, audit = self.generator(response(reason='length')).generate('prompt')
        self.assertEqual(audit['completion_kind'], 'api_length')
        self.assertTrue(audit['reached_safety_limit'])
        self.assertFalse(natural_completion(audit))

    def test_filtered_refused_tool_or_empty_results_are_not_eligible(self):
        for item in [response(reason='content_filter'), response(body=''), response(refusal='refused'),
                     response(tool_calls=[{'id': 'tool'}]), response(reason='aborted')]:
            with self.subTest(item=item):
                _, audit = self.generator(item).generate('prompt')
                self.assertEqual(audit['completion_kind'], 'api_incomplete')
                self.assertFalse(natural_completion(audit))

    def test_bounded_transient_retry(self):
        error = HTTPError('https://api.deepseek.com/chat/completions', 429, 'ignored', {}, io.BytesIO())
        _, audit = self.generator(error, response(), retries=2).generate('prompt')
        self.assertEqual(audit['attempts'], 2)
        self.assertEqual(self.sleeps, [1])
        self.assertEqual(len(self.requests), 2)

    def test_unauthorized_is_not_retried_and_response_body_is_not_logged(self):
        error = HTTPError('https://api.deepseek.com/chat/completions', 401, 'unit-test-placeholder', {},
                          io.BytesIO(b'unit-test-placeholder'))
        with self.assertRaises(DeepSeekAPIError) as raised:
            self.generator(error, retries=2).generate('prompt')
        self.assertIn('401', str(raised.exception))
        self.assertNotIn('unit-test-placeholder', str(raised.exception))
        self.assertEqual(len(self.requests), 1)

    def test_network_failure_does_not_expose_exception_text(self):
        with self.assertRaises(DeepSeekAPIError) as raised:
            self.generator(URLError('unit-test-placeholder')).generate('prompt')
        self.assertNotIn('unit-test-placeholder', str(raised.exception))

    def test_bad_response_fails_closed(self):
        for item in [dict(choices=[]), response(reason='unknown'), dict(choices=[None])]:
            with self.subTest(item=item), self.assertRaises(DeepSeekAPIError):
                self.generator(item).generate('prompt')

    def test_greedy_and_bad_limits_fail_before_network(self):
        generator = self.generator()
        with self.assertRaises(ValueError): generator.generate('prompt', greedy=True)
        with self.assertRaises(ValueError): generator.generate('prompt', max_new_tokens=0)
        self.assertEqual(self.requests, [])

    def test_config_file_environment_precedence_and_no_key_in_public_config(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'config.json'
            path.write_text(json.dumps(dict(api_key='file-placeholder', model='deepseek-flash')))
            args = SimpleNamespace(api_config=str(path), api_model=None, backend='deepseek')
            with patch.dict('os.environ', {'DEEPSEEK_API_KEY': 'env-placeholder'}):
                config = load_config(args, require_key=True)
                self.assertEqual(config.api_key, 'env-placeholder')
                self.assertNotIn('placeholder', json.dumps(backend_config(args)))
                self.assertNotIn('placeholder', repr(config))

    def test_missing_key_and_invalid_configs_fail_before_network(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict('os.environ', {}, clear=True):
            path = Path(folder) / 'config.json'
            args = SimpleNamespace(api_config=str(path))
            with self.assertRaisesRegex(ValueError, 'line 2'): load_config(args, require_key=True)
            for item in [dict(base_url='http://api.deepseek.com'), dict(base_url='https://example.com'),
                         dict(temperature=float('nan')), dict(max_retries=100), dict(top_p=.8)]:
                path.write_text(json.dumps(item))
                with self.subTest(item=item), self.assertRaises(ValueError): load_config(args)

    def test_source_scope_requires_api_completion_evidence(self):
        _, audit = self.generator(response()).generate('prompt')
        self.assertTrue(real_natural_row(dict(scope='actual_api_model', generation=audit)))
        self.assertFalse(real_natural_row(dict(scope='actual_local_model', generation=audit)))
        self.assertFalse(real_natural_row(dict(scope='actual_api_model', generation=dict(natural_eos=True))))

    def test_shared_factory_uses_api_without_loading_qwen_weights(self):
        from generation_backend import make_generator
        with tempfile.TemporaryDirectory() as folder, patch.dict('os.environ', {'DEEPSEEK_API_KEY': 'unit-test-placeholder'}):
            args = SimpleNamespace(model_path='no-weight-files', backend=None,
                                   api_config=str(Path(folder) / 'absent.json'), fixture=False, greedy=False)
            tok = FixtureTokenizer()
            with patch('qwen_adapter.QwenGenerator', side_effect=AssertionError('must not load weights')):
                generator = make_generator(args, tokenizer=tok)
            self.assertIsInstance(generator, DeepSeekGenerator)
            self.assertIs(generator.tokenizer, tok)

    def test_truncated_text_can_authenticate_but_is_not_a_natural_sample(self):
        from experiment import seal_and_record
        generator = self.generator(response('Truncated but authentic.', reason='length'))
        text, audit = generator.generate('prompt')
        tok = generator.tokenizer
        profile, private = create_profile(tok, vocab_size=151936, subject_id='offline-truncated', model_id='fixture')
        with tempfile.TemporaryDirectory() as folder:
            record = seal_and_record(Path(folder), text, profile, private, tok, audit, __import__('time').perf_counter(), 64)
            self.assertTrue(record['container_authenticated'])
            self.assertFalse(record['natural_completion_eligible'])

    def test_api_text_seals_and_receiver_authenticates_without_provider_token_ids(self):
        from experiment import seal_and_record
        from chain_watermark import Packet, verify_bytes
        generator = self.generator(response('API text: preserved spaces.\n'))
        text, audit = generator.generate('prompt')
        tok = generator.tokenizer
        profile, private = create_profile(tok, vocab_size=151936, subject_id='offline-test', model_id='fixture')
        with tempfile.TemporaryDirectory() as folder:
            record = seal_and_record(Path(folder), text, profile, private, tok, audit, __import__('time').perf_counter(), 64)
            self.assertTrue(record['container_authenticated'])
            self.assertTrue(record['natural_completion_eligible'])
            wire = (Path(folder) / 'message.prcmsg').read_bytes()
            self.assertEqual(Packet.from_bytes(wire).context['completion_kind'], 'api_stop')
            self.assertEqual(verify_bytes(wire, profile, tok)['recovered_text'], text)
            self.assertNotIn('unit-test-placeholder', (Path(folder) / 'result.json').read_text())

    def test_batch_excludes_truncation_and_saves_api_provenance(self):
        from benchmark_data import generate, records
        from chain_watermark import verify_bytes
        generator = self.generator(response('Incomplete.', reason='length'), response('A second complete API answer.'))
        tok = generator.tokenizer
        profile, private = create_profile(tok, vocab_size=151936, subject_id='offline-batch', model_id='fixture')
        with tempfile.TemporaryDirectory() as folder, patch.dict('os.environ', {'DEEPSEEK_API_KEY': 'unit-test-placeholder'}):
            root = Path(folder)
            (root / 'positive_prompts.jsonl').write_text('\n'.join(json.dumps(dict(id=str(i),prompt='prompt',seed=i)) for i in range(2)))
            args = SimpleNamespace(data=folder,kind='positive',target=1,max_attempts=2,fixture=False,
                                   model_path='tokenizer-only',max_new_tokens=128,block_tokens=64,
                                   device='cpu',dtype='auto',resume=False,backend='deepseek',
                                   api_config=str(root / 'no-config.json'),api_model=None)
            with patch('benchmark_data.make_generator', return_value=generator), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(generate(args, profile, private, tok), 0)
            attempts = records(root / 'positive_attempts.jsonl')
            self.assertEqual(attempts[0]['exclusion'], 'not_natural_completion')
            self.assertEqual(attempts[0]['generation']['api_finish_reason'], 'length')
            rows = records(root / 'positive.jsonl')
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['scope'], 'actual_api_model')
            self.assertTrue(real_natural_row(rows[0]))
            self.assertTrue(verify_bytes((root / rows[0]['wire_path']).read_bytes(), profile, tok)['accepted'])
            self.assertNotIn('unit-test-placeholder', (root / 'positive_generation_config.json').read_text())
            args.api_model = 'different-model'
            with self.assertRaisesRegex(ValueError, 'resume configuration changed'):
                args.resume = True
                generate(args, profile, private, tok)

    def test_batch_aborts_on_api_failure_instead_of_repeating_all_prompts(self):
        from benchmark_data import generate, records
        generator = self.generator(HTTPError('https://api.deepseek.com', 401, '', {}, io.BytesIO()))
        tok = generator.tokenizer
        profile, private = create_profile(tok, vocab_size=151936, subject_id='offline-fail', model_id='fixture')
        with tempfile.TemporaryDirectory() as folder, patch.dict('os.environ', {'DEEPSEEK_API_KEY': 'unit-test-placeholder'}):
            root = Path(folder)
            (root / 'positive_prompts.jsonl').write_text('\n'.join(json.dumps(dict(id=str(i),prompt='prompt',seed=i)) for i in range(3)))
            args = SimpleNamespace(data=folder,kind='positive',target=1,max_attempts=3,fixture=False,
                                   model_path='tokenizer-only',max_new_tokens=128,block_tokens=64,
                                   device='cpu',dtype='auto',resume=False,backend='deepseek',
                                   api_config=str(root / 'no-config.json'),api_model=None)
            with patch('benchmark_data.make_generator', return_value=generator), self.assertRaises(DeepSeekAPIError):
                generate(args, profile, private, tok)
            self.assertEqual(len(self.requests), 1)
            self.assertEqual(len(records(root / 'positive_attempts.jsonl')), 1)

    def test_batch_stops_if_provider_model_identifier_changes(self):
        from benchmark_data import generate, records
        updated = response('An answer from an updated model.')
        updated['model'] = 'mock-provider-new-version'
        generator = self.generator(response('An answer from the initial model.'), updated)
        tok = generator.tokenizer
        profile, private = create_profile(tok, vocab_size=151936, subject_id='offline-drift', model_id='fixture')
        with tempfile.TemporaryDirectory() as folder, patch.dict('os.environ', {'DEEPSEEK_API_KEY': 'unit-test-placeholder'}):
            root = Path(folder)
            (root / 'positive_prompts.jsonl').write_text('\n'.join(json.dumps(dict(id=str(i),prompt='prompt',seed=i)) for i in range(2)))
            args = SimpleNamespace(data=folder,kind='positive',target=2,max_attempts=2,fixture=False,
                                   model_path='tokenizer-only',max_new_tokens=128,block_tokens=64,
                                   device='cpu',dtype='auto',resume=False,backend='deepseek',
                                   api_config=str(root / 'no-config.json'),api_model=None)
            with patch('benchmark_data.make_generator', return_value=generator), contextlib.redirect_stdout(io.StringIO()), \
                    self.assertRaisesRegex(DeepSeekAPIError, 'model identifier changed'):
                generate(args, profile, private, tok)
            self.assertEqual(len(records(root / 'positive.jsonl')), 1)
            self.assertEqual(len(records(root / 'positive_attempts.jsonl')), 2)


if __name__ == '__main__':
    unittest.main()
