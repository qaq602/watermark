"""Exercise real CLI processes/AutoTokenizer with a local toy tokenizer and mocked API.

No Qwen weights/assets or live DeepSeek responses are used. Each subprocess has
an isolated sitecustomize that forbids real HTTP and returns marked fixtures.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parent

MOCK_SITE = r'''
import io,json,hashlib,os,urllib.request
def offline_open(self,request,*args,**kwargs):
    if not request.full_url.startswith('https://api.deepseek.com/'):
        raise AssertionError('Real HTTP forbidden in offline workflow test')
    payload=json.loads(request.data)
    suffix=hashlib.sha256(payload['messages'][0]['content'].encode()).hexdigest()[:12]
    body='Offline API fixture '+suffix+'. Preserved spaces.\n'
    result=dict(id='OFFLINE-MOCK',model='OFFLINE-MOCK-FLASH',created=1,
        choices=[dict(finish_reason='stop',message=dict(role='assistant',content=body))],
        usage=dict(prompt_tokens=7,completion_tokens=4,total_tokens=11))
    with open(os.environ['WATERMARK_TEST_API_LOG'],'a') as stream: stream.write('mock_request\n')
    return io.BytesIO(json.dumps(result).encode())
urllib.request.OpenerDirector.open=offline_open
'''


@unittest.skipUnless(importlib.util.find_spec('transformers') and importlib.util.find_spec('tokenizers'),
                     'Install requirements-deepseek.txt for real tokenizer/CLI integration checks')
class WorkflowTests(unittest.TestCase):
    def test_fresh_deployment_single_batch_benchmark_resume_and_receiver(self):
        from tokenizers import Tokenizer, models, pre_tokenizers, decoders
        from transformers import PreTrainedTokenizerFast
        with tempfile.TemporaryDirectory(prefix='watermark audit ') as folder:
            root=Path(folder)
            package=root/'部署 package';caller=root/'another directory';caller.mkdir()
            shutil.copytree(ROOT,package,ignore=shutil.ignore_patterns('__pycache__','*.pyc','deepseek.local.json',
                'local.settings.json','data_deepseek','bench_data*','bench_results*','.venv*'))
            tokdir=root/'认证 tokenizer';tokdir.mkdir()
            alphabet=sorted(pre_tokenizers.ByteLevel.alphabet())
            core=Tokenizer(models.BPE(vocab={c:i for i,c in enumerate(alphabet)},merges=[]))
            core.pre_tokenizer=pre_tokenizers.ByteLevel(add_prefix_space=False)
            core.decoder=decoders.ByteLevel()
            PreTrainedTokenizerFast(tokenizer_object=core,clean_up_tokenization_spaces=False).save_pretrained(tokdir)
            self.assertFalse((tokdir/'config.json').exists())
            mock=root/'mock site';mock.mkdir()
            (mock/'sitecustomize.py').write_text(MOCK_SITE,encoding='utf-8')
            api_log=root/'mock-api-calls.txt'
            env=os.environ.copy()
            env.pop('DEEPSEEK_API_KEY',None)
            env.update(PYTHONPATH=str(mock),WATERMARK_TEST_API_LOG=str(api_log),
                       PYTHONUTF8='1',HF_HUB_OFFLINE='1',TRANSFORMERS_OFFLINE='1')
            def call(script,*args,expected=0):
                result=subprocess.run([sys.executable,str(package/script),*map(str,args)],cwd=caller,
                    env=env,capture_output=True,timeout=180)
                self.assertEqual(result.returncode,expected,(result.stdout+result.stderr).decode('utf-8',errors='replace')[-4500:])
                return result
            call('local.py','doctor',expected=2)
            call('local.py','configure')
            config=package/'deepseek.local.json'
            value=json.loads(config.read_text());self.assertEqual(value['api_key'],'')
            value['api_key']='OFFLINE-TEST-PLACEHOLDER'
            config.write_text(json.dumps(value),encoding='utf-8')
            call('local.py','setup','--tokenizer-path',tokdir)
            settings=json.loads((package/'local.settings.json').read_text())
            self.assertEqual(settings['python'],str(Path(sys.executable).absolute()))
            keys=package/'data_deepseek'/'keys'
            before=hashlib.sha256((keys/'signer_private.json').read_bytes()).hexdigest()
            call('local.py','setup','--tokenizer-path',tokdir)
            self.assertEqual(before,hashlib.sha256((keys/'signer_private.json').read_bytes()).hexdigest())
            call('local.py','doctor')
            self.assertFalse(api_log.exists(),'configure/setup/doctor must never call API')
            custom=caller/'relative config.json';custom.write_text(json.dumps(value),encoding='utf-8')
            output=caller/'single output'
            issued = call('local.py','run','--prompt','测试提示词','--api-config','relative config.json','--output',output)
            result=json.loads((output/'result.json').read_text())
            self.assertTrue(result['container_authenticated'])
            self.assertTrue(result['natural_completion_eligible'])
            credential_id = (output/'credential_id.txt').read_text(encoding='ascii').strip()
            self.assertEqual(credential_id, result['document_id'])
            self.assertEqual(json.loads(issued.stdout)['credential_id'], credential_id)
            original_detection = (output/'receiver'/'detection.json').read_bytes()
            by_id = call('local.py','verify-text','--credential-id',credential_id,
                         '--text-file',output/'visible.txt','--output','by-id report')
            checked = json.loads(by_id.stdout)
            self.assertTrue(checked['credential_found'])
            self.assertEqual(checked['status'], 'exact_text_match')
            self.assertEqual(checked['matches'][0]['document_id'], credential_id)
            saved_report = caller/'by-id report'/'detection.json'
            self.assertEqual(Path(checked['report_file']), saved_report)
            detection = json.loads(saved_report.read_bytes())
            self.assertEqual({key: detection[key] for key in checked}, checked)
            self.assertEqual(detection['receiver_stage'], 'submitted_text')
            self.assertEqual(detection['receiver_status'], 'authenticated')
            self.assertEqual(detection['blocks_verified'], len(detection['blocks']))
            for block in detection['blocks']:
                self.assertTrue(block['prc_receiver']['accepted'])
                self.assertTrue(block['signature_stage']['verified'])
                self.assertEqual(block['rpph_receiver']['status'], 'authenticated')
                self.assertEqual(block['rpph_receiver']['corrected_feature_bits'], 0)
                self.assertTrue(block['recovered_text'])
            signatures = json.loads(Path(checked['recovered_signatures_file']).read_bytes())
            self.assertEqual([row['signature_hex'] for row in signatures],
                             [block['signature_recovery']['signature_hex'] for block in detection['blocks']])
            self.assertEqual(Path(checked['recovered_text_file']).read_bytes(), (output/'visible.txt').read_bytes())
            altered = caller/'altered.txt'
            altered.write_bytes((output/'visible.txt').read_bytes() + b'!')
            failed = call('local.py','verify-text','--credential-id',credential_id,'--text-file',altered,
                          '--output','failed report',expected=2)
            failure_report = caller/'failed report'/'detection.json'
            failure = json.loads(failed.stdout)
            detection = json.loads(failure_report.read_bytes())
            self.assertEqual({key: detection[key] for key in failure}, failure)
            self.assertEqual(detection['submitted_text_failure']['status'], 'body_length_mismatch')
            block = detection['blocks'][-1]
            self.assertTrue(block['prc_receiver']['accepted'])
            self.assertTrue(block['signature_stage']['verified'])
            self.assertEqual(block['rpph_receiver']['status'], 'body_length_mismatch')
            self.assertFalse(block['rpph_receiver']['attempted'])
            self.assertIsNone(detection['recovered_text'])
            self.assertTrue(all(block['recovered_text'] is None for block in detection['blocks']))
            self.assertFalse((failure_report.parent/'recovered.txt').exists())
            self.assertEqual((output/'receiver'/'detection.json').read_bytes(), original_detection)
            lookup = call('local.py','verify-text','--text-file',output/'visible.txt')
            self.assertEqual(json.loads(lookup.stdout)['matches'][0]['document_id'], result['document_id'])
            call('local.py','verify','--input',output/'message.prcmsg','--output',caller/'received')
            self.assertEqual((caller/'received'/'recovered.txt').read_bytes(),(output/'visible.txt').read_bytes())
            settings_path=package/'local.settings.json';settings_path.rename(package/'settings.hold')
            rendered=call('local.py','render','--input',output/'message.prcmsg')
            self.assertEqual(rendered.stdout,(output/'visible.txt').read_bytes())
            (package/'settings.hold').rename(settings_path)
            prompts=caller/'BOM prompts.jsonl'
            prompts.write_text('\n'.join(json.dumps(dict(prompt='batch '+str(i))) for i in range(2)),encoding='utf-8-sig')
            call('local.py','batch','--prompts',prompts,'--output',caller/'batch output')
            summary=json.loads((caller/'batch output'/'summary.json').read_text())
            self.assertEqual(summary['natural_completion_eligible'],2)
            for sample in (caller/'batch output'/'samples').iterdir():
                record = json.loads((sample/'result.json').read_text())
                self.assertEqual((sample/'credential_id.txt').read_text(encoding='ascii').strip(),
                                 record['document_id'])
            data=caller/'bench data';report=caller/'bench report'
            call('benchmark.py','build','--data',data,'--pool-size',6)
            for kind in ('positive','unmarked'):
                call('benchmark.py','generate','--local','--data',data,'--kind',kind,
                     '--target',3,'--max-attempts',6,'--max-new-tokens',128)
            common=['--local','--data',data,'--n',3,'--output',report,'--length-grid',1,8,16,
                    '--length-samples',1,'--evidence-first',0]
            call('benchmark.py','run','--module','all',*common)
            before=(report/'records.jsonl').read_bytes()
            call('benchmark.py','run','--module','all',*common,'--resume')
            self.assertEqual((report/'records.jsonl').read_bytes(),before)
            call('benchmark.py','report','--output',report)
            call('full_test.py','--local','--limit',1,'--output',caller/'full check')
            checked=json.loads((caller/'full check'/'summary.json').read_text())
            self.assertTrue(checked['all_required_checks_passed'])
            self.assertEqual(checked['sample_errors'],0)


if __name__=='__main__': unittest.main()
