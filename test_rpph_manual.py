"""Manual-feature tool tests use only public profiles and CPU byte fixtures."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from hidden_tail import FixtureTokenizer, create_profile
from chain_watermark import seal_body, Packet
from runtime_support import atomic_json
from rpph_manual_test import export, flip, check, read_bits


class ManualRPPHTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tok=FixtureTokenizer()
        cls.profile,private=create_profile(cls.tok,vocab_size=151936,subject_id='manual-fixture',model_id='fixture')
        cls.packet,_=seal_body('ABCDEFGHIJKLMNOPQRSTUVWXYZ. A second signed block.',cls.profile,private,
                              cls.tok,completion_kind='synthetic_fixture',block_tokens=32)

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name);self.work=root/'manual';public=root/'public';public.mkdir()
        atomic_json(public/'trusted_profile.json',self.profile.data)
        source=root/'original.prcmsg';source.write_bytes(self.packet.to_bytes())
        self.export_args=SimpleNamespace(output=str(self.work),input=str(source),block_index=0,
            trust_dir=str(public),tokenizer_path=None,fixture=True)
        export(self.export_args)
        self.assertFalse((public/'signer_private.json').exists())

    def run_check(self,label,write_message=False):
        return check(SimpleNamespace(work_dir=str(self.work),candidate=None,label=label,
            write_message=write_message,trust_dir=None,tokenizer_path=None,fixture=False))

    def do_flip(self,positions=None,count=None):
        return flip(SimpleNamespace(work_dir=str(self.work),positions=positions,count=count,seed=1))

    def test_unchanged_reference_exactly_recovers_without_private_key(self):
        result=self.run_check('clean')
        self.assertEqual(result['actual_flipped_bits'],0)
        self.assertTrue(result['exact_feature_recovery'])
        self.assertTrue(result['candidate_digest_equals_reference'])
        self.assertFalse(result['private_key_used'])

    def test_manual_bit_edits_recover_and_keep_auth_fields_unchanged(self):
        raw=list(read_bits(self.work/'candidate.bits.txt'))
        raw[17]='1' if raw[17]=='0' else '0'
        (self.work/'candidate.bits.txt').write_text(''.join(raw),encoding='utf-8-sig')
        result=self.run_check('one_bit',write_message=True)
        self.assertEqual(result['flipped_positions'],[17])
        self.assertFalse(result['candidate_digest_equals_reference'])
        self.assertTrue(result['exact_feature_recovery'])
        self.assertTrue(result['recovered_hash_matches_reference'])
        self.assertTrue(result['integrated_accepted'])
        self.assertFalse(result['component_test_only'])
        self.assertTrue(result['auth_fields_unchanged'])
        modified=Packet.from_bytes((Path(result['output'])/'candidate.prcmsg').read_bytes())
        self.assertNotEqual(modified.frames[0]['body'],self.packet.frames[0]['body'])

    def test_eighteen_separate_feature_flips_are_recovered(self):
        self.do_flip([18*i+17 for i in range(18)])
        result=self.run_check('eighteen')
        self.assertEqual(result['actual_flipped_bits'],18)
        self.assertTrue(result['exact_feature_recovery'])

    def test_outside_radius_is_reported_without_claiming_guaranteed_rejection(self):
        self.do_flip([18*i+17 for i in range(19)])
        result=self.run_check('nineteen')
        self.assertEqual(result['actual_flipped_bits'],19)
        self.assertFalse(result['within_radius'])

    def test_invalid_candidate_token_id_does_not_hide_successful_rpph_recovery(self):
        self.do_flip(list(range(18)))
        result=self.run_check('invalid_ids',write_message=True)
        self.assertTrue(result['exact_feature_recovery'])
        self.assertFalse(result['candidate_text_usable'])
        self.assertEqual(result['integrated_test_status'],'not_representable_as_canonical_text')

    def test_insertion_and_reference_changes_are_rejected(self):
        raw=read_bits(self.work/'candidate.bits.txt')
        (self.work/'candidate.bits.txt').write_text(raw+'1')
        with self.assertRaisesRegex(ValueError,'Keep exactly'): self.run_check('bad_length')
        (self.work/'candidate.bits.txt').write_text(raw)
        source=self.work/'reference.prcmsg';source.write_bytes(source.read_bytes()+b'X')
        with self.assertRaisesRegex(ValueError,'Reference message changed'): self.run_check('bad_reference')

    def test_flip_starts_from_original_and_keeps_previous_results(self):
        self.do_flip(count=3);first=read_bits(self.work/'candidate.bits.txt')
        result=self.run_check('first')
        self.do_flip(count=3)
        self.assertEqual(first,read_bits(self.work/'candidate.bits.txt'))
        self.assertEqual(read_bits(Path(result['output'])/'candidate.bits.txt'),first)
        with self.assertRaises(FileExistsError): self.run_check('first')


if __name__=='__main__': unittest.main()
