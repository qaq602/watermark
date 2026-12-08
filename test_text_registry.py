"""Separate the submitted-text channel from corruption of a stored or returned credential."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from chain_watermark import Packet, seal_body
from full_test import scenarios
from hidden_tail import FixtureTokenizer, create_profile
from text_registry import edit_path, record_issuance, verify_text


class TextRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tok = FixtureTokenizer()
        cls.profile, cls.key = create_profile(cls.tok, vocab_size=151936, subject_id='issuer A', model_id='fixture')
        cls.body = 'A document with two blocks.'
        cls.packet, _ = seal_body(cls.body, cls.profile, cls.key, cls.tok,
                                  completion_kind='synthetic_fixture', block_tokens=16)
        cls.wire = cls.packet.to_bytes()
        cls.doc = cls.packet.context['document_id']

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/'registry.sqlite3'
        record_issuance(self.path, self.profile, self.packet, self.wire)

    def query(self, text):
        return verify_text(self.path, text, self.tok)

    def change_stored_wire(self, wire):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE documents SET wire=? WHERE id=?', (wire, self.doc))

    def test_exact_bounded_replacement_and_lookup_miss(self):
        self.assertEqual(self.query(self.body)['status'], 'exact_text_match')
        report = self.query(self.body[:-1] + '/')
        self.assertEqual(report['status'], 'bounded_recovery_match')
        self.assertEqual(report['matches'][0]['recovered_text'], self.body)
        self.assertEqual(report['matches'][0]['submitted_feature_bits_recovered'], 1)
        rejected = self.query('Z' * len(self.body))
        self.assertEqual(rejected['outcomes'], {'submitted_text_rejected': 1})
        self.assertEqual(report['nearby_credentials'][0]['character_edits'], 1)
        self.assertEqual(self.query(self.body + '!!!')['status'], 'no_candidate')
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute('SELECT wire FROM documents').fetchone()[0], self.wire)

    def test_candidate_discovery_across_lengths_and_separate_proof(self):
        other_text = self.body[:-1] + 'x'
        other, _ = seal_body(other_text, self.profile, self.key, self.tok, completion_kind='synthetic_fixture')
        record_issuance(self.path, self.profile, other, other.to_bytes())
        for text, distances in [(self.body+'!', [1, 2]), (self.body[:-1], [1, 1])]:
            result = self.query(text)
            nearby = result['nearby_credentials']
            self.assertEqual({c['document_id'] for c in nearby}, {self.doc, other.context['document_id']})
            self.assertEqual([c['character_edits'] for c in nearby], distances)
            self.assertTrue(all(not c['submitted_text_verified'] for c in nearby))
            self.assertEqual(result['outcomes'], {'submitted_text_rejected': 2})
            self.assertFalse(result['accepted'])
        self.assertEqual(self.query('Z'*(len(self.body)+1))['candidates'], 0)

    def test_bounded_unicode_edit_distance(self):
        for a,b,n in [('植物通过光合作用','人物通过光合作用',1), ('凭证','查验证',2),
                      ('植物答复','植物答复。',1), ('前后','中后间',2), ('银行','银行',0)]:
            self.assertEqual(len(edit_path(a,b)), n)
        self.assertIsNone(edit_path('凭证查询', '完全不同'))

    def test_credential_id_selects_one_record_and_keeps_its_wire(self):
        submitted = self.body[:-1] + '/'
        other, _ = seal_body(submitted, self.profile, self.key, self.tok, completion_kind='synthetic_fixture')
        other_doc = record_issuance(self.path, self.profile, other, other.to_bytes())
        self.assertEqual(self.query(submitted)['matches'][0]['document_id'], other_doc)
        checked = verify_text(self.path, submitted, self.tok, credential_id=self.doc.upper())
        self.assertTrue(checked['credential_found'])
        self.assertEqual(checked['candidates'], 1)
        self.assertEqual(checked['status'], 'bounded_recovery_match')
        self.assertEqual([(m['document_id'], m['recovered_text']) for m in checked['matches']],
                         [(self.doc, self.body)])
        missing = verify_text(self.path, submitted, self.tok, credential_id='0' * 32)
        self.assertFalse(missing['credential_found'])
        self.assertEqual(missing['status'], 'credential_not_found')
        self.assertEqual(missing['matches'], [])
        long_text = self.body + ' extra'
        self.assertEqual(self.query(long_text)['status'], 'no_candidate')
        rejected = verify_text(self.path, long_text, self.tok, credential_id=self.doc)
        self.assertTrue(rejected['credential_found'])
        self.assertEqual(rejected['status'], 'no_verified_match')
        self.assertEqual(rejected['outcomes'], {'submitted_text_rejected': 1})
        self.assertEqual(rejected['submitted_text_failure']['status'], 'block_alignment_failed')
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute('SELECT wire FROM documents WHERE id=?', (self.doc,)).fetchone()[0],
                             self.wire)

    def test_credential_id_reports_token_count_and_rpph_bound_failures(self):
        longer = verify_text(self.path, self.body + '!', self.tok, credential_id=self.doc)
        failure = longer['submitted_text_failure']
        self.assertEqual(failure['status'], 'body_length_mismatch')
        self.assertEqual(failure['block_index'], 1)
        self.assertEqual(failure['submitted_token_count'], failure['reference_token_count'] + 1)
        self.assertIsNone(failure['feature_bit_distance'])
        self.assertTrue(failure['signature_verified'])

        different = verify_text(self.path, 'Z' * len(self.body), self.tok, credential_id=self.doc)
        failure = different['submitted_text_failure']
        self.assertEqual(failure['status'], 'body_recovery_failed')
        self.assertEqual(failure['block_index'], 0)
        self.assertEqual(failure['submitted_token_count'], failure['reference_token_count'])
        self.assertGreater(failure['feature_bit_distance'], failure['rpph_bit_limit'])
        self.assertTrue(failure['signature_verified'])

    def test_corruption_of_credential_body_is_checked_before_substitution(self):
        packet = Packet.from_bytes(self.wire)
        packet.frames[0]['body'] = '@' + packet.frames[0]['body'][1:]
        self.change_stored_wire(packet.to_bytes())
        match = self.query(self.body)['matches'][0]
        self.assertEqual(match['credential_feature_bits_recovered'], 1)
        self.assertEqual(match['submitted_feature_bits_recovered'], 0)
        packet.frames[0]['body'] = 'Z' * len(packet.frames[0]['body'])
        self.change_stored_wire(packet.to_bytes())
        self.assertEqual(self.query(self.body)['outcomes'], {'credential_rejected': 1})

    def test_encoded_payload_channel_and_malformed_evidence(self):
        cases = scenarios(self.packet, self.profile, self.tok)
        corrected = next(wire for name, wire, _ in cases if name == 'signature_b000_190flips_t00')
        self.change_stored_wire(corrected)
        match = self.query(self.body)['matches'][0]
        self.assertEqual(match['credential_bch_bits_corrected'], 190)
        forged = next(wire for name, wire, _ in cases if name == 'forged_signature_b000')
        self.change_stored_wire(forged)
        self.assertEqual(self.query(self.body)['outcomes'], {'credential_rejected': 1})
        details = verify_text(self.path, self.body, self.tok, credential_id=self.doc, include_details=True)
        candidate, = details['candidate_reports']
        block, = candidate['receiver']['blocks']
        self.assertEqual(candidate['receiver_stage'], 'stored_credential')
        self.assertFalse(block['signature_stage']['verified'])
        self.assertTrue(block['prc_receiver']['bch_attempts'])
        self.assertEqual(block['rpph_receiver']['status'], 'not_run')
        self.assertIsNone(block['recovered_text'])
        self.change_stored_wire(self.wire[:-9])
        self.assertEqual(self.query(self.body)['outcomes'], {'credential_rejected': 1})

    def test_duplicates_and_valid_credential_swapped_across_issuances(self):
        self.assertEqual(record_issuance(self.path, self.profile, self.packet, self.wire), self.doc)
        other_profile, other_key = create_profile(self.tok, vocab_size=151936, subject_id='issuer B', model_id='fixture')
        other, _ = seal_body(self.body, other_profile, other_key, self.tok, completion_kind='synthetic_fixture')
        record_issuance(self.path, other_profile, other, other.to_bytes())
        self.assertEqual({m['subject_id'] for m in self.query(self.body)['matches']}, {'issuer A', 'issuer B'})
        self.change_stored_wire(other.to_bytes())
        query = self.query(self.body)
        self.assertEqual(query['outcomes'], {'verified': 1, 'credential_rejected': 1})
        self.assertEqual(query['matches'][0]['subject_id'], 'issuer B')
        by_id = verify_text(self.path, self.body, self.tok, credential_id=self.doc)
        self.assertTrue(by_id['credential_found'])
        self.assertEqual(by_id['outcomes'], {'credential_rejected': 1})
        self.assertEqual(by_id['matches'], [])
