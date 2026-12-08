import copy
import io
import unittest
from hidden_tail import FixtureTokenizer, create_profile, Packet as BlockPacket
from chain_watermark import (Packet, ChainReceiver, seal_body, verify_bytes,
                             verify_stream, split_body, MAGIC, encode_frame)


class ChainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tok = FixtureTokenizer()
        cls.profile, cls.private = create_profile(cls.tok, vocab_size=151936,
            subject_id='chain-test', model_id='byte-fixture')
        cls.body = 'Block authentication test. ' * 4
        cls.packet, _ = seal_body(cls.body, cls.profile, cls.private, cls.tok,
            completion_kind='synthetic_fixture', block_tokens=32)

    def verify(self, frames=None):
        return verify_bytes(Packet(frames or self.packet.frames).to_bytes(), self.profile, self.tok)

    def test_delayed_layout(self):
        self.assertIsNone(self.packet.frames[0]['auth'])
        for i, frame in enumerate(self.packet.frames[1:]):
            self.assertEqual(frame['auth']['context']['chain']['index'], i)
        self.assertEqual(self.packet.frames[-1]['kind'], 'end')
        self.assertEqual(self.packet.frames[-1]['body'], '')

    def test_clean_all_blocks(self):
        report = self.verify()
        self.assertTrue(report['accepted'], report)
        self.assertEqual(report['recovered_text'], self.body)
        self.assertEqual(report['blocks_verified'], len(self.packet.frames)-1)

    def test_incremental_receiver(self):
        r = ChainReceiver(self.profile, self.tok)
        self.assertIsNone(r.feed(self.packet.frames[0]))
        self.assertFalse(r.finish()['accepted'])
        for frame in self.packet.frames[1:-1]:
            self.assertTrue(r.feed(frame)['accepted'])
            self.assertFalse(r.finish()['accepted'])
        self.assertTrue(r.feed(self.packet.frames[-1])['accepted'])
        self.assertTrue(r.finish()['accepted'])

    def test_each_block_far_corruption_rejects(self):
        for i in range(len(self.packet.frames)-1):
            with self.subTest(i=i):
                frames = copy.deepcopy(self.packet.frames)
                frames[i]['body'] = 'Z' * len(frames[i]['body'])
                self.assertFalse(self.verify(frames)['accepted'])

    def test_small_content_change_recovered(self):
        frames = copy.deepcopy(self.packet.frames)
        frames[0]['body'] = 'C' + frames[0]['body'][1:]  # B xor C is 1 bit
        result = self.verify(frames)
        self.assertTrue(result['accepted'], result)
        self.assertEqual(result['recovered_text'], self.body)
        self.assertEqual(result['blocks'][0]['recovered_feature_bit_changes'], 1)

    def test_18_bit_content_change(self):
        frames = copy.deepcopy(self.packet.frames)
        text = frames[0]['body']
        frames[0]['body'] = ''.join(chr(ord(c) ^ 1) for c in text[:18]) + text[18:]
        result = self.verify(frames)
        self.assertTrue(result['accepted'], result)
        self.assertEqual(result['blocks'][0]['recovered_feature_bit_changes'], 18)

    def test_19_bit_content_change_rejects(self):
        frames = copy.deepcopy(self.packet.frames)
        text = frames[0]['body']
        frames[0]['body'] = ''.join(chr(ord(c) ^ 1) for c in text[:19]) + text[19:]
        self.assertFalse(self.verify(frames)['accepted'])

    def test_bch_tail_noise(self):
        frames = copy.deepcopy(self.packet.frames)
        word = list(frames[1]['auth']['word'])
        positions = [i for i, source in enumerate(self.profile.codec.permutation)
                     if source >= self.profile.codec.seed_prc.codeword_bits]
        for pos in positions[:190]:
            word[pos] = '1' if word[pos] == '0' else '0'
        frames[1]['auth']['word'] = ''.join(word)
        self.assertTrue(self.verify(frames)['accepted'])

    def test_truncation_at_each_boundary(self):
        for count in range(len(self.packet.frames)):
            wire = MAGIC + b''.join(encode_frame(f) for f in self.packet.frames[:count])
            self.assertFalse(verify_bytes(wire, self.profile, self.tok)['accepted'])
        wire = self.packet.to_bytes()
        for removed in (1, 4, 20):
            self.assertFalse(verify_bytes(wire[:-removed], self.profile, self.tok)['accepted'])

    def test_delete_duplicate_reorder(self):
        for mutation in ('delete', 'duplicate', 'swap'):
            frames = copy.deepcopy(self.packet.frames)
            if mutation == 'delete':
                frames.pop(1)
            elif mutation == 'duplicate':
                frames.insert(1, copy.deepcopy(frames[0]))
            else:
                frames[1], frames[2] = frames[2], frames[1]
            self.assertFalse(self.verify(frames)['accepted'])

    def test_cross_document_splice(self):
        other, _ = seal_body(self.body, self.profile, self.private, self.tok,
            completion_kind='synthetic_fixture', block_tokens=32)
        frames = copy.deepcopy(self.packet.frames)
        frames[2]['auth'] = other.frames[2]['auth']
        self.assertFalse(self.verify(frames)['accepted'])

    def test_signed_metadata_forgery(self):
        for field in ('index', 'count'):
            frames = copy.deepcopy(self.packet.frames)
            frames[1]['auth']['context']['chain'][field] += 1
            self.assertFalse(self.verify(frames)['accepted'])

    def test_trailing_data_rejects(self):
        for suffix in (b'x', encode_frame(self.packet.frames[0]), encode_frame(self.packet.frames[-1])):
            self.assertFalse(verify_bytes(self.packet.to_bytes()+suffix, self.profile, self.tok)['accepted'])

    def test_single_block_terminal(self):
        packet, _ = seal_body('hi', self.profile, self.private, self.tok, completion_kind='imported_text')
        self.assertEqual(len(packet.frames), 2)
        self.assertTrue(verify_bytes(packet.to_bytes(), self.profile, self.tok)['accepted'])

    def test_unicode_boundaries(self):
        body = '你好，链式认证🙂。' * 3
        blocks = split_body(body, self.tok, 16)
        self.assertEqual(''.join(blocks), body)
        self.assertTrue(all(len(self.tok.encode(b)) <= 16 for b in blocks))
        packet, _ = seal_body(body, self.profile, self.private, self.tok,
                             completion_kind='imported_text', block_tokens=16)
        self.assertTrue(verify_bytes(packet.to_bytes(), self.profile, self.tok)['accepted'])

    def test_short_network_reads(self):
        class ShortReads(io.BytesIO):
            def read(self, count=-1):
                return super().read(min(count, 7) if count >= 0 else 7)
        report = verify_stream(ShortReads(self.packet.to_bytes()), self.profile, self.tok)
        self.assertTrue(report['accepted'])

    def test_wrong_expected_document(self):
        report = verify_stream(io.BytesIO(self.packet.to_bytes()), self.profile, self.tok,
                               expected_document_id='0'*32)
        self.assertFalse(report['accepted'])

    def test_missing_or_destroyed_signature(self):
        for word in (None, '0'*self.profile.codec.codeword_bits):
            frames = copy.deepcopy(self.packet.frames)
            if word is None:
                frames[1]['auth'] = None
            else:
                frames[1]['auth']['word'] = word
            self.assertFalse(self.verify(frames)['accepted'])

    def test_recovered_signature_is_real_ed25519_signature(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from hidden_tail import signature_message
        report = self.verify()
        for block in report['blocks']:
            recovery = block['signature_recovery']
            self.assertTrue(recovery['recovered'])
            signature = bytes.fromhex(recovery['signature_hex'])
            self.assertEqual(len(signature), 64)
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.profile.data['ed25519_public_key'])).verify(
                signature, signature_message(recovery['signed_context'], recovery['signed_digest_bits']))

    def test_190_noise_restores_exact_signature_bytes(self):
        baseline = self.verify()['blocks']
        for target in (0, len(self.packet.frames)-2):
            frames = copy.deepcopy(self.packet.frames)
            word = list(frames[target+1]['auth']['word'])
            positions = [i for i, source in enumerate(self.profile.codec.permutation)
                         if source >= self.profile.codec.seed_prc.codeword_bits]
            for pos in positions[:190]:
                word[pos] = '1' if word[pos] == '0' else '0'
            frames[target+1]['auth']['word'] = ''.join(word)
            report = self.verify(frames)
            self.assertTrue(report['accepted'])
            self.assertEqual(report['blocks'][target]['signature_recovery']['signature_hex'],
                             baseline[target]['signature_recovery']['signature_hex'])

    def test_signature_recovered_even_if_content_fails(self):
        frames = copy.deepcopy(self.packet.frames)
        frames[0]['body'] += ' altered'
        report = self.verify(frames)
        self.assertFalse(report['accepted'])
        self.assertTrue(report['blocks'][0]['signature_recovery']['recovered'])
        self.assertTrue(report['blocks'][0]['signature_stage']['verified'])
        self.assertEqual(report['signatures_recovered'], 1)
        self.assertEqual(report['signatures_verified'], 1)

    def test_invalid_signature_is_not_exported_as_recovered(self):
        frames = copy.deepcopy(self.packet.frames)
        digest = self.profile.rpph.hash(self.profile.feature(self.tok.encode(frames[0]['body'])))
        frames[1]['auth']['word'] = self.profile.codec.encode(digest+'0'*512)
        report = self.verify(frames)
        self.assertFalse(report['accepted'])
        recovery = report['blocks'][0]['signature_recovery']
        self.assertFalse(recovery['recovered'])
        self.assertIsNone(recovery['signature_hex'])

    def test_pre_ecc_candidate_matches_clean_signature(self):
        report=self.verify()
        for block in report['blocks']:
            attempts=block['prc_receiver']['bch_attempts']
            chosen=next(a for a in attempts if a['post_ecc_signature_verified'])
            self.assertEqual(chosen['pre_ecc_signature_hex'],block['signature_recovery']['signature_hex'])
            self.assertTrue(chosen['pre_ecc_ed25519_valid'])

    def test_exact_190_signature_bit_errors_before_correction(self):
        frames=copy.deepcopy(self.packet.frames)
        offset=self.profile.codec.seed_prc.codeword_bits+self.profile.rpph.hash_bits
        positions=[i for i,source in enumerate(self.profile.codec.permutation) if offset<=source<offset+512]
        word=list(frames[1]['auth']['word'])
        for pos in positions[:190]:
            word[pos]='1' if word[pos]=='0' else '0'
        frames[1]['auth']['word']=''.join(word)
        report=self.verify(frames)
        self.assertTrue(report['accepted'])
        block=report['blocks'][0]
        chosen=next(a for a in block['prc_receiver']['bch_attempts'] if a['post_ecc_signature_verified'])
        before=bytes.fromhex(chosen['pre_ecc_signature_hex'])
        after=bytes.fromhex(block['signature_recovery']['signature_hex'])
        self.assertEqual(sum((a^b).bit_count() for a,b in zip(before,after)),190)
        self.assertEqual(block['prc_receiver']['BCH_corrected_bits'],190)
        self.assertFalse(chosen['pre_ecc_ed25519_valid'])

    def test_failed_191_signature_errors_retain_pre_ecc_candidate(self):
        baseline=bytes.fromhex(self.verify()['blocks'][0]['signature_recovery']['signature_hex'])
        frames=copy.deepcopy(self.packet.frames)
        offset=self.profile.codec.seed_prc.codeword_bits+self.profile.rpph.hash_bits
        positions=[i for i,source in enumerate(self.profile.codec.permutation) if offset<=source<offset+512]
        word=list(frames[1]['auth']['word'])
        for pos in positions[:191]:
            word[pos]='1' if word[pos]=='0' else '0'
        frames[1]['auth']['word']=''.join(word)
        report=self.verify(frames)
        self.assertFalse(report['accepted'])
        block=report['blocks'][0]
        self.assertFalse(block['signature_recovery']['recovered'])
        attempts=block['prc_receiver']['bch_attempts']
        self.assertTrue(attempts)
        distances=[sum((a^b).bit_count() for a,b in zip(baseline,bytes.fromhex(t['pre_ecc_signature_hex']))) for t in attempts]
        self.assertIn(191,distances)
        self.assertTrue(all(not t['post_ecc_signature_verified'] for t in attempts))
        self.assertTrue(all(t['input_bch_word_bits'] for t in attempts))

    def test_empty_body_and_invalid_budget(self):
        for body, budget in (('', 32), ('x', 0), ('x', 5587), ('你', 1)):
            with self.assertRaises(ValueError):
                seal_body(body, self.profile, self.private, self.tok,
                          completion_kind='imported_text', block_tokens=budget)

    def test_untrusted_profile_key(self):
        other, _ = create_profile(self.tok, vocab_size=151936, subject_id='other', model_id='byte')
        self.assertFalse(verify_bytes(self.packet.to_bytes(), other, self.tok)['accepted'])


if __name__ == '__main__':
    unittest.main()

