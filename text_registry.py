"""Trusted SQLite registry. Only issuance/import writes; plaintext queries open read-only."""
from collections import Counter, deque
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from chain_watermark import MAX_FILE_BYTES, Packet, verify_bytes
from hidden_tail import Profile, canonical


def body_hash(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def registry_path(args):
    if getattr(args, 'registry', None):
        return Path(args.registry).expanduser()
    # Direct benchmark callers can supply a data directory without CLI key settings.
    directory = Path(args.key_dir).resolve().parent if getattr(args, 'key_dir', None) else Path(args.data)
    return directory / 'credentials.sqlite3'


def record_issuance(path, profile, packet, wire):
    """Privileged caller has locally signed the packet or verified an archive against a trusted profile."""
    ctx = packet.context
    profile.check_context(ctx)
    body = packet.body
    lengths = [len(f['body']) for f in packet.frames if f['kind'] == 'data']
    doc = ctx['document_id']
    fields = (profile.profile_id, body_hash(body), len(body), json.dumps(lengths), wire)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=30)) as db, db:
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS profiles (id TEXT PRIMARY KEY, config BLOB NOT NULL)')
        db.execute('''CREATE TABLE IF NOT EXISTS documents
            (id TEXT PRIMARY KEY, profile TEXT NOT NULL REFERENCES profiles(id),
             digest TEXT NOT NULL, chars INTEGER NOT NULL, boundaries TEXT NOT NULL, wire BLOB NOT NULL)''')
        db.execute('CREATE INDEX IF NOT EXISTS by_digest ON documents(digest)')
        db.execute('CREATE INDEX IF NOT EXISTS by_length ON documents(chars)')
        db.execute('INSERT INTO profiles VALUES (?,?) ON CONFLICT(id) DO NOTHING',
                   (profile.profile_id, canonical(profile.data)))
        cur = db.execute('INSERT INTO documents VALUES (?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING', (doc, *fields))
        if not cur.rowcount:
            previous = db.execute('SELECT profile,digest,chars,boundaries,wire FROM documents WHERE id=?',
                                  (doc,)).fetchone()
            if previous != fields:
                raise ValueError('Conflicting credential for registered document ID')
    return doc


def confirmed(report, doc, profile, digest):
    return (report['accepted'] and report['terminal_received'] and report['document_id'] == doc
            and report['subject_mapping'] == dict(verified=True, subject_id=profile.data['subject_id'])
            and body_hash(report['recovered_text']) == digest)


# Retrieval budget in Unicode characters. Independent of RPPH's per-block bit radius.
EDIT_LIMIT = 2


def edit_path(original, submitted):
    """Shortest edit script within EDIT_LIMIT; positions refer to the original text."""
    if original == submitted:
        return ()
    if abs(len(original) - len(submitted)) > EDIT_LIMIT:
        return None
    queue = deque([(0, 0, ())])
    seen = set()
    while queue:
        i, j, edits = queue.popleft()
        while i < len(original) and j < len(submitted) and original[i] == submitted[j]:
            i += 1
            j += 1
        if i == len(original) and j == len(submitted):
            return edits
        if len(edits) >= EDIT_LIMIT or (i, j) in seen:
            continue
        seen.add((i, j))
        if i < len(original) and j < len(submitted):
            queue.append((i+1, j+1, edits + ((i, 0),)))
        if i < len(original):
            queue.append((i+1, j, edits + ((i, -1),)))
        if j < len(submitted):
            queue.append((i, j+1, edits + ((i, 1),)))
    return None


def describe_submission_failure(checked, evidence, blocks, profile, tok):
    failed_block = next((block for block in checked['blocks'] if not block['accepted']), None)
    if failed_block is None:
        status = 'registered_document_mismatch' if checked['accepted'] else checked['status']
        return dict(status=status)
    index = failed_block['block_index']
    reference_ids = tok.encode(evidence['blocks'][index]['recovered_text'], add_special_tokens=False)
    submitted_ids = tok.encode(blocks[index]['body'], add_special_tokens=False)
    # Each token ID occupies the same number of bits, followed by identical zero padding.
    bit_distance = None
    if len(reference_ids) == len(submitted_ids):
        bit_distance = sum((left ^ right).bit_count() for left, right in zip(reference_ids, submitted_ids))
    return dict(status=failed_block['status'], block_index=index,
                signature_verified=failed_block['signature_stage']['verified'],
                reference_token_count=len(reference_ids), submitted_token_count=len(submitted_ids),
                feature_bit_distance=bit_distance, rpph_bit_limit=profile.rpph.max_substitutions)


def check_candidate(row, profile, submitted, tok, *, selected_by_id=False):
    doc, digest, boundaries, wire = row['id'], row['digest'], json.loads(row['boundaries']), row['wire']
    packet = Packet.from_bytes(wire)
    same_length = row['chars'] == len(submitted)
    # A length range only narrows the scan. Compare actual text before costly verification.
    # If the credential's DATA was damaged, search its authenticated recovered text below.
    pristine = body_hash(packet.body) == digest
    edits = edit_path(packet.body, submitted) if pristine else None
    if not selected_by_id and pristine and not same_length and edits is None:
        return 'outside_edit_range', None, None, None, None
    # Independently authenticate the transported credential (including its own DATA bodies).
    evidence = verify_bytes(wire, profile, tok)
    if not confirmed(evidence, doc, profile, digest):
        return 'credential_rejected', None, None, None, ('stored_credential', evidence)
    if not pristine:
        edits = edit_path(evidence['recovered_text'], submitted)
        if not selected_by_id and not same_length and edits is None:
            return 'outside_edit_range', None, None, None, None
    distance = len(edits) if edits is not None else None
    blocks = [f for f in packet.frames if f['kind'] == 'data']
    if (len(boundaries) != len(blocks) or not all(type(n) is int and n > 0 for n in boundaries)
            or sum(boundaries) != row['chars']):
        return 'credential_rejected', None, None, None, None
    if len(blocks) > 1 and not same_length and edits is None:
        return 'submitted_text_rejected', None, distance, dict(status='block_alignment_failed'), None
    original_end = offset = 0
    changed = False
    for index, (frame, length) in enumerate(zip(blocks, boundaries)):
        original_end += length
        end = original_end
        if index == len(blocks) - 1:
            end = len(submitted)
        elif not same_length:
            # Move boundaries, never delete/replace user characters with reference characters.
            end += sum(delta for pos, delta in edits if pos < original_end)
        fragment = submitted[offset:end]
        if not fragment:
            failure = dict(status='empty_submitted_block', block_index=index)
            return 'submitted_text_rejected', None, distance, failure, None
        if fragment != frame['body']:
            changed = True
        frame['body'] = fragment
        offset = end
    # Only if all DATA slices already equal the user's input is the first check identical.
    checked = evidence
    if changed:
        try:
            submitted_wire = packet.to_bytes()
        except ValueError:
            return 'submitted_text_rejected', None, distance, dict(status='submitted_packet_invalid'), None
        checked = verify_bytes(submitted_wire, profile, tok)
    if not confirmed(checked, doc, profile, digest):
        failure = describe_submission_failure(checked, evidence, blocks, profile, tok) if selected_by_id else None
        return 'submitted_text_rejected', None, distance, failure, ('submitted_text', checked)
    match = dict(
        document_id=doc, subject_id=profile.data['subject_id'], profile_id=profile.profile_id,
        recovered_text=checked['recovered_text'], blocks_verified=checked['blocks_verified'],
        submitted_feature_bits_recovered=sum(
            b.get('recovered_feature_bit_changes', 0) for b in checked['blocks']),
        credential_feature_bits_recovered=sum(
            b.get('recovered_feature_bit_changes', 0) for b in evidence['blocks']),
        credential_bch_bits_corrected=sum(
            b['prc_receiver'].get('BCH_corrected_bits', 0) for b in evidence['blocks']))
    return 'verified', match, distance, None, ('submitted_text', checked)


def verify_text(path, submitted, tok, *, credential_id=None, include_details=False):
    if not submitted or len(submitted.encode('utf-8')) > MAX_FILE_BYTES:
        raise ValueError('Empty or oversized submitted text')
    selected_by_id = credential_id is not None
    if selected_by_id:
        credential_id = credential_id.strip().lower()
        if not re.fullmatch('[0-9a-f]{32}', credential_id):
            raise ValueError('Credential ID must be 32 hexadecimal characters')
    digest = body_hash(submitted)
    matches, nearby, counts, profiles = [], [], Counter(), {}
    candidate_reports = []
    failure = None
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')  # one registry snapshot for lookup, profile loading, and verification
        if selected_by_id:
            row = db.execute('SELECT * FROM documents WHERE id=?', (credential_id,)).fetchone()
            if row is None:
                return dict(accepted=False, status='credential_not_found', candidates=0,
                            outcomes={}, matches=[], nearby_credentials=[],
                            lookup_mode='credential_id', credential_id=credential_id, credential_found=False)
            exact = row['digest'] == digest
            rows = (row,)
        else:
            exact = db.execute('SELECT 1 FROM documents WHERE digest=? LIMIT 1', (digest,)).fetchone()
            if exact:
                rows = db.execute('SELECT * FROM documents WHERE digest=? ORDER BY id', (digest,))
            else:
                rows = db.execute('SELECT * FROM documents WHERE chars BETWEEN ? AND ? ORDER BY id',
                                  (len(submitted)-EDIT_LIMIT, len(submitted)+EDIT_LIMIT))
        for row in rows:
            try:
                pid = row['profile']
                if pid not in profiles:
                    config = db.execute('SELECT config FROM profiles WHERE id=?', (pid,)).fetchone()
                    if config is None:
                        raise ValueError('Unregistered profile')
                    profile = Profile.load(json.loads(config[0]))
                    if profile.profile_id != pid:
                        raise ValueError('Profile fingerprint differs from registered ID')
                    profile.check_tokenizer(tok)
                    profiles[pid] = profile
                status, match, distance, failure, trace = check_candidate(
                    row, profiles[pid], submitted, tok, selected_by_id=selected_by_id)
            except (ValueError, KeyError, IndexError, TypeError, OverflowError):
                status, match, distance, failure, trace = 'credential_rejected', None, None, None, None
            if status == 'outside_edit_range':
                continue
            if include_details:
                stage, receiver = trace if trace else (None, None)
                if receiver is not None and status != 'verified':
                    # Full text is only released after the submitted document authenticates.
                    receiver = dict(receiver, recovered_text=None,
                                    blocks=[dict(block, recovered_text=None) for block in receiver['blocks']])
                candidate_reports.append(dict(credential_id=row['id'], outcome=status, receiver_stage=stage,
                                              receiver=receiver, submitted_text_failure=failure))
            if distance is not None:
                nearby.append(dict(document_id=row['id'], character_edits=distance,
                                   submitted_text_verified=match is not None))
            counts[status] += 1
            if match is not None:
                matches.append(match)
    status = 'no_candidate' if not counts else 'no_verified_match'
    if matches:
        status = 'exact_text_match' if exact else 'bounded_recovery_match'
    report = dict(accepted=bool(matches), status=status, candidates=sum(counts.values()),
                  outcomes=dict(counts), matches=matches,
                  nearby_credentials=sorted(nearby, key=lambda item: (item['character_edits'], item['document_id'])))
    if selected_by_id:
        report.update(lookup_mode='credential_id', credential_id=credential_id, credential_found=True)
        if failure is not None:
            report['submitted_text_failure'] = failure
    if include_details:
        report['candidate_reports'] = candidate_reports
    return report
