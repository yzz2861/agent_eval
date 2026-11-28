import hashlib
import json
import os

import pytest

import pgpy
from pgpy.constants import (CompressionAlgorithm, HashAlgorithm, KeyFlags,
                            PubKeyAlgorithm, SymmetricKeyAlgorithm)
from pgpy.signoff import (ApprovalPolicy, Artifact, ReleasePackage,
                          SignatureMaterial, SignoffStatus, main)


def _new_key(uid):
    key = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    key.add_uid(pgpy.PGPUID.new(uid, email=uid.replace(' ', '').lower() + '@example.com'),
                usage={KeyFlags.Sign, KeyFlags.Certify},
                hashes=[HashAlgorithm.SHA256],
                ciphers=[SymmetricKeyAlgorithm.AES256],
                compression=[CompressionAlgorithm.ZLIB])
    return key


@pytest.fixture(scope='module')
def keys():
    return {'release': _new_key('Release Bot'), 'docs': _new_key('Docs Reviewer')}


def _write(path, value):
    mode = 'wb' if isinstance(value, (bytes, bytearray)) else 'w'
    kwargs = {} if mode == 'wb' else {'encoding': 'utf-8'}
    with open(str(path), mode, **kwargs) as file:
        file.write(value)
    return str(path)


def _write_key(tmp_path, name, key):
    return _write(tmp_path / name, str(key.pubkey))


def _base_artifacts():
    return [Artifact('firmware.bin', role='binary', path='firmware.bin',
                     clauses=['integrity', 'provenance']),
            Artifact('install-guide.pdf', role='manual', path='install-guide.pdf',
                     clauses=['accuracy'])]


def _base_policies():
    return [ApprovalPolicy('release-integrity', purpose='release',
                           applies_to=['role:binary'],
                           clauses=['integrity', 'provenance']),
            ApprovalPolicy('manual-accuracy', purpose='manual-approval',
                           applies_to=['role:manual'], clauses=['accuracy'])]


def _build_release(tmp_path, keys, include_manual=True):
    firmware = _write(tmp_path / 'firmware.bin', b'firmware bytes')
    manual = _write(tmp_path / 'install-guide.pdf', b'guide bytes')
    release_key = _write_key(tmp_path, 'release.key.asc', keys['release'])
    docs_key = _write_key(tmp_path, 'docs.key.asc', keys['docs'])

    artifacts = _base_artifacts()
    policies = _base_policies()
    skeleton = ReleasePackage('acme-1.0', artifacts=artifacts, policies=policies)
    declarations = skeleton.canonical_manifest_bytes()

    release_sig = keys['release'].sign(
        declarations,
        notation={'approval-purpose': 'release', 'approval-covers': '*'})
    release_sig_path = _write(tmp_path / 'release.sig.asc', str(release_sig))
    signatures = [{'subject': 'manifest',
                   'signature': os.path.basename(release_sig_path),
                   'key': os.path.basename(release_key),
                   'purpose': 'release',
                   'covers': ['*']}]

    if include_manual:
        manual_sig = keys['docs'].sign(
            open(manual, 'rb').read(),
            notation={'approval-purpose': 'manual-approval',
                      'approval-covers': 'install-guide.pdf'})
        manual_sig_path = _write(tmp_path / 'manual.sig.asc', str(manual_sig))
        signatures.append({'subject': 'install-guide.pdf',
                           'signature': os.path.basename(manual_sig_path),
                           'key': os.path.basename(docs_key),
                           'purpose': 'manual-approval',
                           'covers': ['install-guide.pdf']})

    manifest = {'name': 'acme-1.0',
                'artifacts': [artifact.to_dict() for artifact in artifacts],
                'policies': [policy.to_dict() for policy in policies],
                'signatures': signatures}
    manifest_path = _write(tmp_path / 'release.json', json.dumps(manifest, indent=2))
    return ReleasePackage.from_manifest(manifest_path), firmware, manual


def test_static_parse_extracts_metadata_and_verifies(tmp_path, keys):
    subject = b'declared release content'
    signature = keys['release'].sign(
        subject,
        notation={'approval-purpose': 'release', 'approval-covers': 'firmware.bin',
                  'approval-clauses': 'integrity,provenance'})
    _write(tmp_path / 'release.key.asc', str(keys['release'].pubkey))
    signature_path = _write(tmp_path / 'release.sig.asc', str(signature))
    subject_path = _write(tmp_path / 'firmware.bin', subject)

    material = SignatureMaterial.from_files(subject_path, signature_path)

    assert material.purpose == 'release'
    assert material.covers == {'firmware.bin'}
    assert material.clauses == ('integrity', 'provenance')
    assert material.signer == keys['release'].fingerprint.keyid
    assert material.subject_digest
    assert material.verify()['cryptographically_valid'] is True
    assert material.to_dict()['verified'] is True


def test_existing_release_signature_material_is_parsed_statically():
    material = SignatureMaterial.from_files(
        'tests/testdata/signatures/ubuntu-precise.subj',
        'tests/testdata/signatures/ubuntu-precise.sig.asc',
        key_path='tests/testdata/signatures/ubuntu-precise.key.asc',
        purpose='release', covers={'*'})

    assert material.signer == '40976EAF437D05B5'
    assert material.signature_type == 'BinaryDocument'
    assert material.subject_digest
    assert material.verify()['cryptographically_valid'] is True


def test_manifest_receipt_is_satisfied_and_renderable(tmp_path, keys):
    package, _, _ = _build_release(tmp_path, keys)
    receipt = package.evaluate()

    assert receipt.status == SignoffStatus.SATISFIED
    assert receipt
    assert all(artifact.status == SignoffStatus.SATISFIED for artifact in receipt.artifacts)

    text = receipt.render_text()
    assert 'firmware.bin' in text
    assert 'install-guide.pdf' in text
    assert '已满足' in text

    html = receipt.render_html()
    assert 'install-guide.pdf' in html
    assert '<table>' in html

    payload = json.loads(receipt.to_json())
    assert payload['status'] == 'satisfied'
    assert len(payload['artifacts']) == 2


def test_missing_manual_signature_names_component_and_purpose(tmp_path, keys):
    package, _, _ = _build_release(tmp_path, keys, include_manual=False)
    receipt = package.evaluate()

    assert receipt.status == SignoffStatus.MISSING
    manual = next(item for item in receipt.artifacts if item.artifact.id == 'install-guide.pdf')
    assert manual.status == SignoffStatus.MISSING
    assert manual.missing_purposes == ['manual-approval']
    assert manual.missing_signoffs[0].policy == 'manual-accuracy'

    text = receipt.render_text()
    assert 'install-guide.pdf' in text
    assert 'manual-approval' in text
    assert 'manual-accuracy' in text


def test_split_invalidates_package_signature_and_recomputes(tmp_path, keys):
    package, _, _ = _build_release(tmp_path, keys)
    assert package.evaluate().status == SignoffStatus.SATISFIED

    split = package.split(['firmware.bin'])
    receipt = split.evaluate()

    assert receipt.status == SignoffStatus.MISSING
    firmware = next(item for item in receipt.artifacts if item.artifact.id == 'firmware.bin')
    assert firmware.status == SignoffStatus.MISSING
    assert firmware.missing_purposes == ['release']
    assert any(material.status == SignoffStatus.STALE for material in receipt.materials)


def test_merge_keeps_artifact_signatures_but_drops_stale_package_signatures(tmp_path, keys):
    package, _, _ = _build_release(tmp_path, keys)
    split = package.split(['firmware.bin'])
    merged = package.merge(split)
    receipt = merged.evaluate()

    firmware = next(item for item in receipt.artifacts if item.artifact.id == 'firmware.bin')
    manual = next(item for item in receipt.artifacts if item.artifact.id == 'install-guide.pdf')
    assert firmware.status == SignoffStatus.MISSING
    assert manual.status == SignoffStatus.SATISFIED
    assert len(receipt.unattributed) >= 2


def test_unknown_policy_material_is_pending_confirmation(tmp_path, keys):
    subject = _write(tmp_path / 'notes.txt', b'notes')
    signature = keys['docs'].sign(b'notes', notation={'approval-purpose': 'mystery'})
    signature_path = _write(tmp_path / 'notes.sig.asc', str(signature))
    key_path = _write(tmp_path / 'docs.key.asc', str(keys['docs'].pubkey))

    material = SignatureMaterial.from_files(subject, signature_path, key_path=key_path,
                                            covers={'notes.txt'})
    artifact = Artifact('notes.txt', role='readme', path='notes.txt', clauses=['review'])
    package = ReleasePackage('notes-1.0', artifacts=[artifact], materials=[material])
    receipt = package.evaluate()

    assert receipt.status == SignoffStatus.PENDING
    assert receipt.artifacts[0].status == SignoffStatus.PENDING
    assert receipt.materials[0].status == SignoffStatus.PENDING
    assert receipt.materials[0].reason == 'no matching approval policy'
    assert '待确认' in receipt.render_text()


def test_invalid_and_stale_material_are_not_counted(tmp_path, keys):
    signature = keys['docs'].sign(b'original bytes',
                                  notation={'approval-purpose': 'release'})
    signature_path = _write(tmp_path / 'tampered.sig.asc', str(signature))
    key_path = _write(tmp_path / 'release.key.asc', str(keys['docs'].pubkey))

    tampered = SignatureMaterial.from_files(_write(tmp_path / 'firmware.bin', b'tampered'),
                                            signature_path, key_path=key_path,
                                            covers={'firmware.bin'}, purpose='release')
    artifact = Artifact('firmware.bin', role='binary', path='firmware.bin',
                        digest=hashlib.sha256(b'original bytes').hexdigest(), clauses=['integrity'])
    policy = ApprovalPolicy('release', purpose='release', applies_to=['role:binary'],
                            clauses=['integrity'])
    receipt = ReleasePackage('invalid-1.0', [artifact], [policy], [tampered]).evaluate()

    assert tampered.verify()['status'] == SignoffStatus.INVALID
    assert receipt.status == SignoffStatus.INVALID
    assert receipt.artifacts[0].clauses[0].status == SignoffStatus.INVALID

    stale_artifact = Artifact('firmware.bin', role='binary', path='firmware.bin',
                              digest=hashlib.sha256(b'different bytes').hexdigest(),
                              clauses=['integrity'])
    stale_material = tampered.clone(label='stale')
    stale_material.subject = b'original bytes'
    stale_material._verification = None
    stale_receipt = ReleasePackage('stale-1.0', [stale_artifact], [policy], [stale_material]).evaluate()
    assert stale_material.verify()['status'] == SignoffStatus.SATISFIED
    assert stale_receipt.materials[0].status == SignoffStatus.STALE
    assert stale_receipt.status == SignoffStatus.MISSING


def test_sidecar_metadata_supplies_purpose_and_covers(tmp_path, keys):
    subject = b'manual body'
    subject_path = _write(tmp_path / 'install-guide.pdf', subject)
    signature = keys['docs'].sign(subject)
    signature_path = _write(tmp_path / 'manual.sig.asc', str(signature))
    _write(tmp_path / 'manual.sig.json',
           json.dumps({'purpose': 'manual-approval', 'covers': ['install-guide.pdf']}))
    _write(tmp_path / 'docs.key.asc', str(keys['docs'].pubkey))

    material = SignatureMaterial.from_files(subject_path, signature_path)

    assert material.purpose == 'manual-approval'
    assert material.covers == {'install-guide.pdf'}
    assert material.verify()['cryptographically_valid'] is True


def test_cli_evaluate_and_split_round_trip(tmp_path, keys, capsys):
    package, _, _ = _build_release(tmp_path, keys)
    manifest_path = str(tmp_path / 'release.json')

    assert main(['evaluate', manifest_path, '--format', 'json']) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload['status'] == 'satisfied'

    output_path = str(tmp_path / 'split.json')
    assert main(['split', manifest_path, '--keep', 'firmware.bin',
                 '--output', output_path, '--format', 'json']) == 0
    capsys.readouterr()

    reloaded = ReleasePackage.from_manifest(output_path)
    receipt = reloaded.evaluate()
    assert receipt.status == SignoffStatus.MISSING
    assert any(material.status == SignoffStatus.STALE for material in receipt.materials)
