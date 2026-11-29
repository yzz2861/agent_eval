import hashlib
from types import SimpleNamespace

import pytest

import dnfile
from dnfile.enums import AssemblyHashAlgorithm


class FakeAssembly:
    def __init__(self, rows, algorithm=AssemblyHashAlgorithm.SHA256):
        assembly_row = SimpleNamespace(
            HashAlgId=algorithm,
            struct=SimpleNamespace(HashAlgId=int(algorithm)),
        )
        self.mdtables = SimpleNamespace(
            Assembly=SimpleNamespace(rows=[assembly_row]),
            File=SimpleNamespace(rows=rows),
        )


class FakePE:
    def __init__(self, mdtables):
        self.net = SimpleNamespace(mdtables=mdtables)


def file_row(name, data, metadata=False, algorithm=AssemblyHashAlgorithm.SHA256):
    digest_name = {
        AssemblyHashAlgorithm.MD5: "md5",
        AssemblyHashAlgorithm.SHA1: "sha1",
        AssemblyHashAlgorithm.SHA256: "sha256",
        AssemblyHashAlgorithm.SHA384: "sha384",
        AssemblyHashAlgorithm.SHA512: "sha512",
    }[algorithm]
    return SimpleNamespace(
        Name=name,
        Flags=SimpleNamespace(
            ffContainsMetaData=metadata,
            ffContainsNoMetaData=not metadata,
        ),
        HashValue=hashlib.new(digest_name, data).digest(),
        struct=SimpleNamespace(Name_StringIndex=1, Flags=0 if metadata else 1, HashValue_BlobIndex=1),
    )


def test_verifies_metadata_and_resource_evidence_by_declared_hash(tmp_path):
    metadata = b"BSJB tiny managed module"
    resource = b"short resource payload"
    metadata_path = tmp_path / "Dependency.netmodule"
    metadata_path.write_bytes(metadata)
    assembly = FakeAssembly([
        file_row("Dependency.netmodule", metadata, metadata=True),
        file_row("payload.bin", resource),
    ])

    report = dnfile.verify_file_evidence(assembly, {
        "Dependency.netmodule": metadata_path,
        "payload.bin": dnfile.FileEvidence(data=resource, artifact_id="caller-resource-1"),
    })

    assert report.algorithm == AssemblyHashAlgorithm.SHA256
    assert report.matched is True
    assert report.unmatched_results == []
    assert [result.logical_name for result in report.results] == [
        "Dependency.netmodule",
        "payload.bin",
    ]
    assert report.results[0].file_kind == dnfile.FileKind.METADATA
    assert report.results[0].path == metadata_path
    assert report.results[0].artifact_id == hashlib.sha256(metadata).hexdigest()
    assert report.results[1].file_kind == dnfile.FileKind.RESOURCE
    assert report.results[1].path is None
    assert report.results[1].artifact_id == "caller-resource-1"
    assert report.results[1].actual_hash == hashlib.sha256(resource).digest()


def test_path_and_caller_artifact_identity_remain_distinct(tmp_path):
    data = b"metadata with caller id"
    path = tmp_path / "Dependency.netmodule"
    path.write_bytes(data)
    assembly = FakeAssembly([file_row("Dependency.netmodule", data, metadata=True)])

    report = dnfile.verify_file_evidence(assembly, {
        "Dependency.netmodule": dnfile.FileEvidence(path=path, artifact_id="module-identity-1"),
    })

    result = report.results[0]
    assert result.matched is True
    assert result.path == path
    assert result.artifact_id == "module-identity-1"


def test_replaced_file_is_not_matched_and_keeps_independent_identity():
    expected = b"original module"
    replacement = b"replacement module"
    assembly = FakeAssembly([file_row("Dependency.netmodule", expected, metadata=True)])

    report = dnfile.verify_file_evidence(assembly, {
        "Dependency.netmodule": replacement,
    })

    assert report.matched is False
    result = report.results[0]
    assert result.status == dnfile.FileEvidenceStatus.MISMATCHED
    assert result.matched is False
    assert result.expected_hash == hashlib.sha256(expected).digest()
    assert result.actual_hash == hashlib.sha256(replacement).digest()
    assert result.artifact_id == hashlib.sha256(replacement).hexdigest()


def test_bytes_like_evidence_keeps_caller_artifact_identity():
    data = bytearray(b"resource bytes")
    assembly = FakeAssembly([file_row("payload.bin", bytes(data))])

    report = dnfile.verify_file_evidence(assembly, {"payload.bin": data})

    assert report.matched is True
    assert report.results[0].artifact_id == hashlib.sha256(bytes(data)).hexdigest()


def test_unknown_algorithm_never_matches_even_when_evidence_is_present():
    assembly = FakeAssembly(
        [file_row("Dependency.netmodule", b"module", metadata=True)],
        algorithm=AssemblyHashAlgorithm.SHA256,
    )
    assembly.mdtables.Assembly.rows[0].HashAlgId = 0x9999
    assembly.mdtables.Assembly.rows[0].struct.HashAlgId = 0x9999

    report = dnfile.verify_file_evidence(assembly, {"Dependency.netmodule": b"module"})

    assert report.algorithm is None
    assert report.matched is False
    assert report.results[0].status == dnfile.FileEvidenceStatus.UNKNOWN_ALGORITHM
    assert report.results[0].actual_hash is None


def test_accepts_dnpe_like_objects_and_direct_mdtables():
    rows = [file_row("payload.bin", b"payload")]
    mdtables = FakeAssembly(rows).mdtables

    pe_report = dnfile.verify_file_evidence(FakePE(mdtables), {"payload.bin": b"payload"})
    tables_report = dnfile.verify_file_evidence(mdtables, {"payload.bin": b"payload"})

    assert pe_report.matched is True
    assert tables_report.matched is True


def test_file_table_alias_uses_the_same_verifier():
    assembly = FakeAssembly([file_row("payload.bin", b"payload")])

    report = dnfile.verify_file_table(assembly, {"payload.bin": b"payload"})

    assert isinstance(report, dnfile.FileTableEvidenceReport)
    assert report.matched is True


def test_duplicate_explicit_paths_cannot_match(tmp_path):
    shared = tmp_path / "shared.bin"
    shared.write_bytes(b"shared bytes")
    assembly = FakeAssembly([
        file_row("first.bin", b"shared bytes"),
        file_row("second.bin", b"shared bytes"),
    ])

    report = dnfile.verify_file_evidence(assembly, {
        "first.bin": shared,
        "second.bin": tmp_path.joinpath("shared.bin"),
    })

    assert report.matched is False
    assert report.results[0].status == dnfile.FileEvidenceStatus.MATCHED
    assert report.results[1].status == dnfile.FileEvidenceStatus.DUPLICATE_PATH
    assert report.results[1].actual_hash is None


def test_unreadable_evidence_is_reported_without_searching(tmp_path):
    missing = tmp_path / "missing.netmodule"
    assembly = FakeAssembly([file_row("missing.netmodule", b"expected", metadata=True)])

    report = dnfile.verify_file_evidence(assembly, {"missing.netmodule": missing})

    assert report.matched is False
    assert report.results[0].status == dnfile.FileEvidenceStatus.UNREADABLE
    assert report.results[0].path == missing
    assert "missing.netmodule" in report.results[0].reason


def test_missing_evidence_and_missing_file_table_are_explicit_failures():
    assembly = FakeAssembly([file_row("payload.bin", b"payload")])

    report = dnfile.verify_file_evidence(assembly, {})
    assert report.matched is False
    assert report.results[0].status == dnfile.FileEvidenceStatus.MISSING_EVIDENCE

    assembly.mdtables.File = None
    with pytest.raises(ValueError, match="File metadata table"):
        dnfile.verify_file_evidence(assembly, {"payload.bin": b"payload"})
