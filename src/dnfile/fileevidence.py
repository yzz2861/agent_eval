import hashlib
import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Union

from .enums import AssemblyHashAlgorithm, CorFileFlagsEnum


PathLike = Union[str, bytes, os.PathLike]
BytesLike = Union[bytes, bytearray, memoryview]
EvidenceValue = Union[BytesLike, PathLike, "FileEvidence"]
EvidenceMap = Mapping[str, EvidenceValue]


class FileEvidenceStatus(str, Enum):
    MATCHED = "matched"
    MISMATCHED = "mismatched"
    UNREADABLE = "unreadable"
    DUPLICATE_PATH = "duplicate_path"
    UNKNOWN_ALGORITHM = "unknown_algorithm"
    MISSING_EVIDENCE = "missing_evidence"
    INVALID_MANIFEST = "invalid_manifest"


class FileKind(str, Enum):
    METADATA = "metadata"
    RESOURCE = "resource"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class FileEvidence:
    """Explicit file content supplied by the caller."""

    data: Optional[BytesLike] = None
    path: Optional[Path] = None
    artifact_id: Optional[str] = None


@dataclass(frozen=True)
class FileEvidenceResult:
    """Hash verification result for one row in the File metadata table."""

    logical_name: str
    file_kind: FileKind
    algorithm: Optional[AssemblyHashAlgorithm]
    expected_hash: Optional[bytes]
    actual_hash: Optional[bytes]
    status: FileEvidenceStatus
    matched: bool
    path: Optional[Path] = None
    artifact_id: Optional[str] = None
    reason: Optional[str] = None
    row_index: Optional[int] = None
    metadata_row: Any = None


@dataclass(frozen=True)
class FileEvidenceReport:
    algorithm: Optional[AssemblyHashAlgorithm]
    results: List[FileEvidenceResult]
    unmatched_results: List[FileEvidenceResult] = field(default_factory=list)

    @property
    def matched(self) -> bool:
        return bool(self.results) and all(result.matched for result in self.results)


# Compatibility aliases for callers that use .NET table/report terminology.
FileTableEvidence = FileEvidence
FileTableEvidenceResult = FileEvidenceResult
FileTableEvidenceReport = FileEvidenceReport


def verify_file_evidence(assembly: Any, evidence: EvidenceMap) -> FileEvidenceReport:
    """
    Verify each File table row against evidence explicitly supplied by the caller.

    The verifier never searches the filesystem. Evidence keys are File table logical
    names, while bytes, paths, or FileEvidence instances provide the actual artifacts.
    """
    mdtables = _mdtables_from_assembly(assembly)
    if mdtables is None or not getattr(mdtables, "File", None):
        raise ValueError("assembly does not contain a File metadata table")

    file_rows = list(mdtables.File.rows)
    if not file_rows:
        raise ValueError("File metadata table contains no rows")

    normalized_evidence = _normalize_evidence(evidence)
    algorithm = _assembly_algorithm(mdtables)
    seen_paths = set()
    results = []

    for row_index, row in enumerate(file_rows):
        results.append(_verify_row(row, row_index, algorithm, normalized_evidence, seen_paths))

    return FileEvidenceReport(
        algorithm=algorithm,
        results=results,
        unmatched_results=[result for result in results if not result.matched],
    )


def verify_file_table(assembly: Any, evidence: EvidenceMap) -> FileEvidenceReport:
    return verify_file_evidence(assembly, evidence)


def _mdtables_from_assembly(assembly: Any) -> Optional[Any]:
    if hasattr(assembly, "mdtables"):
        return getattr(assembly, "mdtables")
    if hasattr(assembly, "net") and getattr(assembly, "net") is not None:
        return getattr(getattr(assembly, "net"), "mdtables", None)
    if hasattr(assembly, "File") and hasattr(assembly, "Assembly"):
        return assembly
    return None


def _assembly_algorithm(mdtables: Any) -> Optional[AssemblyHashAlgorithm]:
    assembly_table = getattr(mdtables, "Assembly", None)
    rows = getattr(assembly_table, "rows", None) if assembly_table is not None else None
    if not rows:
        return None

    algorithm = getattr(rows[0], "HashAlgId", None)
    if algorithm is None:
        raw_algorithm = getattr(getattr(rows[0], "struct", None), "HashAlgId", None)
        try:
            return AssemblyHashAlgorithm(raw_algorithm) if raw_algorithm is not None else None
        except ValueError:
            return None
    if isinstance(algorithm, AssemblyHashAlgorithm):
        return algorithm
    try:
        return AssemblyHashAlgorithm(int(algorithm))
    except (TypeError, ValueError):
        return None


def _normalize_evidence(evidence: EvidenceMap) -> Dict[str, FileEvidence]:
    if not isinstance(evidence, Mapping):
        raise ValueError("evidence must be a mapping of File table logical names")

    normalized = dict()
    for key, value in evidence.items():
        logical_name = _as_logical_name(key)
        normalized[logical_name] = _as_evidence(value)
    return normalized


def _as_logical_name(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8")
    raise ValueError("evidence keys must be File table logical names")


def _as_evidence(value: EvidenceValue) -> FileEvidence:
    if isinstance(value, FileEvidence):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return FileEvidence(data=value, artifact_id=_artifact_id(bytes(value)))

    path = _as_path(value)
    if path is None:
        raise ValueError("evidence values must be bytes, paths, or FileEvidence")
    return FileEvidence(path=path)


def _as_path(value: Any) -> Optional[Path]:
    if isinstance(value, Path):
        return value
    if isinstance(value, (str, os.PathLike)):
        return Path(value)
    if isinstance(value, bytes):
        try:
            return Path(os.fsdecode(value))
        except ValueError:
            return None
    return None


def _verify_row(
    row: Any,
    row_index: int,
    algorithm: Optional[AssemblyHashAlgorithm],
    evidence: Dict[str, FileEvidence],
    seen_paths: set,
) -> FileEvidenceResult:
    logical_name = _row_name(row)
    file_kind = _row_kind(row)
    expected_hash = _row_hash(row)
    common = {
        "logical_name": logical_name,
        "file_kind": file_kind,
        "algorithm": algorithm,
        "expected_hash": expected_hash,
        "actual_hash": None,
        "matched": False,
        "row_index": row_index,
        "metadata_row": row,
    }

    supplied = evidence.get(logical_name)
    if supplied is None:
        return FileEvidenceResult(
            status=FileEvidenceStatus.MISSING_EVIDENCE,
            reason="no explicit evidence was supplied for this File row",
            **common,
        )

    path = supplied.path
    if path is not None:
        path_key = str(path.resolve(strict=False))
        if path_key in seen_paths:
            return FileEvidenceResult(
                status=FileEvidenceStatus.DUPLICATE_PATH,
                path=path,
                artifact_id=supplied.artifact_id,
                reason="the same explicit path is used for more than one File row",
                **common,
            )
        seen_paths.add(path_key)

    if algorithm is None or algorithm == AssemblyHashAlgorithm.NONE:
        return FileEvidenceResult(
            status=FileEvidenceStatus.UNKNOWN_ALGORITHM,
            path=path,
            artifact_id=supplied.artifact_id,
            reason="Assembly HashAlgId does not identify a supported digest algorithm",
            **common,
        )

    digest_name = _digest_name(algorithm)
    if digest_name is None:
        return FileEvidenceResult(
            status=FileEvidenceStatus.UNKNOWN_ALGORITHM,
            path=path,
            artifact_id=supplied.artifact_id,
            reason="Assembly HashAlgId does not identify a supported digest algorithm",
            **common,
        )
    if not expected_hash:
        return FileEvidenceResult(
            status=FileEvidenceStatus.INVALID_MANIFEST,
            path=path,
            artifact_id=supplied.artifact_id,
            reason="File row does not contain an expected hash",
            **common,
        )

    try:
        data = _read_evidence(supplied)
    except OSError as exc:
        return FileEvidenceResult(
            status=FileEvidenceStatus.UNREADABLE,
            path=path,
            artifact_id=supplied.artifact_id,
            reason=str(exc),
            **common,
        )

    if data is None:
        return FileEvidenceResult(
            status=FileEvidenceStatus.UNREADABLE,
            path=path,
            artifact_id=supplied.artifact_id,
            reason="explicit evidence does not contain readable file content",
            **common,
        )

    try:
        actual_hash = hashlib.new(digest_name, data).digest()
    except (TypeError, ValueError):
        return FileEvidenceResult(
            status=FileEvidenceStatus.UNKNOWN_ALGORITHM,
            path=path,
            artifact_id=supplied.artifact_id,
            reason="Assembly HashAlgId does not identify a supported digest algorithm",
            **common,
        )
    artifact_id = supplied.artifact_id or _artifact_id(data)
    matched = actual_hash == expected_hash
    result_fields = dict(common)
    result_fields["actual_hash"] = actual_hash
    result_fields["matched"] = matched
    return FileEvidenceResult(
        status=FileEvidenceStatus.MATCHED if matched else FileEvidenceStatus.MISMATCHED,
        path=path,
        artifact_id=artifact_id,
        reason=None if matched else "computed digest does not match the File table hash",
        **result_fields,
    )


def _read_evidence(supplied: FileEvidence) -> Optional[bytes]:
    if supplied.data is not None:
        return bytes(supplied.data)
    if supplied.path is None:
        return None
    return supplied.path.read_bytes()


def _row_name(row: Any) -> str:
    name = getattr(row, "Name", None)
    if hasattr(name, "value"):
        name = getattr(name, "value")
    if name is None:
        name = getattr(getattr(row, "struct", None), "Name_StringIndex", "")
    if isinstance(name, bytes):
        return name.decode("utf-8", errors="replace")
    return str(name)


def _row_hash(row: Any) -> Optional[bytes]:
    hash_value = getattr(row, "HashValue", None)
    if hasattr(hash_value, "value_bytes"):
        hash_value = hash_value.value_bytes()
    elif hasattr(hash_value, "value") and isinstance(getattr(hash_value, "value"), bytes):
        hash_value = hash_value.value
    if hash_value is None:
        return None
    if isinstance(hash_value, bytes):
        return hash_value
    return bytes(hash_value)


def _row_kind(row: Any) -> FileKind:
    flags = getattr(row, "Flags", None)
    raw_flags = getattr(getattr(row, "struct", None), "Flags", None)
    if hasattr(flags, "ffContainsNoMetaData"):
        if flags.ffContainsNoMetaData:
            return FileKind.RESOURCE
        if flags.ffContainsMetaData:
            return FileKind.METADATA
    if raw_flags == CorFileFlagsEnum.ffContainsMetaData:
        return FileKind.METADATA
    if raw_flags == CorFileFlagsEnum.ffContainsNoMetaData:
        return FileKind.RESOURCE
    return FileKind.UNKNOWN


def _digest_name(algorithm: AssemblyHashAlgorithm) -> Optional[str]:
    return {
        AssemblyHashAlgorithm.MD5: "md5",
        AssemblyHashAlgorithm.SHA1: "sha1",
        AssemblyHashAlgorithm.SHA256: "sha256",
        AssemblyHashAlgorithm.SHA384: "sha384",
        AssemblyHashAlgorithm.SHA512: "sha512",
    }.get(algorithm)


def _artifact_id(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
