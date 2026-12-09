"""
Unpack conda packages without using a temporary file.
"""

from __future__ import annotations

import bz2
import os
import os.path
import tarfile
import zipfile
from collections.abc import Generator, Iterable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

# acquire umask taking advantage of import system lock, instead of possibly in
# multiple threads at once.
UMASK = os.umask(0)
os.umask(UMASK)

try:
    import compression.zstd as zstd  # Python 3.14+
except ImportError:
    try:
        import backports.zstd as zstd
    except ImportError:
        import warnings

        warnings.warn(
            "zstd module could not be imported. Running without .conda support."
        )

        zstd = None


class CondaComponent(Enum):
    pkg = "pkg"
    info = "info"

    def __str__(self):
        return self.value


CONDA_COMPONENT_SUFFIX = ".tar.zst"


def _component_value(component: CondaComponent | str) -> str:
    if isinstance(component, CondaComponent):
        return component.value
    return str(component)


def _conda_component_name(component: CondaComponent | str, stem: str) -> str:
    return f"{_component_value(component)}-{stem}{CONDA_COMPONENT_SUFFIX}"


def _select_conda_component(
    zf: zipfile.ZipFile,
    component: CondaComponent | str,
    stem: str,
    package: str | os.PathLike[str],
) -> zipfile.ZipInfo:
    """Select the unique real component from a .conda central directory.

    Exact component names are preferred so supplementary files that merely
    share a component prefix cannot be mistaken for the compressed component.
    Only central-directory metadata is inspected; component bodies are not read.
    """
    component_value = _component_value(component)
    expected_name = _conda_component_name(component_value, stem)
    entries = zf.infolist()
    candidates = [entry for entry in entries if entry.filename == expected_name]

    if not candidates:
        compressed_candidates = [
            entry
            for entry in entries
            if entry.filename.startswith(f"{component_value}-{stem}")
            and entry.filename.endswith(CONDA_COMPONENT_SUFFIX)
        ]
        if len(compressed_candidates) == 1:
            candidates = compressed_candidates

    if not candidates:
        raise LookupError(f"didn't find {expected_name} component in {package}")

    if len(candidates) > 1:
        locations = ", ".join(
            f"central directory entry {index} "
            f"(local header offset {entry.header_offset})"
            for index, entry in enumerate(entries)
            if entry in candidates
        )
        raise LookupError(
            f"found {len(candidates)} duplicate {expected_name} components "
            f"in {package}; candidate locations: {locations}"
        )

    return candidates[0]


class TarfileNoSameOwner(tarfile.TarFile):
    def __init__(self, *args, umask: int | None = None, **kwargs):
        """Open an (uncompressed) tar archive `name'. `mode' is either 'r' to
        read from an existing archive, 'a' to append data to an existing
        file or 'w' to create a new file overwriting an existing one. `mode'
        defaults to 'r'.
        If `fileobj' is given, it is used for reading or writing data. If it
        can be determined, `mode' is overridden by `fileobj's mode.
        `fileobj' is not closed, when TarFile is closed.
        """
        super().__init__(*args, **kwargs)
        self.umask = umask if umask is not None else UMASK

    def chown(self, tarinfo, targetpath, numeric_owner):
        """
        Override chown to be a no-op, since we don't want to preserve ownership
        here. (tarfile.TarFile only lets us toggle all of (chown, chmod, mtime))
        """
        return

    def chmod(self, tarinfo, targetpath):
        """
        Set file permissions of targetpath according to tarinfo, respecting
        umask.
        """
        if tarinfo.mode is None:
            return

        try:
            os.chmod(targetpath, tarinfo.mode & (-1 & (~self.umask)))
        except OSError as e:
            raise tarfile.ExtractError("could not change mode") from e


def tar_generator(
    fileobj, tarfile_open=TarfileNoSameOwner.open, closefd=False, *, encoding="utf-8"
) -> Generator[tuple[tarfile.TarFile, tarfile.TarInfo]]:
    """
    Yield (tar, member) from fileobj.

    Args:
        fileobj: file-like object

        encoding: "utf-8" passed to TarFile.open(); can be changed for testing.
    """
    # tarfile will not close fileobj because _extfileobj is True
    # caller should take care to close files all the way back to the http request...
    try:
        with tarfile_open(fileobj=fileobj, mode="r|", encoding=encoding) as tar:
            for member in tar:
                yield tar, member
    finally:
        if closefd:
            fileobj.close()


def stream_conda_info(
    filename, fileobj=None, *, zf: zipfile.ZipFile | None = None
) -> Generator[tuple[tarfile.TarFile, tarfile.TarInfo]]:
    """
    Yield members from conda's embedded info/ tarball.

    For .tar.bz2 packages, yield all members.

    Yields (tar, member) tuples. You must only use the current member to
    prevent tar seeks and scans.

    To extract to disk, it's possible to call ``tar.extractall(path)`` on the
    first result and then ignore the rest of this generator. ``extractall`` takes
    care of some directory permissions/mtime issues, compared to ``extract`` or
    writing out the file objects yourself.
    """
    component = "info"
    return stream_conda_component(filename, fileobj, component, zf=zf)


def stream_conda_component(
    filename,
    fileobj=None,
    component: CondaComponent | str = CondaComponent.pkg,
    *,
    encoding="utf-8",
    zf: zipfile.ZipFile | None = None,
) -> Generator[tuple[tarfile.TarFile, tarfile.TarInfo]]:
    """
    Yield members from .conda's embedded {component}- tarball. "info" or "pkg".

    For .tar.bz2 packages, yield all members.

    Yields (tar, member) tuples. You must only use the current member to
    prevent tar seeks and scans.

    To extract to disk, it's possible to call ``tar.extractall(path)`` on the
    first result and then ignore the rest of this generator. ``extractall`` takes
    care of some directory permissions/mtime issues, compared to ``extract`` or
    writing out the file objects yourself.

    Args:
        filename: path or file-like object to the .conda or .tar.bz2 file

        component: "pkg" or "info" component to extract

        encoding: "utf-8" passed to TarFile.open(); can be changed for testing.

        zf: optional pre-opened ``zipfile.ZipFile`` for .conda archives.
            When provided, reuses the already-opened ZipFile instead of
            parsing the central directory again. Callers that stream both
            the ``pkg`` and ``info`` components can open the zip once and
            pass it in both times, avoiding duplicate parsing. See #173.
    """
    if str(filename).endswith(".conda"):
        if zstd is None:
            raise RuntimeError(
                "Cannot unpack `.conda` without `backports.zstd` or `compression.zstd`"
            )

        if zf is None:
            zf = zipfile.ZipFile(fileobj or filename)
        stem, _, _ = os.path.basename(filename).rpartition(".")
        component_info = _select_conda_component(zf, component, stem, filename)
        reader = zstd.open(zf.open(component_info))
    elif str(filename).endswith(".tar.bz2"):
        reader = bz2.open(fileobj or filename, mode="rb")
    else:
        raise ValueError("unsupported file extension")
    return tar_generator(reader, closefd=fileobj is None, encoding=encoding)


class MemberStatus(str, Enum):
    """Lifecycle state of one tar member observed by an audit stream."""

    TEMPORARY = "temporary"
    CONFIRMED = "confirmed"
    FAILED = "failed"

    READ = "confirmed"


class ComponentStatus(str, Enum):
    """Lifecycle state of one conda component audit."""

    TEMPORARY = "temporary"
    VERIFIED = "verified"
    FAILED = "failed"
    TAIL_FAILED = "tail_failed"
    ABORTED = "aborted"

    PENDING = "temporary"
    STARTED = "temporary"
    COMPLETE = "verified"
    CONFIRMED = "verified"
    SUCCESS = "verified"
    TRUNCATED = "tail_failed"


def _error_description(exc: BaseException | None) -> dict[str, str] | None:
    if exc is None:
        return None
    return {"type": type(exc).__name__, "message": str(exc)}


def _is_tail_truncation(exc: BaseException) -> bool:
    if not isinstance(exc, (tarfile.ReadError, EOFError)):
        return False
    message = str(exc).lower()
    return any(
        marker in message
        for marker in (
            "unexpected end of data",
            "truncated header",
            "truncated",
            "empty file",
            "eof",
        )
    )


@dataclass
class MemberDiagnostic:
    """Stable, serializable evidence for one tar member."""

    index: int
    name: str
    status: MemberStatus = MemberStatus.TEMPORARY
    size: int | None = None
    read_bytes: int = 0
    is_file: bool = True
    header_offset: int | None = None
    data_offset: int | None = None
    error_type: str | None = None
    error_message: str | None = None
    error: BaseException | None = field(default=None, repr=False, compare=False)

    @property
    def is_temporary(self) -> bool:
        return self.status == MemberStatus.TEMPORARY

    @property
    def is_confirmed(self) -> bool:
        return self.status == MemberStatus.CONFIRMED

    @property
    def is_failed(self) -> bool:
        return self.status == MemberStatus.FAILED

    @property
    def state(self) -> MemberStatus:
        return self.status

    @property
    def declared_size(self) -> int | None:
        return self.size

    @property
    def received_size(self) -> int:
        return self.read_bytes

    @property
    def confirmed_size(self) -> int | None:
        return self.read_bytes if self.is_confirmed else None

    @property
    def ok(self) -> bool:
        return self.is_confirmed

    def __bool__(self) -> bool:
        return self.is_confirmed

    def confirm(self) -> None:
        if self.status != MemberStatus.FAILED:
            self.status = MemberStatus.CONFIRMED

    def fail(self, exc: BaseException) -> None:
        self.status = MemberStatus.FAILED
        self.error = exc
        self.error_type = type(exc).__name__
        self.error_message = str(exc)

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "status": self.status.value,
            "size": self.size,
            "read_bytes": self.read_bytes,
            "is_file": self.is_file,
            "header_offset": self.header_offset,
            "data_offset": self.data_offset,
            "error": _error_description(self.error),
        }


@dataclass
class ComponentAudit:
    """Audit result and retained member diagnostics for one component."""

    component: str
    package: str | None = None
    status: ComponentStatus = ComponentStatus.TEMPORARY
    members: list[MemberDiagnostic] = field(default_factory=list)
    read_bytes: int = 0
    error: BaseException | None = field(default=None, repr=False, compare=False)
    error_type: str | None = None
    error_message: str | None = None
    failure_stage: str | None = None
    closed: bool = False

    @property
    def ok(self) -> bool:
        return self.status == ComponentStatus.VERIFIED

    @property
    def successful(self) -> bool:
        return self.ok

    @property
    def is_temporary(self) -> bool:
        return self.status == ComponentStatus.TEMPORARY

    @property
    def is_verified(self) -> bool:
        return self.status == ComponentStatus.VERIFIED

    @property
    def is_failed(self) -> bool:
        return self.status in {ComponentStatus.FAILED, ComponentStatus.TAIL_FAILED}

    @property
    def state(self) -> ComponentStatus:
        return self.status

    @property
    def success(self) -> bool:
        return self.ok

    def __bool__(self) -> bool:
        return self.ok

    @property
    def confirmed_members(self) -> list[MemberDiagnostic]:
        return [member for member in self.members if member.is_confirmed]

    @property
    def temporary_members(self) -> list[MemberDiagnostic]:
        return [member for member in self.members if member.is_temporary]

    @property
    def failed_members(self) -> list[MemberDiagnostic]:
        return [member for member in self.members if member.is_failed]

    @property
    def first_confirmed_member(self) -> MemberDiagnostic | None:
        return next(iter(self.confirmed_members), None)

    def diagnostics(self) -> list[MemberDiagnostic]:
        return list(self.members)

    def record_member(self, member: tarfile.TarInfo) -> MemberDiagnostic:
        diagnostic = MemberDiagnostic(
            index=len(self.members) + 1,
            name=member.name,
            size=member.size,
            is_file=member.isfile(),
            header_offset=getattr(member, "offset", None),
            data_offset=getattr(member, "offset_data", None),
        )
        self.members.append(diagnostic)
        return diagnostic

    def mark_verified(self) -> None:
        if self.status == ComponentStatus.TEMPORARY:
            self.status = ComponentStatus.VERIFIED

    def fail(self, exc: BaseException, stage: str = "component_stream") -> None:
        if self.error is not None:
            return
        self.error = exc
        self.error_type = type(exc).__name__
        self.error_message = str(exc)
        self.failure_stage = stage
        self.status = (
            ComponentStatus.TAIL_FAILED
            if _is_tail_truncation(exc)
            else ComponentStatus.FAILED
        )

    def mark_closed(self) -> None:
        self.closed = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "package": self.package,
            "status": self.status.value,
            "ok": self.ok,
            "read_bytes": self.read_bytes,
            "closed": self.closed,
            "failure_stage": self.failure_stage,
            "error": _error_description(self.error),
            "members": [member.to_dict() for member in self.members],
        }


class _TrackedMemberReader:
    __slots__ = ("_reader", "_member", "_audit")

    def __init__(
        self,
        reader: Any,
        member: MemberDiagnostic,
        audit: ComponentAudit,
    ) -> None:
        self._reader = reader
        self._member = member
        self._audit = audit

    def _account(self, count: int) -> None:
        if count:
            self._member.read_bytes += count
            self._audit.read_bytes += count
        if (
            self._member.size is not None
            and self._member.read_bytes >= self._member.size
        ):
            self._member.confirm()

    def read(self, size: int = -1) -> bytes:
        try:
            chunk = self._reader.read(size)
        except Exception as exc:
            self._member.fail(exc)
            self._audit.fail(exc, stage="member_body")
            raise

        self._account(len(chunk))
        return chunk

    def readinto(self, buffer: Any) -> int:
        try:
            count = self._reader.readinto(buffer)
        except Exception as exc:
            self._member.fail(exc)
            self._audit.fail(exc, stage="member_body")
            raise

        self._account(count)
        return count

    def close(self) -> None:
        close = getattr(self._reader, "close", None)
        if callable(close):
            close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._reader, name)


class AuditedComponentStream:
    """Tuple stream that retains member and component audit state."""

    def __init__(
        self,
        filename: str | os.PathLike[str],
        fileobj: Any = None,
        component: CondaComponent | str = CondaComponent.pkg,
        *,
        encoding: str = "utf-8",
        zf: zipfile.ZipFile | None = None,
        audit: ComponentAudit | None = None,
    ) -> None:
        component_value = _component_value(component)
        self.audit = audit or ComponentAudit(
            component=component_value,
            package=os.fspath(filename) if filename is not None else None,
        )
        self._stream = stream_conda_component(
            filename,
            fileobj,
            component,
            encoding=encoding,
            zf=zf,
        )
        self._iterator = iter(self._stream)
        self._closed = False

    def __iter__(self) -> AuditedComponentStream:
        return self

    def __next__(self) -> tuple[TarfileNoSameOwner, tarfile.TarInfo]:
        try:
            tar, member = next(self._iterator)
        except StopIteration:
            self.audit.mark_verified()
            raise
        except Exception as exc:
            self.audit.fail(exc, stage="component_tail")
            raise

        diagnostic = self.audit.record_member(member)
        audit = self.audit

        def tracked_extractfile(
            current_member: tarfile.TarInfo, *args: Any, **kwargs: Any
        ) -> _TrackedMemberReader | Any:
            reader = type(tar).extractfile(tar, current_member, *args, **kwargs)
            if reader is None:
                diagnostic.confirm()
                return None
            return _TrackedMemberReader(reader, diagnostic, audit)

        tar.extractfile = tracked_extractfile  # type: ignore[method-assign]
        return tar, member

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        close = getattr(self._stream, "close", None)
        if callable(close):
            close()
        self.audit.mark_closed()

    def __enter__(self) -> AuditedComponentStream:
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    def send(self, value: Any) -> Any:
        return self._iterator.send(value)

    def throw(self, *args: Any) -> Any:
        return self._iterator.throw(*args)


def stream_conda_component_audit(
    filename: str | os.PathLike[str],
    fileobj: Any = None,
    component: CondaComponent | str = CondaComponent.pkg,
    *,
    encoding: str = "utf-8",
    zf: zipfile.ZipFile | None = None,
    audit: ComponentAudit | None = None,
) -> AuditedComponentStream:
    """Stream a component while recording temporary, confirmed, and failed state."""
    return AuditedComponentStream(
        filename,
        fileobj,
        component,
        encoding=encoding,
        zf=zf,
        audit=audit,
    )


stream_conda_component_with_audit = stream_conda_component_audit
stream_conda_component_statuses = stream_conda_component_audit


def audit_conda_component(
    filename: str | os.PathLike[str],
    fileobj: Any = None,
    component: CondaComponent | str = CondaComponent.info,
    *,
    encoding: str = "utf-8",
    zf: zipfile.ZipFile | None = None,
    read_bodies: bool = True,
    chunk_size: int = 65536,
    raise_on_error: bool = False,
) -> ComponentAudit:
    """Read one component to its terminal boundary and return its audit."""
    stream = stream_conda_component_audit(
        filename,
        fileobj,
        component,
        encoding=encoding,
        zf=zf,
    )

    try:
        for tar, member in stream:
            if not read_bodies or not member.isfile():
                continue
            reader = tar.extractfile(member)
            if reader is None:
                continue
            while True:
                chunk = reader.read(chunk_size)
                if not chunk:
                    break
    except Exception as exc:
        if stream.audit.error is None:
            stream.audit.fail(exc, stage="audit_read")
        if raise_on_error:
            raise
    finally:
        stream.close()

    return stream.audit


@dataclass
class PackageAudit:
    """Per-component audits for one package and an aggregate publish decision."""

    package: str | None = None
    components: dict[str, ComponentAudit] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return bool(self.components) and all(
            component.ok for component in self.components.values()
        )

    @property
    def publishable(self) -> bool:
        return self.ok

    @property
    def status(self) -> ComponentStatus:
        if not self.components:
            return ComponentStatus.TEMPORARY
        if any(component.is_failed for component in self.components.values()):
            return ComponentStatus.FAILED
        if all(component.ok for component in self.components.values()):
            return ComponentStatus.VERIFIED
        return ComponentStatus.TEMPORARY

    def add(self, audit: ComponentAudit) -> None:
        self.components[audit.component] = audit

    def get(self, component: CondaComponent | str) -> ComponentAudit | None:
        return self.components.get(_component_value(component))

    def __getitem__(self, component: CondaComponent | str) -> ComponentAudit:
        return self.components[_component_value(component)]

    def __contains__(self, component: object) -> bool:
        if isinstance(component, (CondaComponent, str)):
            return _component_value(component) in self.components
        return False

    def keys(self) -> dict[str, ComponentAudit].keys():
        return self.components.keys()

    def values(self) -> dict[str, ComponentAudit].values():
        return self.components.values()

    def items(self) -> dict[str, ComponentAudit].items():
        return self.components.items()

    def __bool__(self) -> bool:
        return self.ok

    def report(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "status": self.status.value,
            "ok": self.ok,
            "publishable": self.publishable,
            "components": {
                name: audit.to_dict() for name, audit in self.components.items()
            },
        }

    def to_dict(self) -> dict[str, Any]:
        return self.report()


def audit_conda_package(
    filename: str | os.PathLike[str],
    fileobj: Any = None,
    components: Iterable[CondaComponent | str] = (
        CondaComponent.info,
        CondaComponent.pkg,
    ),
    *,
    encoding: str = "utf-8",
    zf: zipfile.ZipFile | None = None,
    read_bodies: bool = True,
    continue_on_error: bool = True,
    raise_on_error: bool = False,
) -> PackageAudit:
    """Audit requested components independently.

    A failed component never makes the aggregate report publishable. Healthy
    components are still audited when error continuation is enabled.
    """
    package_audit = PackageAudit(package=os.fspath(filename) if filename else None)

    for component in components:
        audit = audit_conda_component(
            filename,
            fileobj,
            component,
            encoding=encoding,
            zf=zf,
            read_bodies=read_bodies,
            raise_on_error=False,
        )
        package_audit.add(audit)
        if not audit.ok and not continue_on_error:
            break

    if raise_on_error and not package_audit.ok:
        failed = next(
            (audit for audit in package_audit.components.values() if audit.error),
            None,
        )
        if failed is not None and failed.error is not None:
            raise failed.error
        raise RuntimeError(f"conda package audit failed for {filename}")

    return package_audit


def audit_metadata_mirror(
    filename: str | os.PathLike[str],
    fileobj: Any = None,
    *,
    encoding: str = "utf-8",
    zf: zipfile.ZipFile | None = None,
    read_bodies: bool = True,
) -> ComponentAudit:
    """Audit only the metadata info component used by a mirror."""
    return audit_conda_component(
        filename,
        fileobj,
        CondaComponent.info,
        encoding=encoding,
        zf=zf,
        read_bodies=read_bodies,
    )
