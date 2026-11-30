"""Time evidence with per-field provenance.

A LNK file carries timestamps from up to three different origins:

* ``target`` -- times stored in the ShellLinkHeader that describe the
  *target* file (creation/access/write time of the linked file).
* ``container`` -- times recorded *inside* the LNK container itself, e.g.
  DOS modification times of shell items in the LinkTargetIDList.
* ``file_metadata`` -- times attached at read time from the filesystem
  metadata of the LNK file itself (available only when parsing a real file).

These clocks are maintained by different actors, so values from different
sources must not be merged into a single precise timeline. Entries whose
source field is empty (e.g. a zero FILETIME) are reported with
``timestamp=None`` and are excluded from ordering instead of being assigned
a fabricated position.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Dict
from typing import List
from typing import Optional


SOURCE_TARGET = "target"
SOURCE_CONTAINER = "container"
SOURCE_FILE_METADATA = "file_metadata"

SOURCES = (SOURCE_TARGET, SOURCE_CONTAINER, SOURCE_FILE_METADATA)

_DESCRIPTIONS = {
    "header.creation_time": "Creation time of the link target recorded in the shell link header",
    "header.access_time": "Access time of the link target recorded in the shell link header",
    "header.write_time": "Write time of the link target recorded in the shell link header",
    "file_metadata.modified_time": "Modification time of the LNK file itself, read at parse time",
    "file_metadata.accessed_time": "Access time of the LNK file itself, read at parse time",
    "file_metadata.metadata_changed_time": (
        "Metadata change time of the LNK file itself, read at parse time "
        "(creation time on Windows)"
    ),
    "file_metadata.creation_time": "Creation time of the LNK file itself, read at parse time",
}


@dataclass
class TimeEvidence:
    """A single timestamp together with the field it was read from."""

    field: str
    source: str
    timestamp: Optional[datetime]
    description: str

    def as_dict(self) -> Dict[str, object]:
        return {
            "field": self.field,
            "source": self.source,
            "timestamp": self.timestamp,
            "description": self.description,
        }


def _target_header_evidence(lnk) -> List[TimeEvidence]:
    """Times stored in the ShellLinkHeader describing the link target."""
    entries = []
    for attr, field_name in (
        ("creation_time", "header.creation_time"),
        ("access_time", "header.access_time"),
        ("write_time", "header.write_time"),
    ):
        entries.append(
            TimeEvidence(
                field=field_name,
                source=SOURCE_TARGET,
                timestamp=getattr(lnk.header, attr)(),
                description=_DESCRIPTIONS[field_name],
            )
        )
    return entries


def _container_evidence(lnk) -> List[TimeEvidence]:
    """Times recorded inside the LNK container (e.g. shell item entries)."""
    entries = []
    if not lnk.targets:
        return entries

    for index, item in enumerate(lnk.targets.as_list()):
        if item and "modification_time" in item:
            entries.append(
                TimeEvidence(
                    field=f"target.items[{index}].modification_time",
                    source=SOURCE_CONTAINER,
                    timestamp=item["modification_time"],
                    description=(
                        "Modification time of a shell item recorded inside "
                        "the LNK container (LinkTargetIDList)"
                    ),
                )
            )
    return entries


def _file_metadata_evidence(lnk) -> List[TimeEvidence]:
    """Times attached at read time from the LNK file's own filesystem metadata."""
    entries = []
    for name, timestamp in (lnk.file_metadata or {}).items():
        field_name = f"file_metadata.{name}"
        entries.append(
            TimeEvidence(
                field=field_name,
                source=SOURCE_FILE_METADATA,
                timestamp=timestamp,
                description=_DESCRIPTIONS.get(
                    field_name,
                    "Filesystem metadata of the LNK file itself, read at parse time",
                ),
            )
        )
    return entries


def extract_time_evidence(lnk) -> List[TimeEvidence]:
    """Collect all timestamps of a parsed LNK file, tagged with provenance."""
    entries = []
    entries.extend(_target_header_evidence(lnk))
    entries.extend(_container_evidence(lnk))
    entries.extend(_file_metadata_evidence(lnk))
    return entries


def build_timeline(entries: List[TimeEvidence]) -> Dict[str, object]:
    """Order evidence without inventing positions for empty source fields.

    Only entries that carry an actual timestamp are sorted into ``events``.
    Entries whose source field was empty (e.g. a zero FILETIME) are kept
    separately in ``undated`` -- no position is inferred for them.
    """
    dated = [entry for entry in entries if entry.timestamp is not None]
    undated = [entry for entry in entries if entry.timestamp is None]
    dated.sort(key=lambda entry: entry.timestamp)

    return {
        "events": dated,
        "undated": undated,
        "caveats": [
            "Timestamps originate from different clocks (link target, LNK "
            "container, filesystem of the LNK file); cross-source ordering "
            "is indicative only.",
            "Entries in 'undated' had an empty source field and were "
            "deliberately not assigned a position.",
        ],
    }
