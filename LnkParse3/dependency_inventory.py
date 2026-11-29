import re

from LnkParse3.extra.environment import Environment
from LnkParse3.extra.icon import Icon
from LnkParse3.target.network_location import NetworkLocation


class StaticDependencyInventory:
    """Build a read-only inventory of location-bearing fields in a parsed LNK.

    The inventory deliberately retains undecoded interpretation choices. Paths are
    never opened, expanded, normalized, or resolved. In particular, an environment
    placeholder is reported as unresolved and a URL is classified only by its text.
    """

    FORMAT = "LnkParse3.static_dependency_inventory"
    VERSION = 1

    ENVIRONMENT_PLACEHOLDER = re.compile(r"%[^%\r\n]+%")
    URI_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")
    DRIVE_PATH = re.compile(r"^[A-Za-z]:[\\/]")
    REMOTE_SCHEMES = {
        "ftp",
        "ftps",
        "http",
        "https",
        "sftp",
        "smb",
        "ssh",
        "telnet",
    }

    def __init__(self, lnk_file):
        self._lnk_file = lnk_file
        self._target_candidates = []
        self._icon_candidates = []
        self._working_directory_candidates = []
        self._env_candidates = []

    def as_dict(self):
        self._target_candidates = []
        self._icon_candidates = []
        self._working_directory_candidates = []
        self._env_candidates = []
        self._collect_string_data()
        self._collect_link_info()
        self._collect_target_id_list()
        self._collect_extra_data()

        target = self._section(
            self._target_candidates,
            expected_sources=[
                "string_data.relative_path",
                "link_info.local_base_path",
                "link_info.local_base_path_unicode",
                "link_info.network.net_name",
                "link_info.network.net_name_unicode",
                "target_id_list.network_location.location",
            ],
            declared_flags=["HasRelativePath", "HasLinkInfo", "HasTargetIDList"],
        )
        icon = self._section(
            self._icon_candidates,
            expected_sources=[
                "string_data.icon_location",
                "extra.ICON_LOCATION_BLOCK.target_ansi",
                "extra.ICON_LOCATION_BLOCK.target_unicode",
            ],
            declared_flags=["HasIconLocation", "HasExpIcon"],
        )
        icon["icon_index"] = self._lnk_file.header.icon_index()
        icon["icon_index_condition"] = (
            "IconIndex selects an icon within an icon source; it does not establish "
            "or replace the source location"
        )

        working_directory = self._section(
            self._working_directory_candidates,
            expected_sources=["string_data.working_directory"],
            declared_flags=["HasWorkingDir"],
        )

        external_locations = self._external_location_candidates()
        external_location_section = self._section(
            external_locations,
            expected_sources=[
                "extra.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK.target_ansi",
                "extra.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK.target_unicode",
                "extra.ICON_LOCATION_BLOCK.target_ansi",
                "extra.ICON_LOCATION_BLOCK.target_unicode",
                "link_info.network.net_name",
                "target_id_list.network_location.location",
            ],
            declared_flags=[
                "HasExpString",
                "HasExpIcon",
                "HasLinkInfo",
                "HasTargetIDList",
            ],
            allow_local=True,
        )

        return {
            "format": self.FORMAT,
            "version": self.VERSION,
            "analysis": {
                "mode": "static",
                "shortcut_activated": False,
                "target_executed": False,
                "icon_fetched": False,
                "filesystem_probed": False,
                "network_paths_resolved": False,
                "environment_expanded": False,
            },
            "target": target,
            "icon": icon,
            "working_directory": working_directory,
            "external_locations": external_location_section,
            "risk_evidence": {
                "preview": self._risk_evidence(icon, "icon"),
                "execution": self._risk_evidence(
                    {"candidates": self._target_candidates + self._working_directory_candidates},
                    "execution",
                ),
            },
            "interpretation": {
                "raw_text": "Values are retained exactly as decoded from their field.",
                "conditions": "Each candidate records its presence and encoding conditions.",
                "candidates": (
                    "No source is preferred when icon fields disagree. All icon source "
                    "candidates remain available for review."
                ),
                "boundary": (
                    "No path is opened, no icon is fetched, and no network path is "
                    "resolved or expanded. External status is based on static syntax only."
                ),
                "risk_separation": (
                    "Preview evidence is derived only from icon candidates. Execution "
                    "evidence is derived from target and working-directory candidates. "
                    "A local target and an external icon are independent findings."
                ),
            },
        }

    def _section(self, candidates, expected_sources, declared_flags, allow_local=False):
        sources = [candidate["source"] for candidate in candidates]
        raw_values = {candidate["raw"] for candidate in candidates if candidate["raw"]}
        return {
            "present": bool(candidates),
            "candidates": candidates,
            "contradictory": len(raw_values) > 1,
            "declared_by_link_flags": [
                flag for flag in declared_flags if flag in self._lnk_file.header.link_flags()
            ],
            "missing_sources": sorted(set(expected_sources) - set(sources)),
            "classification_scope": (
                "supported external-location declarations"
                if allow_local
                else "field candidates only"
            ),
        }

    def _collect_string_data(self):
        string_data = self._lnk_file.string_data
        encoding, encoding_condition = self._string_encoding()

        if self._lnk_file.has_relative_path() and string_data.relative_path() is not None:
            self._target_candidates.append(
                self._candidate(
                    role="target",
                    source="string_data.relative_path",
                    field="RelativePath",
                    raw=string_data.relative_path(),
                    encoding=encoding,
                    presence_condition="LinkFlags.HasRelativePath is set",
                    encoding_condition=encoding_condition,
                    extra_conditions=[
                        "StringData fields are read in specification order; this is the "
                        "RELATIVE_PATH field only.",
                    ],
                )
            )

        if self._lnk_file.has_working_dir() and string_data.working_directory() is not None:
            self._working_directory_candidates.append(
                self._candidate(
                    role="working_directory",
                    source="string_data.working_directory",
                    field="WorkingDir",
                    raw=string_data.working_directory(),
                    encoding=encoding,
                    presence_condition="LinkFlags.HasWorkingDir is set",
                    encoding_condition=encoding_condition,
                    extra_conditions=[
                        "StringData fields are read in specification order; this is the "
                        "WORKING_DIR field only.",
                    ],
                )
            )

        if self._lnk_file.has_icon_location() and string_data.icon_location() is not None:
            self._icon_candidates.append(
                self._candidate(
                    role="icon",
                    source="string_data.icon_location",
                    field="IconLocation",
                    raw=string_data.icon_location(),
                    encoding=encoding,
                    presence_condition="LinkFlags.HasIconLocation is set",
                    encoding_condition=encoding_condition,
                    extra_conditions=[
                        "StringData fields are read in specification order; this is the "
                        "ICON_LOCATION field only.",
                    ],
                )
            )

    def _collect_link_info(self):
        info = self._lnk_file.info
        if info is None:
            return

        info_condition = (
            "LinkFlags.HasLinkInfo is set and LinkFlags.ForceNoLinkInfo is not set; "
            f"LinkInfoFlags=0x{info.flags():08x}"
        )
        local_fields = [
            ("link_info.local_base_path", "LocalBasePath", info.local_base_path, "cp1252"),
            (
                "link_info.local_base_path_unicode",
                "LocalBasePathUnicode",
                info.local_base_path_unicode,
                "utf-16le",
            ),
            ("link_info.common_path_suffix", "CommonPathSuffix", info.common_path_suffix, "cp1252"),
            (
                "link_info.common_path_suffix_unicode",
                "CommonPathSuffixUnicode",
                info.common_path_suffix_unicode,
                "utf-16le",
            ),
        ]
        for source, field, getter, encoding in local_fields:
            raw = getter()
            if raw is None:
                continue
            self._target_candidates.append(
                self._candidate(
                    role="target",
                    source=source,
                    field=field,
                    raw=raw,
                    encoding=encoding,
                    presence_condition=info_condition,
                    encoding_condition=(
                        "Decoded according to the LinkInfo field type; no suffix is joined "
                        "and no filesystem lookup is performed."
                    ),
                )
            )

        if type(info).__name__ == "Network":
            for source, field, getter in [
                ("link_info.network.net_name", "NetName", info.net_name),
                ("link_info.network.net_name_unicode", "NetNameUnicode", info.net_name_unicode),
                ("link_info.network.device_name", "DeviceName", info.device_name),
                (
                    "link_info.network.device_name_unicode",
                    "DeviceNameUnicode",
                    info.device_name_unicode,
                ),
            ]:
                raw = getter()
                if raw is None:
                    continue
                self._target_candidates.append(
                    self._candidate(
                        role="target",
                        source=source,
                        field=field,
                        raw=raw,
                        encoding="utf-16le" if "unicode" in field.lower() else "cp1252",
                        presence_condition=(
                            info_condition
                            + "; CommonNetworkRelativeLink and CommonPathSuffix must be "
                            "declared by their LinkInfo fields"
                        ),
                        encoding_condition=(
                            "Decoded according to the network field type; no host or share "
                            "resolution is performed."
                        ),
                    )
                )

    def _collect_target_id_list(self):
        if not self._lnk_file.has_target_id_list() or self._lnk_file.targets is None:
            return

        for target in self._lnk_file.targets:
            if not isinstance(target, NetworkLocation):
                continue
            raw = target.location()
            if raw is None:
                continue
            self._target_candidates.append(
                self._candidate(
                    role="target",
                    source="target_id_list.network_location.location",
                    field="NetworkLocation.Location",
                    raw=raw,
                    encoding="cp1252",
                    presence_condition=(
                        "LinkFlags.HasTargetIDList is set and the item class is Network Location"
                    ),
                    encoding_condition=(
                        "Network Location shell-item strings use the system code page; "
                        "the item is retained without resolving the network name."
                    ),
                )
            )

    def _collect_extra_data(self):
        for extra in self._lnk_file.extras:
            if isinstance(extra, Environment):
                self._collect_environment_block(extra)
            elif isinstance(extra, Icon):
                self._collect_icon_block(extra)

    def _collect_environment_block(self, extra):
        flag_state = "set" if "HasExpString" in self._lnk_file.header.link_flags() else "not set"
        for suffix, encoding, condition in [
            ("target_ansi", "cp1252", "TargetAnsi is a fixed 260-byte field"),
            ("target_unicode", "utf-16le", "TargetUnicode is a fixed 520-byte field"),
        ]:
            raw = getattr(extra, suffix)()
            self._env_candidates.append(
                self._candidate(
                    role="external_location_declaration",
                    source=f"extra.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK.{suffix}",
                    field=f"Environment.{suffix}",
                    raw=raw,
                    encoding=encoding,
                    presence_condition=(
                        "EnvironmentVariableDataBlock signature 0xA0000001 is present; "
                        f"LinkFlags.HasExpString is {flag_state}"
                    ),
                    encoding_condition=condition,
                    extra_conditions=[
                        "The declaration is retained as a target fallback candidate; it "
                        "does not replace StringData or LinkInfo target fields.",
                    ],
                )
            )

    def _collect_icon_block(self, extra):
        flag_state = "set" if "HasExpIcon" in self._lnk_file.header.link_flags() else "not set"
        for suffix, encoding, condition in [
            ("target_ansi", "cp1252", "TargetAnsi is a fixed 260-byte field"),
            ("target_unicode", "utf-16le", "TargetUnicode is a fixed 520-byte field"),
        ]:
            raw = getattr(extra, suffix)()
            candidate = self._candidate(
                role="icon",
                source=f"extra.ICON_LOCATION_BLOCK.{suffix}",
                field=f"IconEnvironment.{suffix}",
                raw=raw,
                encoding=encoding,
                presence_condition=(
                    "IconEnvironmentDataBlock signature 0xA0000007 is present; "
                    f"LinkFlags.HasExpIcon is {flag_state}"
                ),
                encoding_condition=condition,
                extra_conditions=[
                    "This icon source is kept alongside every other icon source; "
                    "disagreement is not resolved.",
                ],
            )
            self._icon_candidates.append(candidate)
            self._env_candidates.append(candidate)

    def _candidate(
        self,
        role,
        source,
        field,
        raw,
        encoding,
        presence_condition,
        encoding_condition,
        extra_conditions=None,
    ):
        reference = self._classify(raw)
        conditions = [presence_condition, encoding_condition]
        if extra_conditions:
            conditions.extend(extra_conditions)
        conditions.append(
            "Text is retained without path normalization, environment expansion, "
            "filesystem access, or network resolution."
        )
        return {
            "id": f"{role}:{source}:{encoding}",
            "role": role,
            "source": source,
            "field": field,
            "raw": raw,
            "encoding": encoding,
            "presence_condition": presence_condition,
            "encoding_condition": encoding_condition,
            "interpretation_conditions": conditions,
            "reference": reference,
            "resolution": "not_attempted",
        }

    @classmethod
    def _classify(cls, raw):
        placeholders = cls.ENVIRONMENT_PLACEHOLDER.findall(raw or "")
        scheme_match = cls.URI_SCHEME.match(raw or "")
        scheme = scheme_match.group(1).lower() if scheme_match else None

        if not raw:
            kind = "empty"
            external = "none"
        elif cls.DRIVE_PATH.match(raw):
            kind = "local_absolute"
            external = "none"
            scheme = None
        elif scheme in cls.REMOTE_SCHEMES:
            kind = "remote_uri"
            external = "explicit"
        elif scheme == "file":
            kind = "file_uri"
            external = "possible"
        elif scheme:
            kind = "uri"
            external = "explicit"
        elif placeholders:
            kind = "environment_placeholder"
            external = "possible"
        elif raw.startswith("\\\\") or raw.startswith("//"):
            if raw[2:4] in ("?\\", "?/"):
                if raw[4:].upper().startswith(("UNC\\", "UNC/")):
                    kind = "network_unc"
                    external = "explicit"
                    scheme = "unc"
                else:
                    kind = "local_extended_path"
                    external = "none"
                    scheme = None
            else:
                kind = "network_unc"
                external = "explicit"
                scheme = "unc"
        elif raw.startswith("/"):
            kind = "local_absolute"
            external = "none"
            scheme = None
        elif raw.startswith(".") or "\\" in raw or "/" in raw:
            kind = "local_relative"
            external = "none"
            scheme = None
        else:
            kind = "local_relative"
            external = "none"
            scheme = None

        return {
            "kind": kind,
            "external_reference": external,
            "network_scheme": scheme,
            "environment_placeholders": placeholders,
        }

    def _external_location_candidates(self):
        candidates = []
        seen = set()
        all_candidates = (
            self._env_candidates
            + self._icon_candidates
            + self._target_candidates
            + self._working_directory_candidates
        )
        for candidate in all_candidates:
            if candidate["id"] in seen:
                continue
            source = candidate["source"]
            is_environment_declaration = source.startswith("extra.")
            has_external_reference = candidate["reference"]["external_reference"] != "none"
            if not (is_environment_declaration or has_external_reference):
                continue
            seen.add(candidate["id"])
            candidates.append(candidate)
        return candidates

    @staticmethod
    def _risk_evidence(section, role):
        candidates = section["candidates"]
        explicit = [
            candidate
            for candidate in candidates
            if candidate["reference"]["external_reference"] == "explicit"
        ]
        possible = [
            candidate
            for candidate in candidates
            if candidate["reference"]["external_reference"] == "possible"
        ]
        unknown = [
            candidate for candidate in candidates if candidate["reference"]["kind"] == "unknown"
        ]

        if explicit:
            status = "explicit_external"
        elif possible:
            status = "possible_external"
        elif not candidates or all(not candidate["raw"] for candidate in candidates):
            status = "absent"
        elif unknown:
            status = "indeterminate"
        else:
            status = "local"

        evidence = [
            {
                "candidate": candidate["id"],
                "source": candidate["source"],
                "raw": candidate["raw"],
                "kind": candidate["reference"]["kind"],
                "external_reference": candidate["reference"]["external_reference"],
            }
            for candidate in candidates
        ]
        return {
            "status": status,
            "explicit_external_reference": bool(explicit),
            "possible_external_reference": bool(possible),
            "decision_basis": (
                "Icon candidates are preview-time dependencies; target and "
                "working-directory fields are excluded from this evidence."
                if role == "icon"
                else "Target and working-directory candidates are execution-time "
                "dependencies; icon fields are excluded from this evidence."
            ),
            "evidence": evidence,
            "evidence_role": role,
        }

    def _string_encoding(self):
        if self._lnk_file.is_unicode():
            return "utf-16le", "LinkFlags.IsUnicode is set; StringData is decoded as UTF-16LE"
        return "cp1252", "LinkFlags.IsUnicode is not set; StringData uses the requested code page"
