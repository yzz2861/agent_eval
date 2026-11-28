from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


class AncestorConfigError(ValueError):
    """Raised when an ancestor manifest is malformed or internally inconsistent."""


class Decision(str, Enum):
    ALLOWED = "allowed"
    DENIED = "denied"
    UNDECLARED = "undeclared"


class Basis(str, Enum):
    NO_DECLARATION = "no-declaration"
    EXPLICIT_NONE = "explicit-none"
    EMPTY_ALLOWLIST = "empty-allowlist"
    ALLOWLIST_MATCH = "allowlist-match"
    ALLOWLIST_MISS = "allowlist-miss"


_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
_HOST_SOURCE_RE = re.compile(
    r"^(?:(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://)?"
    r"(?P<host>\*|\*\.[^/:]+|\[[^\]]+\]|[^/:]+)"
    r"(?::(?P<port>[0-9]+|\*))?"
    r"(?P<path>/.*)?$"
)


def _default_port(scheme: str) -> int | None:
    return {"http": 80, "https": 443}.get(scheme.lower())


def _unquote_keyword(value: str) -> str | None:
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] == "'":
        return stripped[1:-1].lower()
    return None


def _normalize_string_list(value: Any, *, field: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return value.split()
    if not isinstance(value, (list, tuple, set)):
        raise AncestorConfigError(f"{field} must be a string or list of strings")
    items = sorted(value) if isinstance(value, set) else value
    sources: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise AncestorConfigError(f"{field} must contain only strings")
        sources.extend(item.split())
    return sources


@dataclass(frozen=True)
class Origin:
    scheme: str
    host: str
    port: int | None
    path: str = "/"

    @classmethod
    def parse(cls, value: str, *, field: str = "origin") -> Origin:
        if not isinstance(value, str):
            raise AncestorConfigError(f"{field} must be a string")
        parts = urlsplit(value)
        if not parts.scheme or not parts.hostname:
            raise AncestorConfigError(f"{field} must be an absolute URL with a scheme and host: {value!r}")
        if parts.username or parts.password:
            raise AncestorConfigError(f"{field} must not contain credentials: {value!r}")
        if parts.query or parts.fragment:
            raise AncestorConfigError(f"{field} must not contain a query or fragment: {value!r}")
        try:
            port = parts.port
        except ValueError as exc:
            raise AncestorConfigError(f"{field} has an invalid port: {value!r}") from exc
        return cls(
            scheme=parts.scheme.lower(),
            host=parts.hostname.lower(),
            port=port,
            path=parts.path or "/",
        )

    def effective_port(self) -> int | None:
        return self.port if self.port is not None else _default_port(self.scheme)

    def same_origin(self, other: Origin) -> bool:
        return self.scheme == other.scheme and self.host == other.host and self.effective_port() == other.effective_port()

    def same_url(self, other: Origin) -> bool:
        return self.same_origin(other) and self.path == other.path

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = f":{self.port}" if self.port is not None else ""
        path = "" if self.path in ("", "/") else self.path
        return f"{self.scheme}://{host}{port}{path}"


@dataclass(frozen=True)
class Entry:
    name: str
    origins: tuple[Origin, ...]
    aliases: tuple[str, ...] = ()

    def display_origins(self) -> str:
        return ", ".join(str(origin) for origin in self.origins)


@dataclass(frozen=True)
class SourceRule:
    raw: str
    self_source: bool = False
    any_source: bool = False
    scheme: str | None = None
    host: str | None = None
    port: int | None = None
    any_port: bool = False
    path: str | None = None
    entry_origins: tuple[Origin, ...] = ()

    def matches(self, candidate: Origin, page_origin: Origin) -> bool:
        if self.any_source:
            return True
        if self.self_source:
            return candidate.same_origin(page_origin)
        if self.entry_origins:
            return any(candidate.same_url(origin) for origin in self.entry_origins)

        source_scheme = self.scheme or page_origin.scheme
        if not _scheme_matches(source_scheme, candidate.scheme):
            return False
        if self.host is None:
            return True
        if not _host_matches(self.host, candidate.host):
            return False
        if self.any_port:
            pass
        elif self.port is not None:
            if candidate.effective_port() != self.port:
                return False
        elif candidate.effective_port() != _default_port(candidate.scheme):
            return False
        return self.path is None or _path_matches(self.path, candidate.path)


def _scheme_matches(source_scheme: str, candidate_scheme: str) -> bool:
    if source_scheme == candidate_scheme:
        return True
    return source_scheme == "http" and candidate_scheme == "https"


def _host_matches(source_host: str, candidate_host: str) -> bool:
    source_host = source_host.strip("[]").lower()
    candidate_host = candidate_host.strip("[]").lower()
    if source_host == "*":
        return True
    if source_host.startswith("*."):
        return candidate_host.endswith("." + source_host[2:])
    return source_host.lower() == candidate_host.lower()


def _path_matches(source_path: str, candidate_path: str) -> bool:
    if source_path in ("", "/"):
        return True
    if source_path.endswith("/"):
        return candidate_path.startswith(source_path)
    return candidate_path == source_path or candidate_path.startswith(source_path + "/")


@dataclass(frozen=True)
class Policy:
    name: str
    directives: Mapping[str, Any]
    frame_ancestors: tuple[str, ...] | None

    @property
    def has_default_src(self) -> bool:
        return self.directives.get("default-src") is not None


@dataclass(frozen=True)
class Layer:
    name: str
    policy: Policy


@dataclass(frozen=True)
class Page:
    path: str
    origin: Origin
    layers: tuple[Layer, ...]


@dataclass(frozen=True)
class LayerDecision:
    layer: str
    decision: Decision
    basis: Basis
    detail: str


@dataclass(frozen=True)
class MatrixCell:
    page: str
    entry: str
    layers: tuple[LayerDecision, ...]
    decision: Decision
    detail: str

    def layer(self, name: str) -> LayerDecision | None:
        for decision in self.layers:
            if decision.layer == name:
                return decision
        return None


@dataclass(frozen=True)
class AncestorMatrix:
    entries: tuple[Entry, ...]
    pages: tuple[Page, ...]
    cells: tuple[MatrixCell, ...]
    warnings: tuple[str, ...] = ()

    @property
    def layer_names(self) -> tuple[str, ...]:
        names: list[str] = []
        for page in self.pages:
            for layer in page.layers:
                if layer.name not in names:
                    names.append(layer.name)
        return tuple(names)

    def cell(self, page: str, entry: str) -> MatrixCell:
        for cell in self.cells:
            if cell.page == page and cell.entry == entry:
                return cell
        raise KeyError(f"no matrix cell for page={page!r}, entry={entry!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "entries": [
                {
                    "name": entry.name,
                    "aliases": list(entry.aliases),
                    "origins": [str(origin) for origin in entry.origins],
                }
                for entry in self.entries
            ],
            "pages": [
                {
                    "path": page.path,
                    "origin": str(page.origin),
                    "layers": [layer.name for layer in page.layers],
                }
                for page in self.pages
            ],
            "cells": [
                {
                    "page": cell.page,
                    "entry": cell.entry,
                    "decision": cell.decision.value,
                    "detail": cell.detail,
                    "layers": {
                        layer.layer: {
                            "decision": layer.decision.value,
                            "basis": layer.basis.value,
                            "detail": layer.detail,
                        }
                        for layer in cell.layers
                    },
                }
                for cell in self.cells
            ],
            "warnings": list(self.warnings),
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False) + "\n"

    def to_markdown(self, *, title: str = "Ancestor permission matrix") -> str:
        layer_names = self.layer_names
        lines = [
            f"# {title}",
            "",
            "Entries are named ancestor origins. `allowed` means every origin behind the entry matches that layer's "
            "`frame-ancestors` allowlist; `denied` means the layer uses `'none'` or an allowlist that omits the entry; "
            "`undeclared` means the layer has no `frame-ancestors` directive and therefore adds no constraint. "
            "`default-src` is never inherited. A dash means the page does not have that layer at all.",
            "",
        ]
        if self.warnings:
            lines.extend(["Warnings:", ""])
            lines.extend(f"- {warning}" for warning in self.warnings)
            lines.append("")

        header = ["Page", "Entry", *layer_names, "Effective"]
        lines.append("| " + " | ".join(header) + " |")
        lines.append("| " + " | ".join("---" for _ in header) + " |")
        for cell in self.cells:
            values = [_code(cell.page), _code(cell.entry)]
            for layer_name in layer_names:
                layer = cell.layer(layer_name)
                values.append("—" if layer is None else _format_layer(layer))
            values.append(f"**{cell.decision.value}**")
            lines.append("| " + " | ".join(values) + " |")

        lines.extend(["", "## Cell details", ""])
        for cell in self.cells:
            lines.append(f"- {_code(cell.page)} × {_code(cell.entry)}: {cell.detail}")
        lines.append("")
        return "\n".join(lines)

    def to_csv(self) -> str:
        layer_names = self.layer_names
        output = io.StringIO()
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow(["page", "entry", *layer_names, "effective", "detail"])
        for cell in self.cells:
            layer_values: list[str] = []
            for name in layer_names:
                layer = cell.layer(name)
                layer_values.append(layer.decision.value if layer else "")
            writer.writerow(
                [
                    cell.page,
                    cell.entry,
                    *layer_values,
                    cell.decision.value,
                    cell.detail,
                ]
            )
        return output.getvalue()


@dataclass(frozen=True)
class CellChange:
    page: str
    entry: str
    before: MatrixCell
    after: MatrixCell
    changed_layers: tuple[str, ...]


@dataclass(frozen=True)
class AncestorDiff:
    baseline: AncestorMatrix
    candidate: AncestorMatrix
    losses: tuple[CellChange, ...]
    gains: tuple[CellChange, ...]
    weakened: tuple[CellChange, ...]
    hardened: tuple[CellChange, ...]
    unchanged_allowed: tuple[tuple[str, str], ...]
    unchanged_denied: tuple[tuple[str, str], ...]
    added_pages: tuple[str, ...]
    removed_pages: tuple[str, ...]

    @property
    def has_losses(self) -> bool:
        return bool(self.losses)

    def to_dict(self) -> dict[str, Any]:
        return {
            "losses": [_change_dict(change) for change in self.losses],
            "gains": [_change_dict(change) for change in self.gains],
            "weakened": [_change_dict(change) for change in self.weakened],
            "hardened": [_change_dict(change) for change in self.hardened],
            "unchanged_allowed": [list(item) for item in self.unchanged_allowed],
            "unchanged_denied": [list(item) for item in self.unchanged_denied],
            "added_pages": list(self.added_pages),
            "removed_pages": list(self.removed_pages),
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False) + "\n"

    def to_markdown(self, *, title: str = "Ancestor permission regression") -> str:
        lines = [
            f"# {title}",
            "",
            f"Lost embeddings: **{len(self.losses)}**; gained embeddings: **{len(self.gains)}**; "
            f"weakened allowlists: **{len(self.weakened)}**; hardened allowlists: **{len(self.hardened)}**.",
            "",
        ]
        if self.losses:
            lines.extend(["## Lost embeddings", ""])
            lines.append("| Page | Entry | Before | After | Changed layer(s) | Cause |")
            lines.append("| --- | --- | --- | --- | --- | --- |")
            for change in self.losses:
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            _code(change.page),
                            _code(change.entry),
                            change.before.decision.value,
                            f"**{change.after.decision.value}**",
                            ", ".join(_code(name) for name in change.changed_layers) or "—",
                            _escape_pipes(change.after.detail),
                        ]
                    )
                    + " |"
                )
            lines.append("")
        else:
            lines.extend(["No page/entry pair lost embedding.", ""])

        if self.gains:
            lines.extend(["## Gained embeddings", ""])
            for change in self.gains:
                lines.append(f"- {_code(change.page)} × {_code(change.entry)}: {change.after.detail}")
            lines.append("")

        if self.weakened:
            lines.extend(["## Weakened (embedding remains, explicit allowlist removed)", ""])
            for change in self.weakened:
                lines.append(f"- {_code(change.page)} × {_code(change.entry)}: {change.after.detail}")
            lines.append("")

        if self.hardened:
            lines.extend(["## Hardened (embedding remains, now explicit)", ""])
            for change in self.hardened:
                lines.append(f"- {_code(change.page)} × {_code(change.entry)}: {change.after.detail}")
            lines.append("")

        if self.unchanged_allowed:
            lines.extend(["## Still allowed", ""])
            for page, entry in self.unchanged_allowed:
                detail = _escape_pipes(self.candidate.cell(page, entry).detail)
                lines.append(f"- {_code(page)} × {_code(entry)}: {detail}")
            lines.append("")

        if self.unchanged_denied:
            lines.extend(["## Still denied", ""])
            for page, entry in self.unchanged_denied:
                detail = _escape_pipes(self.candidate.cell(page, entry).detail)
                lines.append(f"- {_code(page)} × {_code(entry)}: {detail}")
            lines.append("")

        if self.added_pages:
            lines.extend(["## Added pages", ""])
            lines.extend(f"- {_code(path)}" for path in self.added_pages)
            lines.append("")
        if self.removed_pages:
            lines.extend(["## Removed pages", ""])
            lines.extend(f"- {_code(path)}" for path in self.removed_pages)
            lines.append("")
        return "\n".join(lines)


def _code(value: str) -> str:
    return f"`{value}`"


def _escape_pipes(value: str) -> str:
    return value.replace("|", "\\|")


def _format_layer(layer: LayerDecision) -> str:
    if layer.decision == Decision.ALLOWED:
        return "allowed"
    if layer.basis == Basis.EXPLICIT_NONE:
        return "denied (`'none'`)"
    if layer.basis == Basis.EMPTY_ALLOWLIST:
        return "denied (empty list)"
    if layer.basis == Basis.ALLOWLIST_MISS:
        return "denied (not listed)"
    return layer.decision.value


def _change_dict(change: CellChange) -> dict[str, Any]:
    return {
        "page": change.page,
        "entry": change.entry,
        "before": change.before.decision.value,
        "after": change.after.decision.value,
        "changed_layers": list(change.changed_layers),
        "detail": change.after.detail,
        "before_layers": {
            layer.layer: {"decision": layer.decision.value, "basis": layer.basis.value, "detail": layer.detail} for layer in change.before.layers
        },
        "after_layers": {
            layer.layer: {"decision": layer.decision.value, "basis": layer.basis.value, "detail": layer.detail} for layer in change.after.layers
        },
    }


def _entry_index(entries: Sequence[Entry]) -> dict[str, Entry]:
    index: dict[str, Entry] = {}
    for entry in entries:
        names = (entry.name, *entry.aliases)
        for name in names:
            if name in index:
                raise AncestorConfigError(f"entry name or alias {name!r} is defined more than once")
            index[name] = entry
    return index


def _parse_entry(name: str, value: Any) -> Entry:
    if not name:
        raise AncestorConfigError("entry names must not be empty")
    if isinstance(value, str):
        values: Mapping[str, Any] = {"origins": [value]}
    elif isinstance(value, (list, tuple)):
        values = {"origins": value}
    elif isinstance(value, Mapping):
        values = value
    else:
        raise AncestorConfigError(f"entry {name!r} must be an origin string, a list of origins, or an object")

    origin_values = values.get("origins")
    if not isinstance(origin_values, (list, tuple)) or not origin_values:
        raise AncestorConfigError(f"entry {name!r} must define a non-empty origins list")
    parsed_origins = [Origin.parse(origin, field=f"entry {name!r} origin") for origin in origin_values]
    origins = tuple(dict.fromkeys(parsed_origins))
    aliases = tuple(_normalize_string_list(values.get("aliases"), field=f"entry {name!r} aliases"))
    if name in aliases:
        raise AncestorConfigError(f"entry {name!r} cannot list itself as an alias")
    if any(not alias for alias in aliases):
        raise AncestorConfigError(f"entry {name!r} has an empty alias")
    if any(alias.startswith(("@", "entry:")) for alias in aliases):
        raise AncestorConfigError(f"entry {name!r} aliases must not start with '@' or 'entry:'")
    return Entry(name=name, origins=origins, aliases=aliases)


def _parse_policy(name: str, value: Any) -> Policy:
    if isinstance(value, (list, tuple, str)):
        directives: Mapping[str, Any] = {"frame-ancestors": value}
    elif isinstance(value, Mapping):
        directives = value
    elif value is None:
        directives = {}
    else:
        raise AncestorConfigError(f"policy {name!r} must be an object or a frame-ancestors list")

    raw = directives.get("frame-ancestors")
    if raw is None:
        return Policy(name=name, directives=directives, frame_ancestors=None)
    sources = tuple(_normalize_string_list(raw, field=f"policy {name!r} frame-ancestors"))
    return Policy(name=name, directives=directives, frame_ancestors=sources)


def _parse_rules(
    sources: Sequence[str],
    *,
    policy_name: str,
    entries: Mapping[str, Entry],
    warnings: list[str],
) -> tuple[SourceRule, ...]:
    keywords = {keyword for source in sources if (keyword := _unquote_keyword(source)) is not None}
    if "none" in keywords and len(sources) > 1:
        raise AncestorConfigError(f"policy {policy_name!r} mixes 'none' with other frame-ancestors sources")
    unsupported = keywords - {"self", "none"}
    if unsupported:
        names = ", ".join(sorted(unsupported))
        raise AncestorConfigError(f"policy {policy_name!r} uses unsupported frame-ancestors keyword(s): {names}")

    rules: list[SourceRule] = []
    for source in sources:
        keyword = _unquote_keyword(source)
        if keyword == "self":
            rules.append(SourceRule(raw=source, self_source=True))
            continue
        if keyword == "none":
            continue
        if source == "*":
            rules.append(SourceRule(raw=source, any_source=True))
            continue
        if source.startswith("@") or source.startswith("entry:"):
            entry_name = source[1:] if source.startswith("@") else source[len("entry:") :]
            entry = entries.get(entry_name)
            if entry is None:
                raise AncestorConfigError(f"policy {policy_name!r} references unknown entry or alias {entry_name!r}")
            rules.append(SourceRule(raw=source, entry_origins=entry.origins))
            continue
        if source.endswith(":") and _SCHEME_RE.match(source[:-1]):
            rules.append(SourceRule(raw=source, scheme=source[:-1].lower()))
            continue
        match = _HOST_SOURCE_RE.match(source)
        if match is None:
            raise AncestorConfigError(f"policy {policy_name!r} contains an invalid source expression: {source!r}")
        port_value = match.group("port")
        port: int | None
        if port_value == "*":
            port = None
            any_port = True
        elif port_value is None:
            port = None
            any_port = False
        else:
            port = int(port_value)
            any_port = False
        path = match.group("path")
        if path == "":
            path = None
        rules.append(
            SourceRule(
                raw=source,
                scheme=(match.group("scheme") or "").lower() or None,
                host=match.group("host"),
                port=port,
                any_port=any_port,
                path=path,
            )
        )
    if not sources:
        warnings.append(f"policy {policy_name!r} has an empty frame-ancestors allowlist")
    return tuple(rules)


def _layer_decision(
    layer: Layer,
    entry: Entry,
    page: Page,
    *,
    rules: Mapping[str, tuple[SourceRule, ...]],
) -> LayerDecision:
    if layer.policy.frame_ancestors is None:
        detail = f"{layer.name} has no frame-ancestors declaration; default-src is not inherited"
        return LayerDecision(layer=layer.name, decision=Decision.UNDECLARED, basis=Basis.NO_DECLARATION, detail=detail)
    if not layer.policy.frame_ancestors:
        detail = f"{layer.name} has an empty frame-ancestors allowlist and permits nobody"
        return LayerDecision(layer=layer.name, decision=Decision.DENIED, basis=Basis.EMPTY_ALLOWLIST, detail=detail)
    if all(_unquote_keyword(source) == "none" for source in layer.policy.frame_ancestors):
        detail = f"{layer.name} explicitly denies every ancestor with 'none'"
        return LayerDecision(layer=layer.name, decision=Decision.DENIED, basis=Basis.EXPLICIT_NONE, detail=detail)

    policy_rules = rules[layer.policy.name]
    misses = [str(origin) for origin in entry.origins if not any(rule.matches(origin, page.origin) for rule in policy_rules)]
    if misses:
        detail = f"{layer.name} allowlist does not include {', '.join(misses)} for {entry.name}"
        return LayerDecision(layer=layer.name, decision=Decision.DENIED, basis=Basis.ALLOWLIST_MISS, detail=detail)
    detail = f"{layer.name} allowlist includes every origin for {entry.name}"
    return LayerDecision(layer=layer.name, decision=Decision.ALLOWED, basis=Basis.ALLOWLIST_MATCH, detail=detail)


def _combine(layer_decisions: Sequence[LayerDecision]) -> tuple[Decision, str]:
    denied = [layer for layer in layer_decisions if layer.decision == Decision.DENIED]
    allowed = [layer for layer in layer_decisions if layer.decision == Decision.ALLOWED]
    if denied:
        detail = "denied by " + ", ".join(layer.layer for layer in denied) + ": " + "; ".join(layer.detail for layer in denied)
        return Decision.DENIED, detail
    if allowed:
        undeclared = [layer.layer for layer in layer_decisions if layer.decision == Decision.UNDECLARED]
        suffix = f"; no constraint from {', '.join(undeclared)}" if undeclared else ""
        detail = "allowed by " + ", ".join(layer.layer for layer in allowed) + suffix
        return Decision.ALLOWED, detail
    return Decision.UNDECLARED, "no layer declares frame-ancestors"


def _parse_layers(
    raw_layers: Any,
    *,
    page_path: str,
    named_policies: Mapping[str, Policy],
    warnings: list[str],
) -> tuple[Layer, ...]:
    if raw_layers is None:
        return ()
    if isinstance(raw_layers, Sequence) and not isinstance(raw_layers, (str, bytes)):
        raise AncestorConfigError(f"page {page_path!r} layers must be an object keyed by layer name")
    if not isinstance(raw_layers, Mapping):
        raise AncestorConfigError(f"page {page_path!r} layers must be an object")

    layers: list[Layer] = []
    for layer_name, policy_value in raw_layers.items():
        if not isinstance(layer_name, str) or not layer_name:
            raise AncestorConfigError(f"page {page_path!r} has an invalid layer name")
        if isinstance(policy_value, str):
            policy = named_policies.get(policy_value)
            if policy is None:
                raise AncestorConfigError(f"page {page_path!r} layer {layer_name!r} references unknown policy {policy_value!r}")
        else:
            policy = _parse_policy(f"{page_path}:{layer_name}", policy_value)
        if policy.has_default_src and policy.frame_ancestors is None:
            warning = (
                f"page {page_path!r} layer {layer_name!r} policy {policy.name!r} sets default-src but no "
                "frame-ancestors; default-src is not inherited"
            )
            if warning not in warnings:
                warnings.append(warning)
        layers.append(Layer(name=layer_name, policy=policy))
    return tuple(layers)


def build_matrix(manifest: Mapping[str, Any]) -> AncestorMatrix:
    if not isinstance(manifest, Mapping):
        raise AncestorConfigError("manifest must be a JSON object")

    warnings: list[str] = []
    default_origin_value = manifest.get("default_origin")
    default_origin = Origin.parse(default_origin_value, field="default_origin") if default_origin_value else None

    raw_entries = manifest.get("entries")
    if not isinstance(raw_entries, Mapping) or not raw_entries:
        raise AncestorConfigError("manifest must define a non-empty entries object")
    entries = tuple(_parse_entry(str(name), value) for name, value in raw_entries.items())
    entry_index = _entry_index(entries)

    raw_policies = manifest.get("policies", {})
    if raw_policies is None:
        raw_policies = {}
    if not isinstance(raw_policies, Mapping):
        raise AncestorConfigError("manifest policies must be an object")
    named_policies = {str(name): _parse_policy(str(name), value) for name, value in raw_policies.items()}

    rules: dict[str, tuple[SourceRule, ...]] = {}
    for policy in named_policies.values():
        if policy.frame_ancestors is not None:
            rules[policy.name] = _parse_rules(
                policy.frame_ancestors,
                policy_name=policy.name,
                entries=entry_index,
                warnings=warnings,
            )

    raw_pages = manifest.get("pages")
    if not isinstance(raw_pages, Sequence) or isinstance(raw_pages, (str, bytes)) or not raw_pages:
        raise AncestorConfigError("manifest must define a non-empty pages array")

    pages: list[Page] = []
    seen_paths: set[str] = set()
    for raw_page in raw_pages:
        if not isinstance(raw_page, Mapping):
            raise AncestorConfigError("each page must be an object")
        path = raw_page.get("path")
        if not isinstance(path, str) or not path.startswith("/"):
            raise AncestorConfigError(f"page path must start with '/': {path!r}")
        if path in seen_paths:
            raise AncestorConfigError(f"page path {path!r} is defined more than once")
        seen_paths.add(path)
        origin_value = raw_page.get("origin")
        if origin_value is None:
            if default_origin is None:
                raise AncestorConfigError(f"page {path!r} must define an origin or the manifest must define default_origin")
            origin = default_origin
        else:
            origin = Origin.parse(origin_value, field=f"page {path!r} origin")
        layers = _parse_layers(
            raw_page.get("layers"),
            page_path=path,
            named_policies=named_policies,
            warnings=warnings,
        )
        for layer in layers:
            if layer.policy.frame_ancestors is not None and layer.policy.name not in rules:
                rules[layer.policy.name] = _parse_rules(
                    layer.policy.frame_ancestors,
                    policy_name=layer.policy.name,
                    entries=entry_index,
                    warnings=warnings,
                )
        pages.append(Page(path=path, origin=origin, layers=layers))

    cells: list[MatrixCell] = []
    for page in pages:
        for entry in entries:
            layer_decisions = tuple(_layer_decision(layer, entry, page, rules=rules) for layer in page.layers)
            decision, detail = _combine(layer_decisions)
            cells.append(
                MatrixCell(
                    page=page.path,
                    entry=entry.name,
                    layers=layer_decisions,
                    decision=decision,
                    detail=detail,
                )
            )

    return AncestorMatrix(entries=entries, pages=tuple(pages), cells=tuple(cells), warnings=tuple(warnings))


def matrix_from_file(path: str | Path) -> AncestorMatrix:
    manifest_path = Path(path)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise AncestorConfigError(f"cannot read manifest {manifest_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise AncestorConfigError(f"manifest {manifest_path} is not valid JSON: {exc}") from exc
    return build_matrix(manifest)


def compare_matrices(baseline: AncestorMatrix, candidate: AncestorMatrix, *, entry: str | None = None) -> AncestorDiff:
    baseline_pages = {page.path: page for page in baseline.pages}
    candidate_pages = {page.path: page for page in candidate.pages}
    added_pages = tuple(path for path in candidate_pages if path not in baseline_pages)
    removed_pages = tuple(path for path in baseline_pages if path not in candidate_pages)

    losses: list[CellChange] = []
    gains: list[CellChange] = []
    weakened: list[CellChange] = []
    hardened: list[CellChange] = []
    unchanged_allowed: list[tuple[str, str]] = []
    unchanged_denied: list[tuple[str, str]] = []
    entry_order = [item.name for item in candidate.entries]
    entry_order.extend(item.name for item in baseline.entries if item.name not in entry_order)
    page_order = [page.path for page in candidate.pages]
    page_order.extend(path for path in baseline_pages if path not in candidate_pages)

    baseline_cells = {(cell.page, cell.entry): cell for cell in baseline.cells}
    candidate_cells = {(cell.page, cell.entry): cell for cell in candidate.cells}

    for page_path in page_order:
        if page_path in added_pages or page_path in removed_pages:
            continue
        for entry_name in entry_order:
            if entry is not None and entry_name != entry:
                continue
            key = (page_path, entry_name)
            if key not in baseline_cells or key not in candidate_cells:
                continue
            before = baseline_cells[key]
            after = candidate_cells[key]
            if before.decision == after.decision:
                if after.decision == Decision.ALLOWED:
                    unchanged_allowed.append((page_path, entry_name))
                elif after.decision == Decision.DENIED:
                    unchanged_denied.append((page_path, entry_name))
                continue
            layer_names: list[str] = []
            for page in (baseline_pages[page_path], candidate_pages[page_path]):
                for layer in page.layers:
                    if layer.name not in layer_names:
                        layer_names.append(layer.name)
            changed_layers = tuple(name for name in layer_names if _layer_signature(before.layer(name)) != _layer_signature(after.layer(name)))
            change = CellChange(
                page=page_path,
                entry=entry_name,
                before=before,
                after=after,
                changed_layers=changed_layers,
            )
            if before.decision != Decision.DENIED and after.decision == Decision.DENIED:
                losses.append(change)
            elif before.decision == Decision.DENIED and after.decision != Decision.DENIED:
                gains.append(change)
            elif before.decision == Decision.ALLOWED and after.decision == Decision.UNDECLARED:
                weakened.append(change)
            elif before.decision == Decision.UNDECLARED and after.decision == Decision.ALLOWED:
                hardened.append(change)

    return AncestorDiff(
        baseline=baseline,
        candidate=candidate,
        losses=tuple(losses),
        gains=tuple(gains),
        weakened=tuple(weakened),
        hardened=tuple(hardened),
        unchanged_allowed=tuple(unchanged_allowed),
        unchanged_denied=tuple(unchanged_denied),
        added_pages=added_pages,
        removed_pages=removed_pages,
    )


def _layer_signature(layer: LayerDecision | None) -> tuple[str, str] | None:
    if layer is None:
        return None
    return (layer.decision.value, layer.basis.value)


def _write_output(text: str, output: str | None) -> None:
    if output is None:
        sys.stdout.write(text)
    else:
        Path(output).write_text(text, encoding="utf-8")


def _render_matrix(matrix: AncestorMatrix, output_format: str) -> str:
    if output_format == "json":
        return matrix.to_json()
    if output_format == "csv":
        return matrix.to_csv()
    return matrix.to_markdown()


def _render_diff(diff: AncestorDiff, output_format: str) -> str:
    if output_format == "json":
        return diff.to_json()
    return diff.to_markdown()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="csp-ancestors", description="Build frame-ancestors permission matrices before deployment.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    matrix_parser = subparsers.add_parser("matrix", help="render the ancestor permission matrix for a manifest")
    matrix_parser.add_argument("manifest", help="path to the ancestor manifest JSON file")
    matrix_parser.add_argument("--format", choices=("markdown", "json", "csv"), default="markdown")
    matrix_parser.add_argument("--output", help="write the report to this path instead of stdout")

    compare_parser = subparsers.add_parser("compare", help="compare two manifests and report embedding losses")
    compare_parser.add_argument("baseline", help="path to the baseline ancestor manifest")
    compare_parser.add_argument("candidate", help="path to the candidate ancestor manifest")
    compare_parser.add_argument("--entry", help="only compare this canonical entry name")
    compare_parser.add_argument("--format", choices=("json", "markdown"), default="markdown")
    compare_parser.add_argument("--output", help="write the report to this path instead of stdout")
    compare_parser.add_argument("--fail-on-loss", action="store_true", help="exit with status 1 when embedding is lost")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "matrix":
            matrix = matrix_from_file(args.manifest)
            _write_output(_render_matrix(matrix, args.format), args.output)
            return 0

        baseline = matrix_from_file(args.baseline)
        candidate = matrix_from_file(args.candidate)
        diff = compare_matrices(baseline, candidate, entry=args.entry)
        _write_output(_render_diff(diff, args.format), args.output)
        if args.fail_on_loss and diff.has_losses:
            return 1
        return 0
    except AncestorConfigError as exc:
        parser.error(str(exc))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
