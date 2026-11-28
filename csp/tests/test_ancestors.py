from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from django.core.management import call_command
from django.core.management.base import CommandError

import pytest

from csp.ancestors import (
    AncestorConfigError,
    Basis,
    Decision,
    build_matrix,
    compare_matrices,
    main,
    matrix_from_file,
)

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "examples" / "ancestors"


def _manifest(pages: list[dict[str, Any]], entries: dict[str, Any] | None = None, policies: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "default_origin": "https://knowledge.internal",
        "entries": entries
        or {
            "kb-shell": {"origins": ["https://kb-shell.knowledge.internal"], "aliases": ["shell"]},
            "kb-admin": {"origins": ["https://kb-admin.knowledge.internal"], "aliases": ["admin"]},
        },
        "policies": policies or {},
        "pages": pages,
    }


def test_undeclared_layer_does_not_inherit_default_src() -> None:
    matrix = build_matrix(
        _manifest(
            pages=[{"path": "/status", "layers": {"site": "default-only", "view": "open"}}],
            policies={
                "default-only": {"default-src": ["'self'"]},
                "open": {"frame-ancestors": ["@shell"]},
            },
        )
    )

    cell = matrix.cell("/status", "kb-shell")
    assert cell.decision == Decision.ALLOWED
    site = cell.layer("site")
    assert site is not None
    assert site.decision == Decision.UNDECLARED
    assert site.basis == Basis.NO_DECLARATION
    assert "default-src is not inherited" in site.detail
    assert matrix.warnings


def test_explicit_none_vetoes_an_allowing_layer() -> None:
    matrix = build_matrix(
        _manifest(
            pages=[{"path": "/admin", "layers": {"site": "open", "view": "deny"}}],
            policies={
                "open": {"frame-ancestors": ["@shell", "@admin"]},
                "deny": {"frame-ancestors": ["'none'"]},
            },
        )
    )

    cell = matrix.cell("/admin", "kb-admin")
    assert cell.decision == Decision.DENIED
    site = cell.layer("site")
    view = cell.layer("view")
    assert site is not None
    assert view is not None
    assert site.decision == Decision.ALLOWED
    assert view.basis == Basis.EXPLICIT_NONE
    assert "explicitly denies" in cell.detail


def test_empty_allowlist_denies_everything() -> None:
    matrix = build_matrix(
        _manifest(
            pages=[{"path": "/empty", "layers": {"site": "empty"}}],
            policies={"empty": {"frame-ancestors": []}},
        )
    )

    cell = matrix.cell("/empty", "kb-shell")
    assert cell.decision == Decision.DENIED
    site = cell.layer("site")
    assert site is not None
    assert site.basis == Basis.EMPTY_ALLOWLIST


def test_two_allowlists_intersect() -> None:
    matrix = build_matrix(
        _manifest(
            pages=[{"path": "/articles", "layers": {"site": "site", "view": "view"}}],
            policies={
                "site": {"frame-ancestors": ["@shell", "@admin"]},
                "view": {"frame-ancestors": ["@shell"]},
            },
        )
    )

    assert matrix.cell("/articles", "kb-shell").decision == Decision.ALLOWED
    admin = matrix.cell("/articles", "kb-admin")
    assert admin.decision == Decision.DENIED
    view = admin.layer("view")
    assert view is not None
    assert view.basis == Basis.ALLOWLIST_MISS
    assert "does not include" in admin.detail


def test_absent_layer_is_transparent_but_all_absent_is_undeclared() -> None:
    one_layer = build_matrix(
        _manifest(
            pages=[{"path": "/", "layers": {"site": "open"}}],
            policies={"open": {"frame-ancestors": ["@shell"]}},
        )
    )
    none_layers = build_matrix(_manifest(pages=[{"path": "/", "layers": {}}]))

    assert one_layer.cell("/", "kb-shell").decision == Decision.ALLOWED
    assert none_layers.cell("/", "kb-shell").decision == Decision.UNDECLARED


def test_aliases_are_reused_across_layers_and_pages() -> None:
    matrix = build_matrix(
        _manifest(
            pages=[
                {"path": "/a", "layers": {"site": "site", "view": "view"}},
                {"path": "/b", "layers": {"site": "site", "view": "view"}},
            ],
            policies={
                "site": {"frame-ancestors": ["@shell", "@admin"]},
                "view": {"frame-ancestors": ["@shell", "@admin"]},
            },
        )
    )

    assert matrix.cell("/a", "kb-shell").decision == Decision.ALLOWED
    assert matrix.cell("/b", "kb-admin").decision == Decision.ALLOWED
    assert {entry.name for entry in matrix.entries} == {"kb-shell", "kb-admin"}


def test_host_wildcards_schemes_ports_and_self() -> None:
    matrix = build_matrix(
        {
            "default_origin": "https://knowledge.internal",
            "entries": {
                "local": {"origins": ["https://knowledge.internal"]},
                "wild": {"origins": ["https://cdn.example.com:8443"]},
                "other-port": {"origins": ["https://cdn.example.com"]},
            },
            "policies": {
                "rules": {"frame-ancestors": ["'self'", "https://*.example.com:8443"]},
            },
            "pages": [{"path": "/", "layers": {"site": "rules"}}],
        }
    )

    assert matrix.cell("/", "local").decision == Decision.ALLOWED
    assert matrix.cell("/", "wild").decision == Decision.ALLOWED
    assert matrix.cell("/", "other-port").decision == Decision.DENIED


def test_scheme_source_matches_any_host_and_port() -> None:
    matrix = build_matrix(
        {
            "default_origin": "https://knowledge.internal",
            "entries": {
                "secure": {"origins": ["https://cdn.example.com:8443"]},
                "insecure": {"origins": ["http://cdn.example.com:8080"]},
            },
            "policies": {"https-only": {"frame-ancestors": ["https:"]}},
            "pages": [{"path": "/", "layers": {"site": "https-only"}}],
        }
    )

    assert matrix.cell("/", "secure").decision == Decision.ALLOWED
    assert matrix.cell("/", "insecure").decision == Decision.DENIED


def test_path_qualified_entry_origins_and_sources() -> None:
    matrix = build_matrix(
        {
            "default_origin": "https://knowledge.internal",
            "entries": {
                "app": {"origins": ["https://cdn.example.com/app/"]},
                "other": {"origins": ["https://cdn.example.com/other/"]},
            },
            "policies": {"app-only": {"frame-ancestors": ["https://cdn.example.com/app/"]}},
            "pages": [{"path": "/", "layers": {"site": "app-only"}}],
        }
    )

    assert matrix.cell("/", "app").decision == Decision.ALLOWED
    assert matrix.cell("/", "other").decision == Decision.DENIED


def test_all_origins_behind_an_entry_must_match() -> None:
    matrix = build_matrix(
        {
            "default_origin": "https://knowledge.internal",
            "entries": {
                "proxy": {
                    "origins": ["https://proxy-a.knowledge.internal", "https://proxy-b.knowledge.internal"],
                    "aliases": ["shared-proxy"],
                }
            },
            "policies": {"partial": {"frame-ancestors": ["https://proxy-a.knowledge.internal"]}},
            "pages": [{"path": "/", "layers": {"site": "partial"}}],
        }
    )

    cell = matrix.cell("/", "proxy")
    assert cell.decision == Decision.DENIED
    assert "proxy-b.knowledge.internal" in cell.detail


def test_none_mixed_with_other_sources_is_rejected() -> None:
    with pytest.raises(AncestorConfigError, match="mixes 'none'"):
        build_matrix(
            _manifest(
                pages=[{"path": "/", "layers": {"site": "bad"}}],
                policies={"bad": {"frame-ancestors": ["'none'", "@shell"]}},
            )
        )


def test_unknown_alias_is_rejected() -> None:
    with pytest.raises(AncestorConfigError, match="unknown entry"):
        build_matrix(
            _manifest(
                pages=[{"path": "/", "layers": {"site": "bad"}}],
                policies={"bad": {"frame-ancestors": ["@missing"]}},
            )
        )


def test_compare_reports_exact_page_losses() -> None:
    baseline = matrix_from_file(EXAMPLES / "knowledge-center.json")
    candidate = matrix_from_file(EXAMPLES / "knowledge-center-view-regression.json")
    diff = compare_matrices(baseline, candidate)

    assert {(change.page, change.entry) for change in diff.losses} == {
        ("/articles", "kb-admin"),
        ("/search", "kb-admin"),
    }
    assert all(change.changed_layers == ("view",) for change in diff.losses)
    assert not diff.gains
    assert ("/", "kb-admin") in diff.unchanged_allowed
    assert ("/status", "kb-admin") in diff.unchanged_allowed
    assert ("/admin", "kb-admin") in diff.unchanged_denied


def test_compare_separates_blocked_embedding_from_removed_allowlist() -> None:
    open_matrix = build_matrix(
        _manifest(
            pages=[{"path": "/", "layers": {"site": "open"}}],
            policies={"open": {"frame-ancestors": ["@shell", "@admin"]}},
        )
    )
    default_matrix = build_matrix(
        _manifest(
            pages=[{"path": "/", "layers": {"site": "default-only"}}],
            policies={"default-only": {"default-src": ["'self'"]}},
        )
    )
    deny_matrix = build_matrix(
        _manifest(
            pages=[{"path": "/", "layers": {"site": "deny"}}],
            policies={"deny": {"frame-ancestors": ["'none'"]}},
        )
    )

    weakened = compare_matrices(open_matrix, default_matrix)
    assert not weakened.losses
    assert len(weakened.weakened) == 2

    blocked = compare_matrices(default_matrix, deny_matrix)
    assert len(blocked.losses) == 2
    assert not blocked.weakened


def test_cli_matrix_json_and_fail_on_loss(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["matrix", str(EXAMPLES / "knowledge-center.json"), "--format", "json"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert len(output["cells"]) == 10

    assert main(["compare", str(EXAMPLES / "knowledge-center.json"), str(EXAMPLES / "knowledge-center-view-regression.json")]) == 0
    assert "Lost embeddings: **2**" in capsys.readouterr().out
    assert (
        main(
            [
                "compare",
                str(EXAMPLES / "knowledge-center.json"),
                str(EXAMPLES / "knowledge-center-view-regression.json"),
                "--fail-on-loss",
            ]
        )
        == 1
    )
    output_path = tmp_path / "matrix.csv"
    assert main(["matrix", str(EXAMPLES / "knowledge-center.json"), "--format", "csv", "--output", str(output_path)]) == 0
    assert output_path.read_text(encoding="utf-8").startswith("page,entry,site,view,effective,detail\n")


def test_management_command(capsys: pytest.CaptureFixture[str]) -> None:
    call_command("csp_ancestor_matrix", str(EXAMPLES / "knowledge-center.json"), format="json")
    output = json.loads(capsys.readouterr().out)
    assert output["entries"][0]["name"] == "kb-shell"

    with pytest.raises(CommandError, match="embedding was lost"):
        call_command(
            "csp_ancestor_matrix",
            str(EXAMPLES / "knowledge-center-view-regression.json"),
            baseline=str(EXAMPLES / "knowledge-center.json"),
            fail_on_loss=True,
        )


@pytest.mark.parametrize(
    ("artifact", "renderer"),
    [
        ("knowledge-center-matrix.md", lambda matrix, _: matrix.to_markdown()),
        ("knowledge-center-matrix.json", lambda matrix, _: matrix.to_json()),
    ],
)
def test_matrix_artifact_is_current(artifact: str, renderer: Any) -> None:
    matrix = matrix_from_file(EXAMPLES / "knowledge-center.json")
    assert (EXAMPLES / artifact).read_text(encoding="utf-8") == renderer(matrix, None)


@pytest.mark.parametrize(
    ("artifact", "renderer"),
    [
        ("knowledge-center-regression.md", lambda diff, _: diff.to_markdown()),
        ("knowledge-center-regression.json", lambda diff, _: diff.to_json()),
    ],
)
def test_regression_artifact_is_current(artifact: str, renderer: Any) -> None:
    baseline = matrix_from_file(EXAMPLES / "knowledge-center.json")
    candidate = matrix_from_file(EXAMPLES / "knowledge-center-view-regression.json")
    assert (EXAMPLES / artifact).read_text(encoding="utf-8") == renderer(compare_matrices(baseline, candidate), None)
