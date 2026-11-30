from __future__ import annotations

import json
import os
from pathlib import Path

from csp.template_audit import (
    AllowedRelationship,
    RequestContext,
    audit_template_dependencies,
    audit_templates,
    infer_resource_directives,
)


def _write(path: Path, source: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return path


def test_shared_template_requires_nested_tenant_approval() -> None:
    manifest = {
        "pages/home.html": {
            "source": "{% extends 'shared/base.html' %}{% include 'widgets/alpha.html' %}<img src='https://img.example/a.png'>",
            "directives": {"img-src": ["https://img.example"]},
        },
        "shared/base.html": {
            "source": "<main></main>",
            "directives": {"default-src": ["'self'"]},
        },
        "widgets/alpha.html": {
            "source": "<script src='https://alpha.example/app.js'></script>",
            "directives": {"script-src": ["https://alpha.example"]},
        },
    }
    relationships = [
        AllowedRelationship(tenant="alpha", parent="pages/home.html", child="shared/base.html"),
        AllowedRelationship(
            tenant="alpha",
            parent="pages/home.html",
            child="widgets/alpha.html",
            directives={"script-src": ["https://alpha.example"]},
        ),
        AllowedRelationship(tenant="beta", parent="pages/home.html", child="shared/base.html"),
    ]

    report = audit_templates(
        manifest,
        relationships,
        request_contexts=[RequestContext("alpha", "pages/home.html"), RequestContext("beta", "pages/home.html")],
    )

    alpha = report.contexts["alpha:pages/home.html"]
    beta = report.contexts["beta:pages/home.html"]
    assert alpha.proven is True
    assert beta.proven is False
    assert [item.kind for item in beta.unproven] == ["tenant_not_permitted"]
    assert "script-src" in alpha.required_directives
    assert "script-src" not in beta.required_directives
    assert report.required_directives["script-src"] == ("https://alpha.example",)
    assert report.unproven_context_keys == ("beta:pages/home.html",)


def test_same_named_templates_in_two_directories_are_not_approved_by_name(tmp_path: Path) -> None:
    first_dir = tmp_path / "tenant-a"
    second_dir = tmp_path / "tenant-b"
    first_base = _write(first_dir / "base.html", "<img src='https://a.example/a.png'>")
    second_base = _write(second_dir / "base.html", "<img src='https://b.example/b.png'>")
    page = _write(tmp_path / "page.html", "{% extends 'base.html' %}")

    manifest = {
        str(page): {"path": str(page)},
        str(first_base): {"path": str(first_base)},
        str(second_base): {"path": str(second_base)},
    }
    context = RequestContext("tenant-a", str(page))

    # A basename-only approval cannot select one of two origins.  The audit must
    # refuse to merge both approvals into one filename grant.
    ambiguous = audit_templates(
        manifest,
        [AllowedRelationship(tenant="tenant-a", parent=str(page), child="base.html")],
        request_contexts=[context],
    )
    ambiguous_context = ambiguous.contexts[context.key]
    assert ambiguous_context.proven is False
    assert [item.kind for item in ambiguous_context.unproven] == ["ambiguous_template"]
    assert {os.path.realpath(item) for item in ambiguous_context.unproven[0].candidates} == {
        os.path.realpath(first_base),
        os.path.realpath(second_base),
    }
    assert "could not be resolved uniquely" in ambiguous.warnings[0]

    # With loader precedence known, the name resolves to one origin.  The other
    # origin still needs its own origin-specific approval.
    report = audit_templates(
        manifest,
        [
            AllowedRelationship(tenant="tenant-a", parent=str(page), child=str(first_base)),
            AllowedRelationship(tenant="tenant-b", parent=str(page), child=str(second_base)),
        ],
        request_contexts=[RequestContext("tenant-a", str(page)), RequestContext("tenant-b", str(page))],
        search_dirs=[str(first_dir), str(second_dir)],
    )
    first_context = report.contexts[f"tenant-a:{page}"]
    second_context = report.contexts[f"tenant-b:{page}"]
    assert first_context.proven is True
    assert first_context.visited == (str(page), str(first_base))
    assert first_context.required_directives["img-src"] == ("https://a.example",)
    assert second_context.proven is False
    assert [item.kind for item in second_context.unproven] == ["tenant_not_permitted"]
    assert second_context.entry == str(page)


def test_dynamic_dependencies_and_resources_are_recorded_as_unproven() -> None:
    report = audit_template_dependencies(
        {
            "page.html": {
                "source": "{% extends layout %}<script src='{{ script_url }}'></script>",
            }
        },
        [],
        request_contexts=[("tenant-a", "page.html")],
    )

    context = report.contexts["tenant-a:page.html"]
    assert context.proven is False
    assert {item.kind for item in context.unproven} == {"dynamic_dependency", "dynamic_resource"}
    assert context.required_directives["script-src"] == ()


def test_nested_policy_rejects_a_source_outside_the_tenant_grant() -> None:
    manifest = {
        "page.html": {"source": "{% include 'widget.html' %}"},
        "widget.html": {
            "source": "<script src='https://code.example/app.js'></script>",
            "directives": {"script-src": ["https://code.example", "https://evil.example"]},
        },
    }
    report = audit_templates(
        manifest,
        [
            AllowedRelationship(
                tenant="tenant-a",
                parent="page.html",
                child="widget.html",
                directives={"script-src": ["https://code.example"]},
            )
        ],
        request_contexts=[("tenant-a", "page.html")],
    )

    context = report.contexts["tenant-a:page.html"]
    assert context.proven is False
    assert [item.kind for item in context.unproven] == ["source_not_allowed"]
    assert context.required_directives["script-src"] == ("https://code.example", "https://evil.example")
    assert context.approved_directives["script-src"] == ("https://code.example",)


def test_mapping_manifest_and_nested_relationship_inputs() -> None:
    report = audit_template_dependencies(
        {
            "templates": {
                "pages/home.html": {
                    "source": "{% extends 'shared/base.html' %}{% include 'widgets/alpha.html' %}",
                },
                "shared/base.html": {"source": "<main></main>"},
                "widgets/alpha.html": {
                    "source": "<script src='https://alpha.example/app.js'></script>",
                    "directives": {"script-src": ["https://alpha.example"]},
                },
            },
            "request_contexts": [("alpha", "pages/home.html")],
        },
        {
            "alpha": {
                "pages/home.html": {
                    "shared/base.html": None,
                    "widgets/alpha.html": {"script-src": ["https://alpha.example"]},
                }
            }
        },
    )

    context = report.contexts["alpha:pages/home.html"]
    assert context.proven is True
    assert context.required_directives["script-src"] == ("https://alpha.example",)


def test_inferred_directives_can_be_disabled() -> None:
    manifest = {"page.html": {"source": "<script src='https://cdn.example/app.js'></script>"}}
    inferred = audit_templates(manifest, [], request_contexts=[("tenant-a", "page.html")])
    explicit_only = audit_templates(
        manifest,
        [],
        request_contexts=[("tenant-a", "page.html")],
        infer_resources=False,
    )

    assert inferred.required_directives["script-src"] == ("https://cdn.example",)
    assert "script-src" not in explicit_only.required_directives


def test_compact_triples_and_keyword_aliases() -> None:
    report = audit_template_dependencies(
        template_manifest={
            "page.html": {"source": "{% include 'widget.html' %}"},
            "widget.html": {"directives": {"script-src": ["https://cdn.example"]}},
        },
        allow_relationships=[("tenant-a", "page.html", "widget.html")],
        request_contexts=[("tenant-a", "page.html")],
    )

    context = report.contexts["tenant-a:page.html"]
    assert context.proven is True
    assert context.required_directives["script-src"] == ("https://cdn.example",)


def test_template_level_tenant_restriction_is_unproven() -> None:
    report = audit_templates(
        {
            "page.html": {"source": "{% include 'widget.html' %}"},
            "widget.html": {
                "tenant": "tenant-a",
                "directives": {"img-src": ["https://images.example"]},
            },
        },
        [AllowedRelationship(tenant="tenant-b", parent="page.html", child="widget.html")],
        request_contexts=[("tenant-b", "page.html")],
    )

    context = report.contexts["tenant-b:page.html"]
    assert context.proven is False
    assert [item.kind for item in context.unproven] == ["tenant_not_permitted"]


def test_report_is_json_serializable_and_exposes_aliases() -> None:
    report = audit_templates(
        {"page.html": {"directives": {"img-src": ["https://img.example"]}}},
        [],
        request_contexts=[("tenant-a", "page.html")],
    )

    payload = report.as_dict()
    encoded = json.dumps(payload)
    assert "required_directives" in encoded
    assert report["directives"] == report.required_directives
    assert report["unproven_request_contexts"] == ()
    assert report.get("missing", "fallback") == "fallback"


def test_resource_directive_inference_covers_common_tags() -> None:
    directives = infer_resource_directives(
        """
        <link rel="stylesheet" href="/static/app.css">
        <script src="https://cdn.example/app.js"></script>
        <iframe src="https://frames.example/embed"></iframe>
        <form action="https://forms.example/submit"></form>
        """
    )

    assert directives["style-src"] == ("'self'",)
    assert directives["script-src"] == ("https://cdn.example",)
    assert directives["frame-src"] == ("https://frames.example",)
    assert directives["form-action"] == ("https://forms.example",)
