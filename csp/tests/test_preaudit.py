from __future__ import annotations

import base64
import hashlib

from csp.constants import NONCE, STRICT_DYNAMIC
from csp.preaudit import (
    DYNAMIC,
    PARSER,
    TRUSTED,
    UNKNOWN,
    UNTRUSTED,
    BrowserCapabilities,
    PreauditReport,
    ScriptDependency,
    audit_from_dict,
    preaudit,
    scan_template,
)


def _finding_codes(report: PreauditReport) -> set[str]:
    return {finding.code for finding in report.findings}


def test_scan_template_only_collects_explicit_script_declarations() -> None:
    scan = scan_template(
        """
        <div nonce="not-a-script">hello</div>
        <script id="loader" nonce="{{ CSP_NONCE }}" src="/loader.js"></script>
        <script>const text = "<script src='/not-a-resource'></script>";</script>
        """
    )

    assert [script.name for script in scan.scripts] == ["loader", "inline@4"]
    assert scan.scripts[0].src == "/loader.js"
    assert scan.scripts[0].parser_inserted is True
    assert [usage.applies_to_script for usage in scan.nonce_usages] == [False, True]


def test_missing_nonce_root_leaves_dynamic_chain_untrusted() -> None:
    report = preaudit(
        "script-src 'strict-dynamic' 'nonce-abc'",
        '<script id="loader" src="/loader.js"></script>',
        resources=[{"id": "widget", "src": "/widget.js"}],
        dependencies=[{"parent": "loader", "child": "widget", "insertion": DYNAMIC}],
    )

    assert report.nonce_roots == ()
    assert report.strict is not None
    assert report.strict.results["loader"].status == UNTRUSTED
    assert report.strict.results["widget"].status == UNTRUSTED
    assert report.strict.results["widget"].path == ("loader", "widget")
    assert "nonce-root-missing" in _finding_codes(report)


def test_nonce_root_propagates_only_through_dynamic_insertion() -> None:
    report = preaudit(
        "script-src 'strict-dynamic' 'nonce-abc'",
        '<script id="loader" nonce="{{ CSP_NONCE }}" src="/loader.js"></script>',
        resources=[
            {"id": "runtime", "src": "/runtime.js"},
            {"id": "parser-child", "src": "/parser.js"},
        ],
        dependencies=[
            {"parent": "loader", "child": "runtime", "insertion": DYNAMIC},
            {"parent": "loader", "child": "parser-child", "insertion": PARSER},
        ],
    )

    assert report.strict is not None
    assert report.strict.results["loader"].status == TRUSTED
    assert report.strict.results["runtime"].status == TRUSTED
    assert report.strict.results["runtime"].path == ("loader", "runtime")
    assert report.strict.results["parser-child"].status == UNTRUSTED
    assert "strict-dynamic" in report.strict.results["parser-child"].reason
    assert "strict-dynamic-parser-blocked" in _finding_codes(report)


def test_explicit_parser_insertion_wins_over_a_dynamic_dependency_default() -> None:
    report = preaudit(
        "script-src 'strict-dynamic' 'nonce-abc'",
        '<script id="loader" nonce="{{ CSP_NONCE }}" src="/loader.js"></script>',
        resources=[{"id": "parser-child", "src": "/parser.js", "parser_inserted": True}],
        dependencies=[{"parent": "loader", "child": "parser-child"}],
    )

    assert report.strict is not None
    assert report.strict.results["parser-child"].status == UNTRUSTED
    assert "parser-inserted" in report.strict.results["parser-child"].reason


def test_cycle_without_nonce_root_is_not_bootstrapped() -> None:
    report = preaudit(
        "script-src 'strict-dynamic' 'nonce-abc'",
        resources=[
            {"id": "a", "src": "/a.js", "parser_inserted": False},
            {"id": "b", "src": "/b.js", "parser_inserted": False},
            {"id": "c", "src": "/c.js", "parser_inserted": False},
        ],
        dependencies=[("a", "b"), ("b", "c"), ("c", "b")],
    )

    assert report.strict is not None
    assert {result.status for result in report.strict.results.values()} == {UNTRUSTED}
    assert report.cycles == (("b", "c", "b"),)
    cycle_finding = next(finding for finding in report.findings if finding.code == "cyclic-dynamic-dependency")
    assert cycle_finding.path == ("b", "c", "b")


def test_cycle_with_nonce_root_is_trusted_but_cycle_is_reported() -> None:
    report = preaudit(
        "script-src 'strict-dynamic' 'nonce-abc'",
        '<script id="a" nonce="{{ CSP_NONCE }}" src="/a.js"></script>',
        resources=[
            {"id": "b", "src": "/b.js", "parser_inserted": False},
            {"id": "c", "src": "/c.js", "parser_inserted": False},
        ],
        dependencies=[("a", "b"), ("b", "c"), ("c", "b")],
    )

    assert report.strict is not None
    assert report.strict.results["a"].status == TRUSTED
    assert report.strict.results["b"].status == TRUSTED
    assert report.strict.results["c"].status == TRUSTED
    assert report.strict.results["c"].path == ("a", "b", "c")
    cycle_finding = next(finding for finding in report.findings if finding.code == "cyclic-dynamic-dependency")
    assert cycle_finding.severity == "info"
    assert cycle_finding.path == ("b", "c", "b")


def test_unknown_execution_relation_remains_unknown() -> None:
    report = preaudit(
        "script-src 'strict-dynamic' 'nonce-abc'",
        '<script id="loader" nonce="{{ CSP_NONCE }}" src="/loader.js"></script>',
        resources=[{"id": "widget", "src": "/widget.js"}],
        dependencies=[
            {"parent": "loader", "child": "widget", "insertion": DYNAMIC, "relation": "unknown"},
        ],
    )

    assert report.strict is not None
    assert report.strict.results["widget"].status == UNKNOWN
    assert report.strict.results["widget"].status != TRUSTED
    assert "unknown-execution-relation" in _finding_codes(report)
    assert "strict-dynamic-downstream-unknown" in _finding_codes(report)


def test_fallback_host_allowlist_explains_blocked_expansion_path() -> None:
    report = preaudit(
        "script-src 'strict-dynamic' 'nonce-abc'",
        '<script id="loader" nonce="{{ CSP_NONCE }}" src="/loader.js"></script>',
        resources=[{"id": "widget", "src": "https://cdn.example/widget.js"}],
        dependencies=[{"parent": "loader", "child": "widget", "insertion": DYNAMIC}],
        browsers=[
            BrowserCapabilities(name="modern", strict_dynamic=True, nonce=True),
            BrowserCapabilities(name="legacy", strict_dynamic=False, nonce=True),
        ],
    )

    assert report.strict is not None
    assert report.fallback is not None
    assert report.strict.results["widget"].status == TRUSTED
    assert report.fallback.results["widget"].status == UNTRUSTED
    assert report.fallback.results["widget"].path == ("loader", "widget")
    blocked = next(finding for finding in report.findings if finding.code == "fallback-host-blocked")
    assert blocked.browser == "legacy"
    assert blocked.path == ("loader", "widget")
    assert "cdn.example" in blocked.response
    assert "does not" in report.fallback.explanation or "does not" in report.fallback.results["widget"].response


def test_fallback_host_allowlist_can_authorize_dynamic_child() -> None:
    report = preaudit(
        "script-src 'strict-dynamic' 'nonce-abc' https://cdn.example",
        '<script id="loader" nonce="{{ CSP_NONCE }}" src="/loader.js"></script>',
        resources=[{"id": "widget", "src": "https://cdn.example/widget.js"}],
        dependencies=[{"parent": "loader", "child": "widget", "insertion": DYNAMIC}],
        browsers=[BrowserCapabilities(name="legacy", strict_dynamic=False, nonce=True)],
    )

    assert report.fallback is not None
    assert report.fallback.results["loader"].status == TRUSTED
    assert report.fallback.results["widget"].status == TRUSTED
    assert "host allowlist" in report.fallback.results["widget"].reason


def test_nonce_sentinel_and_script_src_elem_effective_directive() -> None:
    report = preaudit(
        {"DIRECTIVES": {"script-src": [STRICT_DYNAMIC, NONCE], "script-src-elem": [STRICT_DYNAMIC, NONCE]}},
        '<script nonce="{{ CSP_NONCE }}" src="/app.js"></script>',
        browsers=BrowserCapabilities(name="modern", strict_dynamic=True, nonce=True),
    )

    assert report.policy.effective_directive == "script-src-elem"
    assert report.policy.nonce_sentinel is True
    assert report.nonce_roots == ("/app.js",)
    assert report.strict is not None
    assert report.strict.results["/app.js"].status == TRUSTED


def test_audit_from_dict_and_json_shape() -> None:
    report = audit_from_dict(
        {
            "policy": "script-src 'strict-dynamic' 'nonce-abc'",
            "template": '<script nonce="{{ CSP_NONCE }}" src="/loader.js"></script>',
            "resources": [{"id": "child", "src": "/child.js"}],
            "dependencies": [{"parent": "/loader.js", "child": "child", "insertion": "dynamic"}],
            "browsers": [{"name": "legacy", "strict_dynamic": False, "nonce": True}],
        }
    )
    data = report.to_dict()

    assert data["nonce_roots"] == ["/loader.js"]
    assert data["browsers"][0]["mode"] == "fallback"
    assert data["browsers"][0]["scripts"]["child"]["path"] == ["/loader.js", "child"]
    assert data["findings"][0]["response"]


def test_inline_hash_can_root_an_explicit_inline_script() -> None:
    content = "const answer = 42;"
    digest = base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()
    report = preaudit(
        f"script-src 'strict-dynamic' 'sha256-{digest}'",
        f"<script>{content}</script>",
        browsers=BrowserCapabilities(name="modern", strict_dynamic=True, nonce=True),
    )

    assert report.nonce_roots == ()
    assert report.strict is not None
    assert report.strict.results["inline@1"].status == TRUSTED
    assert "hash root" in report.strict.results["inline@1"].reason
    assert not any(finding.code == "nonce-root-missing" for finding in report.findings)


def test_dependency_dataclass_accepts_explicit_unknown_relation() -> None:
    dependency = ScriptDependency("root", "child", insertion=DYNAMIC, relation="unknown")
    assert dependency.known is False


def test_explicit_nonce_usage_can_declare_a_root_outside_the_template() -> None:
    report = preaudit(
        "script-src 'strict-dynamic' 'nonce-abc'",
        resources={"loader": "/loader.js", "child": "/child.js"},
        dependencies={"loader": "child"},
        nonce_usages={"loader": "{{ CSP_NONCE }}"},
        browsers=BrowserCapabilities(name="modern", strict_dynamic=True, nonce=True),
    )

    assert report.nonce_roots == ("loader",)
    assert report.strict is not None
    assert report.strict.results["loader"].status == TRUSTED
    assert report.strict.results["child"].status == TRUSTED
    assert report.strict.results["child"].path == ("loader", "child")
