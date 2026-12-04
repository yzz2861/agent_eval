"""Tests for the optional Jinja i18n placeholder contract review."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jinja2 import Environment
from jinja2.ext import InternationalizationExtension
from jinja2.i18n_check import CatalogMessage
from jinja2.i18n_check import check_files
from jinja2.i18n_check import check_messages
from jinja2.i18n_check import check_source
from jinja2.i18n_check import diff_placeholders
from jinja2.i18n_check import extract_template_messages
from jinja2.i18n_check import KIND_EXTRA
from jinja2.i18n_check import KIND_MISSING
from jinja2.i18n_check import main
from jinja2.i18n_check import MessageCatalog
from jinja2.i18n_check import parse_po
from jinja2.i18n_check import placeholder_names

EXAMPLE_DIR = Path(__file__).resolve().parent.parent / "examples" / "i18n_check"


GOOD_SINGULAR_PO = r"""
msgid ""
msgstr ""
"Language: zh_CN\n"
"Plural-Forms: nplurals=1; plural=0;\n"

msgid "Hello, %(name)s!"
msgstr "你好，%(name)s！"
"""


BAD_PLURAL_PO = r"""
msgid ""
msgstr ""
"Language: zh_CN\n"
"Plural-Forms: nplurals=1; plural=0;\n"

msgid "Subject %(customer)s: %(count)s invoice"
msgid_plural "Subject %(customer)s: %(count)s invoices"
msgstr[0] "主题：%(count)s 张账单（账户 %(account)s）"
"""


def test_placeholder_names_handles_escaped_percent() -> None:
    assert placeholder_names("%(a)s %(b)s %(a)s") == ("a", "b")
    assert placeholder_names("100%% %(name)s") == ("name",)
    assert placeholder_names("%%(literal)s") == ()
    assert placeholder_names("%s %d %(x)d") == ("x",)


def test_diff_placeholders_distinguishes_directions() -> None:
    missing, extra = diff_placeholders(["customer", "count"], ["count", "account"])
    assert missing == ("customer",)
    assert extra == ("account",)
    assert diff_placeholders(["a"], ["a"]) == ((), ())


def test_parse_po_context_headers_and_plural_forms() -> None:
    source = r"""
msgid ""
msgstr ""
"Language: fr\n"
"Plural-Forms: nplurals=2; plural=(n > 1);\n"

msgctxt "email"
msgid "Subject %(name)s"
msgid_plural "Subject %(name)s items"
msgstr[0] "Sujet %(name)s"
msgstr[1] "Sujet %(name)s : %(count)s articles"
"""
    entries, headers = parse_po(source, path="sample.po")
    assert headers["language"] == "fr"
    assert headers["plural-forms"] == "nplurals=2; plural=(n > 1);"
    assert len(entries) == 1
    entry = entries[0]
    assert entry.context == "email"
    assert entry.msgid == "Subject %(name)s"
    assert entry.msgid_plural == "Subject %(name)s items"
    assert entry.translations == (
        "Sujet %(name)s",
        "Sujet %(name)s : %(count)s articles",
    )
    assert entry.lineno == 8


def test_message_catalog_from_po_resolves_language_and_forms(tmp_path: Path) -> None:
    catalog_path = tmp_path / "messages.po"
    catalog_path.write_text(BAD_PLURAL_PO, encoding="utf-8")
    catalog = MessageCatalog.from_po(catalog_path)
    assert catalog.language == "zh_CN"
    assert catalog.plural_forms == 1
    entry = catalog.get(None, "Subject %(customer)s: %(count)s invoice")
    assert entry is not None
    assert entry.msgid_plural == "Subject %(customer)s: %(count)s invoices"
    assert entry.translations == ("主题：%(count)s 张账单（账户 %(account)s）",)
    assert entry.lineno == 7


def test_extract_singular_trans_block_with_location() -> None:
    source = "{# note #}\n{% trans name=who %}Hello, {{ name }}!{% endtrans %}\n"
    messages = extract_template_messages(source, name="welcome.html")
    assert len(messages) == 1
    message = messages[0]
    assert message.template == "welcome.html"
    assert message.lineno == 2
    assert message.column == 4
    assert message.function == "gettext"
    assert message.context is None
    assert message.msgid == "Hello, %(name)s!"
    assert message.msgid_plural is None
    assert message.placeholders == ("name",)
    assert message.parameters == ("name",)
    assert message.trans_block is True


def test_extract_plural_trans_block_merges_branch_names() -> None:
    source = (
        "{% trans count=n, customer=name %}"
        "Subject {{ customer }}: {{ count }} invoice"
        "{% pluralize count %}"
        "Subject {{ customer }}: {{ count }} invoices"
        "{% endtrans %}"
    )
    messages = extract_template_messages(source, name="email.html")
    assert len(messages) == 1
    message = messages[0]
    assert message.lineno == 1
    assert message.column == 4
    assert message.function == "ngettext"
    assert message.singular_placeholders == ("customer", "count")
    assert message.plural_placeholders == ("customer", "count")
    assert set(message.placeholders) == {"customer", "count"}
    assert set(message.parameters) == {"count", "customer"}
    assert message.msgid_plural.endswith("invoices")


def test_extract_newstyle_plural_injects_num() -> None:
    env = Environment(extensions=["jinja2.ext.i18n"])
    env.newstyle_gettext = True
    source = (
        "{% trans num=apples %}{{ num }} apple{% pluralize %}"
        "{{ num }} apples{% endtrans %}"
    )
    messages = extract_template_messages(source, environment=env)
    assert len(messages) == 1
    assert messages[0].parameters == ("num",)


def test_extract_inline_calls_and_format_filter() -> None:
    source = (
        '{{ _("User: %(num)s", num=count) }}\n'
        '{{ _("Wrapped: %(name)s")|format(name=who) }}\n'
    )
    messages = extract_template_messages(source, name="inline.html")
    assert [message.function for message in messages] == ["_", "_"]
    assert messages[0].parameters == ("num",)
    assert messages[0].trans_block is False
    assert messages[0].column == 4
    assert messages[1].parameters == ("name",)
    assert messages[1].lineno == 2


def test_check_source_clean_singular_catalog() -> None:
    catalog = MessageCatalog(
        language="zh_CN",
        entries=[
            CatalogMessage(
                language="zh_CN",
                context=None,
                msgid="Hello, %(name)s!",
                msgid_plural=None,
                translations=("你好，%(name)s！",),
            )
        ],
    )
    report = check_source(
        "{% trans name=who %}Hello, {{ name }}!{% endtrans %}",
        [catalog],
        name="welcome.html",
    )
    assert report.ok
    assert report.messages_checked == 1
    assert report.verified_sites[0].template == "welcome.html"
    rendered = report.render_text(verbose=True)
    assert "welcome.html:1:4: OK" in rendered


def test_check_messages_distinguishes_missing_and_extra() -> None:
    messages = extract_template_messages(
        "{% trans count=n, customer=name %}"
        "Subject {{ customer }}: {{ count }} invoice"
        "{% pluralize count %}"
        "Subject {{ customer }}: {{ count }} invoices"
        "{% endtrans %}",
        name="email.html",
    )
    bad = MessageCatalog(
        language="zh_CN",
        entries=[
            CatalogMessage(
                language="zh_CN",
                context=None,
                msgid="Subject %(customer)s: %(count)s invoice",
                msgid_plural="Subject %(customer)s: %(count)s invoices",
                translations=("主题：%(count)s 张（账户 %(account)s）",),
                path="messages.po",
                lineno=10,
            )
        ],
    )
    report = check_messages(messages, [bad])
    assert len(report.issues) == 2
    missing = report.missing
    extra = report.extra
    assert len(missing) == 1
    assert missing[0].kind == KIND_MISSING
    assert missing[0].placeholder == "customer"
    assert missing[0].location == "email.html:1:4"
    assert missing[0].plural_form == 0
    assert missing[0].provided_by_call is True
    assert len(extra) == 1
    assert extra[0].kind == KIND_EXTRA
    assert extra[0].placeholder == "account"
    assert extra[0].provided_by_call is False
    assert extra[0].catalog_path == "messages.po"
    assert report.calls_with_issues == 1


def test_language_filter_skips_other_catalogs() -> None:
    messages = extract_template_messages(
        "{% trans %}Hello {{ name }}{% endtrans %}", name="t.html"
    )
    zh = MessageCatalog(
        language="zh_CN",
        entries=[
            CatalogMessage("zh_CN", None, "Hello %(name)s", None, ("你好 %(name)s",))
        ],
    )
    en_bad = MessageCatalog(
        language="en_US",
        entries=[
            CatalogMessage("en_US", None, "Hello %(name)s", None, ("Hi %(who)s",))
        ],
    )
    filtered = check_messages(messages, [zh, en_bad], languages=["zh_CN"])
    assert filtered.ok
    all_languages = check_messages(messages, [zh, en_bad])
    assert len(all_languages.extra) == 1
    assert all_languages.extra[0].language == "en_US"


def test_cli_reports_issue_location_and_kinds(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    template = tmp_path / "email_subject.html"
    template.write_text(
        "{% trans count=n, customer=name %}"
        "Subject {{ customer }}: {{ count }} invoice"
        "{% pluralize count %}"
        "Subject {{ customer }}: {{ count }} invoices"
        "{% endtrans %}\n",
        encoding="utf-8",
    )
    catalog = tmp_path / "messages.po"
    catalog.write_text(BAD_PLURAL_PO, encoding="utf-8")

    rc = main(["-c", str(catalog), str(template)])
    captured = capsys.readouterr()
    assert rc == 1
    output = captured.out
    assert f"{template}:1:4" in output
    assert "MISSING" in output and "customer" in output
    assert "EXTRA" in output and "account" in output
    assert "1 missing, 1 extra" in output

    rc_json = main(["--json", "-c", str(catalog), str(template)])
    data = json.loads(capsys.readouterr().out)
    assert rc_json == 1
    assert data["summary"] == {
        "call_sites_checked": 1,
        "call_sites_with_issues": 1,
        "missing": 1,
        "extra": 1,
        "issues": 2,
        "warnings": 0,
        "errors": 0,
    }
    kinds = {(issue["kind"], issue["placeholder"]) for issue in data["issues"]}
    assert (KIND_MISSING, "customer") in kinds
    assert (KIND_EXTRA, "account") in kinds
    assert all(issue["location"].endswith(":1:4") for issue in data["issues"])


def test_cli_clean_singular_returns_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    template = tmp_path / "welcome.html"
    template.write_text(
        "{% trans name=who %}Hello, {{ name }}!{% endtrans %}\n",
        encoding="utf-8",
    )
    catalog = tmp_path / "messages.po"
    catalog.write_text(GOOD_SINGULAR_PO, encoding="utf-8")

    rc = main(["-v", "-c", str(catalog), str(template)])
    output = capsys.readouterr().out
    assert rc == 0
    assert "OK" in output
    assert "0 mismatch(es)" in output


def test_cli_missing_template_path_returns_two(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    catalog = tmp_path / "messages.po"
    catalog.write_text(GOOD_SINGULAR_PO, encoding="utf-8")
    rc = main(["-c", str(catalog), str(tmp_path / "does-not-exist.html")])
    assert rc == 2
    assert "not found" in capsys.readouterr().err


def test_extension_check_placeholders_hook(tmp_path: Path) -> None:
    env = Environment(extensions=["jinja2.ext.i18n"])
    extension = next(
        ext
        for ext in env.extensions.values()
        if isinstance(ext, InternationalizationExtension)
    )
    catalog = tmp_path / "messages.po"
    catalog.write_text(GOOD_SINGULAR_PO, encoding="utf-8")
    report = extension.check_placeholders(
        "{% trans name=who %}Hello, {{ name }}!{% endtrans %}",
        [catalog],
        name="hook.html",
    )
    assert report.ok
    assert report.messages_checked == 1


def test_shipped_example_demo_scenario() -> None:
    report = check_files(
        [EXAMPLE_DIR / "templates"],
        [EXAMPLE_DIR / "locales" / "zh_CN" / "LC_MESSAGES" / "messages.po"],
    )
    assert report.errors == []
    assert report.messages_checked == 2
    missing = {(issue.placeholder, issue.lineno) for issue in report.missing}
    extra = {(issue.placeholder, issue.lineno) for issue in report.extra}
    assert ("customer", 6) in missing
    assert ("account", 6) in extra
    email_issues = [
        issue
        for issue in report.issues
        if issue.template is not None
        and Path(issue.template).name == "email_subject.html"
    ]
    assert len(email_issues) == 2
    assert all(
        issue.location.endswith("email_subject.html:6:4") for issue in email_issues
    )
    assert any(
        site.template is not None
        and Path(site.template).name == "welcome.html"
        and site.lineno == 3
        for site in report.verified_sites
    )
    rendered = report.render_text(verbose=True)
    assert "email_subject.html:6:4: MISSING" in rendered
    assert "email_subject.html:6:4: EXTRA" in rendered
    assert "welcome.html:3:4: OK" in rendered


def test_runtime_plural_translation_still_renders() -> None:
    env = Environment(extensions=["jinja2.ext.i18n"])

    def gettext(message: str) -> str:
        return {
            "Billing notice for %(customer)s: period %(period)s, %(count)s invoice": (
                "账单通知：%(customer)s，账期 %(period)s，%(count)s 张账单"
            ),
        }.get(message, message)

    def ngettext(singular: str, plural: str, count: int) -> str:
        if count == 1:
            return gettext(singular)
        return {
            "Billing notice for %(customer)s: period %(period)s, %(count)s invoices": (
                "账单通知：%(customer)s，账期 %(period)s，共 %(count)s 张账单"
            ),
        }.get(plural, plural)

    env.install_gettext_callables(gettext, ngettext)
    source = (EXAMPLE_DIR / "templates" / "email_subject.html").read_text(
        encoding="utf-8"
    )
    template = env.from_string(source)
    rendered = template.render(customer="Alice", period="2026-11", invoices=[1, 2])
    assert "Alice" in rendered
    assert "账期 2026-11" in rendered
    assert "共 2 张账单" in rendered
