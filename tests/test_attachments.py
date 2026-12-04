from __future__ import annotations

import pytest
from jinja2 import Attachment
from jinja2 import AttachmentCollector
from jinja2 import AttachmentConflictError
from jinja2 import AttachmentExtension
from jinja2 import DictLoader
from jinja2 import Environment
from jinja2 import StrictUndefined
from jinja2.exceptions import TemplateSyntaxError
from jinja2.exceptions import UndefinedError
from jinja2.sandbox import SandboxedEnvironment


def make_env(**kwargs):
    kwargs.setdefault("extensions", [AttachmentExtension])
    return Environment(**kwargs)


def test_plain_render_returns_only_body():
    tmpl = make_env().from_string("BODY{% attachment 'a' %}A{% endattachment %}TAIL")
    assert tmpl.render() == "BODYTAIL"


def test_render_attachments_returns_body_and_named_outputs():
    tmpl = make_env().from_string("BODY{% attachment 'a' %}A{% endattachment %}TAIL")
    result = tmpl.render_attachments()
    assert result.body == "BODYTAIL"
    assert str(result) == "BODYTAIL"
    assert result.committed is True
    assert result.conflict is None
    assert result.collector.to_dict() == {"a": "A"}
    assert result.attachments == [
        Attachment(name="a", content="A", template=None, metadata={})
    ]


def test_attachment_body_uses_current_scope():
    tmpl = make_env().from_string(
        "{% set greeting = 'hi' %}"
        "{% attachment 'note' %}{{ greeting }} {{ name }}{% endattachment %}"
    )
    result = tmpl.render_attachments(name="Sam")
    assert result.attachments[0].content == "hi Sam"


def test_metadata_keywords_are_recorded():
    tmpl = make_env().from_string(
        '{% attachment "doc", format="pdf", pages=2 %}x{% endattachment %}'
    )
    result = tmpl.render_attachments()
    assert result.attachments[0].metadata == {"format": "pdf", "pages": 2}


def test_parent_and_child_attachments_are_attributed():
    env = make_env(
        loader=DictLoader(
            {
                "child.html": (
                    "CHILD{% attachment 'child_doc' %}child {{ x }}{% endattachment %}"
                ),
                "parent.html": (
                    "PARENT{% include 'child.html' %}"
                    "{% attachment 'parent_doc' %}parent{% endattachment %}"
                ),
            }
        )
    )
    result = env.get_template("parent.html").render_attachments(x=9)
    assert result.body == "PARENTCHILD"
    by_name = {item.name: item for item in result.attachments}
    assert by_name["child_doc"].content == "child 9"
    assert by_name["child_doc"].template == "child.html"
    assert by_name["parent_doc"].template == "parent.html"
    assert result.collector.names() == ["child_doc", "parent_doc"]


def test_nested_attachments_are_both_captured():
    tmpl = make_env().from_string(
        "{% attachment 'outer' %}O-{{ x }}-"
        "{% attachment 'inner' %}I-{{ y }}{% endattachment %}"
        "-OEND{% endattachment %}TAIL"
    )
    result = tmpl.render_attachments(x=1, y=2)
    assert result.body == "TAIL"
    contents = {item.name: item.content for item in result.attachments}
    assert contents["inner"] == "I-2"
    assert contents["outer"] == "O-1--OEND"


def test_duplicate_name_is_left_uncommitted_with_explanation():
    tmpl = make_env().from_string(
        "{% attachment 'doc' %}first{% endattachment %}"
        "{% attachment 'doc' %}second{% endattachment %}"
    )
    result = tmpl.render_attachments()
    # Rendering still completes and the body is unaffected.
    assert result.body == ""
    assert result.committed is False
    assert result.collector.names() == ["doc"]
    assert result.collector.to_dict() == {"doc": "first"}
    assert len(result.uncommitted) == 1
    assert result.uncommitted[0].name == "doc"
    assert result.uncommitted[0].content == "second"
    assert "doc" in result.conflicts[0]
    assert "uncommitted" in result.conflicts[0]


def test_duplicate_name_does_not_roll_back_sibling_attachments():
    tmpl = make_env().from_string(
        "{% attachment 'keep' %}k{% endattachment %}"
        "{% attachment 'dup' %}one{% endattachment %}"
        "{% attachment 'dup' %}two{% endattachment %}"
    )
    result = tmpl.render_attachments()
    assert result.committed is False
    assert result.collector.names() == ["keep", "dup"]
    assert [item.content for item in result.uncommitted] == ["two"]


def test_render_failure_rolls_back_all_attachments():
    env = make_env(undefined=StrictUndefined)
    tmpl = env.from_string(
        "{% attachment 'ok' %}good{% endattachment %}"
        "{% attachment 'broken' %}{{ missing }}{% endattachment %}"
    )
    collector = AttachmentCollector()
    with pytest.raises(UndefinedError):
        tmpl.render_attachments(collector=collector)
    assert collector.attachments == []
    # "broken" never submitted because its body failed; the earlier "ok"
    # attachment is still rolled back so the failed render publishes nothing.
    assert [item.name for item in collector.uncommitted] == ["ok"]
    assert collector.committed is False


def test_nested_failure_rolls_back_enclosing_attachment():
    env = make_env(undefined=StrictUndefined)
    tmpl = env.from_string(
        "{% attachment 'outer' %}O"
        "{% attachment 'inner' %}{{ missing }}{% endattachment %}"
        "tail{% endattachment %}"
    )
    collector = AttachmentCollector()
    with pytest.raises(UndefinedError):
        tmpl.render_attachments(collector=collector)
    assert collector.attachments == []


def test_supplied_collector_accumulates_across_renders():
    env = make_env()
    collector = AttachmentCollector()
    env.from_string("{% attachment 'a' %}1{% endattachment %}").render_attachments(
        collector=collector
    )
    second = env.from_string(
        "{% attachment 'b' %}2{% endattachment %}"
    ).render_attachments(collector=collector)
    assert second.committed is True
    assert collector.names() == ["a", "b"]


def test_inheritance_block_attachment():
    env = make_env(
        loader=DictLoader(
            {
                "base.html": "BASE{% block content %}{% endblock %}",
                "child.html": (
                    '{% extends "base.html" %}'
                    "{% block content %}CHILD"
                    "{% attachment 'block_doc' %}blk{% endattachment %}"
                    "{% endblock %}"
                ),
            }
        )
    )
    result = env.get_template("child.html").render_attachments()
    assert result.body == "BASECHILD"
    assert result.collector.to_dict() == {"block_doc": "blk"}


def test_autoescape_preserves_markup():
    env = make_env(autoescape=True)
    result = env.render_attachments(
        '{% attachment "h" %}<b>{{ v }}</b>{% endattachment %}', v="<i>"
    )
    from markupsafe import Markup

    content = result.attachments[0].content
    assert isinstance(content, Markup)
    assert str(content) == "<b>&lt;i&gt;</b>"


def test_environment_render_attachments_helper():
    env = make_env()
    result = env.render_attachments("B{% attachment 'a' %}A{% endattachment %}")
    assert result.body == "B"
    assert result.collector.to_dict() == {"a": "A"}


def test_sandboxed_environment():
    env = SandboxedEnvironment(extensions=[AttachmentExtension])
    result = env.render_attachments(
        "S{% attachment 'a' %}{{ 1 + 2 }}{% endattachment %}"
    )
    assert result.body == "S"
    assert result.collector.to_dict() == {"a": "3"}


def test_missing_end_tag_is_syntax_error():
    env = make_env()
    with pytest.raises(TemplateSyntaxError):
        env.from_string("{% attachment 'a' %}body")


def test_conflict_error_carries_attachment():
    collector = AttachmentCollector()
    duplicate = Attachment("d", "2")
    collector.submit("d", "1")
    with pytest.raises(AttachmentConflictError) as exc:
        collector._commit(duplicate)
    assert exc.value.name == "d"
    assert exc.value.attachment is duplicate


def test_async_attachments(run_async_fn):
    env = Environment(enable_async=True, extensions=[AttachmentExtension])
    tmpl = env.from_string("BODY{% attachment 'a' %}A{{ x }}{% endattachment %}")

    async def run():
        result = await tmpl.render_attachments_async(x=4)
        assert result.body == "BODY"
        assert result.collector.to_dict() == {"a": "A4"}
        assert await tmpl.render_async(x=1) == "BODY"

    run_async_fn(run)


def test_async_conflict_and_rollback(run_async_fn):
    env = Environment(
        enable_async=True,
        undefined=StrictUndefined,
        extensions=[AttachmentExtension],
    )

    async def run():
        conflict = await env.from_string(
            "{% attachment 'k' %}1{% endattachment %}"
            "{% attachment 'k' %}2{% endattachment %}"
        ).render_attachments_async()
        assert conflict.committed is False
        assert [item.content for item in conflict.uncommitted] == ["2"]

        collector = AttachmentCollector()
        with pytest.raises(UndefinedError):
            await env.from_string(
                "{% attachment 'ok' %}g{% endattachment %}{{ nope }}"
            ).render_attachments_async(collector=collector)
        assert collector.attachments == []

    run_async_fn(run)


def test_overlay_switching_async_mode(run_async_fn):
    base = Environment(extensions=[AttachmentExtension])
    assert base.is_async is False

    async_env = base.overlay(enable_async=True)
    assert async_env.is_async is True
    assert async_env.globals["emit_attachment"].__name__ == ("emit_attachment_async")
    # The parent environment's globals must not be mutated.
    assert base.globals["emit_attachment"].__name__ == "emit_attachment"

    async def run():
        result = await async_env.from_string(
            'B{% attachment "z" %}Z{% endattachment %}'
        ).render_attachments_async()
        assert result.collector.to_dict() == {"z": "Z"}

    run_async_fn(run)

    sync_env = async_env.overlay(enable_async=False)
    assert sync_env.is_async is False
    result = sync_env.from_string(
        'B{% attachment "y" %}Y{% endattachment %}'
    ).render_attachments()
    assert result.collector.to_dict() == {"y": "Y"}
