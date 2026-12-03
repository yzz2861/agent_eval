import pytest
from jinja2 import Environment
from jinja2 import SectionBufferOverflow
from jinja2 import SectionFailed
from jinja2.exceptions import TemplateRuntimeError
from jinja2.exceptions import TemplateSyntaxError


@pytest.fixture
def env():
    env = Environment()

    def summarize(value):
        raise SectionFailed("summary unavailable")

    def boom(value):
        raise ValueError("real bug")

    env.filters["summarize"] = summarize
    env.filters["boom"] = boom
    return env


class TestAttempt:
    def test_body_rendered_on_success(self, env):
        t = env.from_string(
            "{% attempt %}hello {{ name }}{% fallback %}unused{% endattempt %}"
        )
        assert t.render(name="world") == "hello world"

    def test_fallback_replaces_partial_output(self, env):
        """The optional block produces half a sentence, then fails.  The
        final output must replace the whole block, not append the
        fallback to the partial output.
        """
        t = env.from_string(
            "[{% attempt %}说明：{{ data | summarize }}，共 {{ n }} 条"
            "{% fallback %}（说明暂不可用）{% endattempt %}]"
        )
        assert t.render(data="x", n=3) == "[（说明暂不可用）]"

    def test_fallback_uses_context(self, env):
        t = env.from_string(
            "{% attempt %}{{ data | summarize }}"
            "{% fallback %}fallback for {{ name }}{% endattempt %}"
        )
        assert t.render(data="x", name="n") == "fallback for n"

    def test_unrecoverable_error_propagates(self, env):
        """Only SectionFailed triggers the fallback.  Any other error is
        considered unrecoverable and is not swallowed.
        """
        t = env.from_string(
            "{% attempt %}{{ x | boom }}{% fallback %}FB{% endattempt %}"
        )
        with pytest.raises(ValueError, match="real bug"):
            t.render(x=1)

    def test_required_section_error_still_raised(self, env):
        """Errors in required blocks outside the attempt section are
        still reported, even if the optional section falls back.
        """
        t = env.from_string(
            "{% attempt %}{{ x | summarize }}{% fallback %}FB{% endattempt %}"
            "{{ required | boom }}"
        )
        with pytest.raises(ValueError, match="real bug"):
            t.render(x=1, required=2)

    def test_buffer_overflow_is_unrecoverable(self, env):
        t = env.from_string(
            "{% attempt max_buffer=5 %}{{ big }}{% fallback %}FB{% endattempt %}"
        )
        with pytest.raises(SectionBufferOverflow):
            t.render(big="x" * 100)

    def test_buffer_within_limit(self, env):
        t = env.from_string(
            "{% attempt max_buffer=16 %}{{ small }}{% fallback %}FB{% endattempt %}"
        )
        assert t.render(small="fits") == "fits"

    def test_buffer_limit_none_disables(self, env):
        t = env.from_string(
            "{% attempt max_buffer=none %}{{ big }}{% fallback %}FB{% endattempt %}"
        )
        assert t.render(big="x" * 100000) == "x" * 100000

    def test_negative_buffer_limit_rejected(self, env):
        t = env.from_string(
            "{% attempt max_buffer=-1 %}x{% fallback %}FB{% endattempt %}"
        )
        with pytest.raises(TemplateRuntimeError):
            t.render()

    def test_fallback_clause_required(self, env):
        with pytest.raises(TemplateSyntaxError) as excinfo:
            env.from_string("{% attempt %}x{% endattempt %}")
        assert "fallback" in str(excinfo.value)

    def test_nested_attempt(self, env):
        t = env.from_string(
            "{% attempt %}A{% attempt %}{{ x | summarize }}"
            "{% fallback %}B{% endattempt %}C"
            "{% fallback %}OUTER{% endattempt %}"
        )
        assert t.render(x=1) == "ABC"

    def test_attempt_in_loop(self, env):
        t = env.from_string(
            "{% for i in [1, 2, 3] %}{% attempt %}{{ i | summarize }}"
            "{% fallback %}X{% endattempt %}{% endfor %}"
        )
        assert t.render() == "XXX"


class TestAttemptAsync:
    @pytest.fixture
    def env_async(self):
        env = Environment(enable_async=True)

        async def asummarize(value):
            raise SectionFailed("summary unavailable")

        async def ashout(value):
            return str(value).upper()

        env.filters["asummarize"] = asummarize
        env.filters["ashout"] = ashout
        return env

    def test_async_filter_fallback(self, env_async, run_async_fn):
        """Async filters are allowed inside the section; a recoverable
        failure still replaces the whole block with the fallback.
        """
        t = env_async.from_string(
            "[{% attempt %}说明：{{ data | asummarize }}"
            "{% fallback %}（说明暂不可用）{% endattempt %}]"
        )

        async def render():
            return await t.render_async(data="x")

        assert run_async_fn(render) == "[（说明暂不可用）]"

    def test_async_filter_success(self, env_async, run_async_fn):
        t = env_async.from_string(
            "{% attempt %}{{ data | ashout }}{% fallback %}FB{% endattempt %}"
        )

        async def render():
            return await t.render_async(data="abc")

        assert run_async_fn(render) == "ABC"

    def test_async_filter_in_fallback(self, env_async, run_async_fn):
        t = env_async.from_string(
            "{% attempt %}{{ data | asummarize }}"
            "{% fallback %}fallback {{ data | ashout }}{% endattempt %}"
        )

        async def render():
            return await t.render_async(data="abc")

        assert run_async_fn(render) == "fallback ABC"
