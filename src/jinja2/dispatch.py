"""Declarative dispatch for same-named macro generations.

A dispatch group bundles several macros that share a name.  Every candidate
carries a :class:`MacroContract` which decides whether it accepts a call and
an integer ``priority`` that fixes the evaluation order (higher priority is
tried first; ties keep declaration order).

The template compiler parses the optional ``priority`` / ``contract`` /
``when`` clauses on ``{% macro %}`` tags, compiles the predicate and builds
the same ordered metadata that the runtime :class:`DispatchMacro` evaluates.
Compile time and runtime therefore never disagree about the priority order.

When no contract matches, :class:`~jinja2.exceptions.MacroDispatchError` is
raised with the call site location and every candidate contract.
"""

from __future__ import annotations

import inspect
import typing as t

from .exceptions import MacroDispatchError
from .nodes import EvalContext
from .utils import internalcode
from .utils import missing
from .utils import pass_environment
from .utils import pass_eval_context

if t.TYPE_CHECKING:
    from .environment import Environment
    from .runtime import Macro

__all__ = [
    "MacroContract",
    "DispatchCandidate",
    "DispatchMacro",
    "macro_dispatch",
]

_MatchAttempt: t.TypeAlias = tuple["DispatchCandidate", dict[str, t.Any], t.Any]


class MacroContract:
    """A declarative contract attached to one macro candidate.

    ``predicate`` is called with the bound call arguments.  Template
    ``when`` expressions are compiled into predicates that receive the
    macro parameters by their generated reference names; Python callers
    can pass a plain predicate and the matching ``param_names``.
    """

    def __init__(
        self,
        name: str | None = None,
        priority: int = 0,
        predicate: t.Callable[..., t.Any] | None = None,
        *,
        param_names: t.Sequence[str] = (),
        param_refs: t.Sequence[str] | None = None,
        source: str | None = None,
        lineno: int | None = None,
        template: str | None = None,
        description: str | None = None,
    ) -> None:
        self.name = name
        self.priority = priority
        self.predicate = predicate
        self.param_names = tuple(param_names)
        self.param_refs = (
            tuple(param_refs) if param_refs is not None else self.param_names
        )
        self.source = source
        self.lineno = lineno
        self.template = template
        self.description = description

    @property
    def label(self) -> str:
        if self.name:
            return repr(self.name)
        if self.description:
            return self.description
        if self.source:
            return f"when {self.source}"
        if self.predicate is not None:
            return "<when-predicate>"
        return "<unconditional>"

    def location(self) -> str | None:
        if self.template is None and self.lineno is None:
            return None
        position = f"line {self.lineno}" if self.lineno is not None else "line ?"
        if self.template is not None:
            position = f"{position} in {self.template!r}"
        return position

    def describe(self) -> str:
        parts = [f"contract {self.label}", f"priority={self.priority}"]
        location = self.location()
        if location is not None:
            parts.append(f"declared at {location}")
        if self.predicate is None:
            parts.append("matches every call")
        elif self.source:
            parts.append(f"matches when {self.source}")
        elif self.description:
            parts.append(self.description)
        else:
            parts.append("matches by its when predicate")
        return ", ".join(parts)

    def evaluate(self, bindings: dict[str, t.Any]) -> t.Any:
        """Return the predicate result for the bound call arguments."""
        if self.predicate is None:
            return True
        kwargs = {
            ref: bindings.get(source_name, missing)
            for source_name, ref in zip(self.param_names, self.param_refs, strict=False)
        }
        return self.predicate(**kwargs)


class DispatchCandidate:
    """One macro together with the contract that gates it."""

    def __init__(
        self,
        macro: Macro,
        contract: MacroContract,
        order: int = 0,
    ) -> None:
        self.macro = macro
        self.contract = contract
        self.order = order

    def describe(self) -> str:
        macro_name = getattr(self.macro, "name", None)
        signature = ", ".join(getattr(self.macro, "arguments", ()) or ())
        text = self.contract.describe()
        if macro_name:
            text = f"macro {macro_name!r}({signature}) -> {text}"
        return text


class DispatchMacro:
    """A macro-like callable that dispatches to the first matching candidate.

    Candidates are evaluated in ``priority`` descending order; candidates
    with equal priority keep their declaration/registration order.
    """

    def __init__(
        self,
        environment: Environment,
        name: str,
        candidates: t.Iterable[DispatchCandidate] = (),
        *,
        template: str | None = None,
        lineno: int | None = None,
    ) -> None:
        self._environment = environment
        self.name = name
        self.template = template
        self.lineno = lineno
        # Attributes mirrored from ``Macro`` so introspection and sandbox
        # helpers treat a dispatch group like an ordinary macro.
        self.arguments: list[str] = []
        self.catch_kwargs = False
        self.catch_varargs = False
        self.caller = False
        self.explicit_caller = False
        self._default_autoescape = self._autoescape_default(environment)
        self._candidates: list[DispatchCandidate] = []
        for candidate in candidates:
            self._append(candidate)

    @staticmethod
    def _autoescape_default(environment: Environment) -> bool:
        if callable(environment.autoescape):
            return bool(environment.autoescape(None))
        return bool(environment.autoescape)

    def add_candidate(
        self,
        macro: Macro,
        contract: MacroContract | None = None,
    ) -> DispatchMacro:
        """Append a macro candidate with its contract and re-order the group."""
        if contract is None:
            contract = MacroContract()
        self._append(DispatchCandidate(macro, contract, len(self._candidates)))
        return self

    def _append(self, candidate: DispatchCandidate) -> None:
        candidate.order = len(self._candidates)
        self._candidates.append(candidate)
        self._candidates.sort(key=lambda item: (-item.contract.priority, item.order))

    @property
    def candidates(self) -> tuple[DispatchCandidate, ...]:
        return tuple(self._candidates)

    def _bindings(
        self,
        candidate: DispatchCandidate,
        args: tuple[t.Any, ...],
        kwargs: dict[str, t.Any],
    ) -> dict[str, t.Any]:
        """Bind a raw call to one candidate's declared parameter names.

        Default values live in the compiled macro body, so parameters not
        supplied by the call are reported as :data:`missing`; the contract
        only needs the real call shape (types and caller presence).
        """
        macro = candidate.macro
        arg_names = list(getattr(macro, "arguments", ()) or ())
        call_kwargs = dict(kwargs)
        bindings: dict[str, t.Any] = {}
        for index, name in enumerate(arg_names):
            if index < len(args):
                bindings[name] = args[index]
            elif name in call_kwargs:
                bindings[name] = call_kwargs[name]
            else:
                bindings[name] = missing
        if "caller" not in bindings:
            bindings["caller"] = call_kwargs.get("caller")
        if bindings.get("caller") is missing:
            # A defaulted/absent caller is treated as no caller fragment.
            bindings["caller"] = None
        return bindings

    def _call_location(self) -> str | None:
        """Best-effort template location of the call that reached dispatch."""
        try:
            frames = inspect.stack()[1:]
        except Exception:  # pragma: no cover - defensive
            return None
        for frame_info in frames:
            frame = frame_info.frame
            template = frame.f_globals.get("__jinja_template__")
            if template is not None:
                try:
                    lineno = template.get_corresponding_lineno(frame.f_lineno)
                except Exception:  # pragma: no cover - defensive
                    lineno = frame.f_lineno
                name = getattr(template, "name", None)
                filename = getattr(template, "filename", None)
                location = f"line {lineno}"
                if filename or name:
                    location += f" in {filename or name!r}"
                return location
        return None

    def _no_match(self, tried: list[_MatchAttempt]) -> MacroDispatchError:
        location = self._call_location()
        lines = [
            f"no macro contract matched for {self.name!r}"
            + (f" at {location}" if location else "")
            + "."
        ]
        lines.append("Candidate contracts in priority order:")
        for index, (candidate, _bindings, result) in enumerate(tried, start=1):
            outcome = "matched" if result else "did not match"
            lines.append(f"  {index}. [{outcome}] {candidate.describe()}")
        message = "\n".join(lines)
        error = MacroDispatchError(
            message,
            macro_name=self.name,
            candidates=list(self._candidates),
            location=location,
        )
        return error

    def _match(
        self,
        args: tuple[t.Any, ...],
        kwargs: dict[str, t.Any],
    ) -> tuple[DispatchCandidate | None, list[_MatchAttempt]]:
        tried: list[_MatchAttempt] = []
        for candidate in self._candidates:
            bindings = self._bindings(candidate, args, kwargs)
            result = candidate.contract.evaluate(bindings)
            tried.append((candidate, bindings, result))
            if bool(result):
                return candidate, tried
        return None, tried

    def _invoke(
        self,
        candidate: DispatchCandidate,
        eval_ctx: EvalContext | None,
        args: tuple[t.Any, ...],
        kwargs: dict[str, t.Any],
    ) -> t.Any:
        macro = candidate.macro
        if eval_ctx is not None:
            from .runtime import Macro as RuntimeMacro

            if isinstance(macro, RuntimeMacro):
                return macro(eval_ctx, *args, **kwargs)
        return macro(*args, **kwargs)

    @internalcode
    @pass_eval_context
    def __call__(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        eval_ctx: EvalContext | None = None
        if args and isinstance(args[0], EvalContext):
            eval_ctx = args[0]
            args = args[1:]

        if self._environment.is_async:
            return self._acall(eval_ctx, args, kwargs)

        candidate, tried = self._match(args, kwargs)
        if candidate is None:
            raise self._no_match(tried)
        return self._invoke(candidate, eval_ctx, args, kwargs)

    async def _acall(
        self,
        eval_ctx: EvalContext | None,
        args: tuple[t.Any, ...],
        kwargs: dict[str, t.Any],
    ) -> t.Any:
        tried: list[tuple[DispatchCandidate, dict[str, t.Any], t.Any]] = []
        for candidate in self._candidates:
            bindings = self._bindings(candidate, args, kwargs)
            result = candidate.contract.evaluate(bindings)
            if inspect.isawaitable(result):
                result = await result
            tried.append((candidate, bindings, result))
            if bool(result):
                output = self._invoke(candidate, eval_ctx, args, kwargs)
                if inspect.isawaitable(output):
                    output = await output
                return output
        raise self._no_match(tried)

    def __repr__(self) -> str:
        return (
            f"<{type(self).__name__} {self.name!r} candidates={len(self._candidates)}>"
        )


@pass_environment
def macro_dispatch(
    environment: Environment,
    *groups: t.Any,
    name: str | None = None,
) -> DispatchMacro:
    """Compose imported macro generations into one priority-ordered group.

    Each argument may be a :class:`DispatchMacro` built from contracted
    template macros (its candidates are adopted in priority order) or a
    plain macro (wrapped with an unconditional contract).

    This is exposed as the ``macro_dispatch`` template global so a dialog
    editor can combine macros imported from several templates::

        {% import 'recon/legacy.html' as legacy %}
        {% import 'recon/modern.html' as modern %}
        {% set amount = macro_dispatch(legacy.format_amount,
                                       modern.format_amount) %}
    """
    group_name = name
    if group_name is None:
        for item in groups:
            group_name = getattr(item, "name", None)
            if group_name:
                break
    group = DispatchMacro(environment, group_name or "macro")
    for item in groups:
        if isinstance(item, DispatchMacro):
            for candidate in item.candidates:
                group.add_candidate(candidate.macro, candidate.contract)
        else:
            group.add_candidate(item)
    return group
