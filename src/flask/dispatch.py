from __future__ import annotations

import typing as t
from dataclasses import dataclass
from dataclasses import field
from fnmatch import fnmatchcase

from werkzeug.exceptions import HTTPException

from .globals import current_app
from .globals import request

if t.TYPE_CHECKING:  # pragma: no cover
    from .wrappers import Request


class DispatchStage:
    """The stage at which request body dispatch stopped matching."""

    METHOD = "method"
    CONTENT_TYPE = "content_type"
    FORM_FIELDS = "form_fields"
    FILE_FIELDS = "file_fields"
    REQUIRED_FIELDS = "required_fields"

    #: Alias kept for callers that describe the failure as a media type.
    CONTENT_TYPE_MISMATCH = CONTENT_TYPE
    #: Alias kept for callers that do not care whether a form or file field
    #: was missing.
    MISSING_FIELDS = REQUIRED_FIELDS


@dataclass(frozen=True)
class BodySample:
    """The parts of a request body that dispatch needs to inspect.

    Form values and uploaded files are deliberately kept separate. A file
    whose part name is ``photo`` does not satisfy a required form field named
    ``photo``.
    """

    mimetype: str
    form_fields: frozenset[str]
    file_fields: frozenset[str]

    def missing(
        self, form_fields: t.Iterable[str], file_fields: t.Iterable[str]
    ) -> tuple[frozenset[str], frozenset[str]]:
        return (
            frozenset(form_fields) - self.form_fields,
            frozenset(file_fields) - self.file_fields,
        )


_SAMPLE_ENVIRON_KEY = "flask.request_dispatch.body_sample"


def sample_request_body(req: Request | None = None) -> BodySample:
    """Parse and cache the request body once per request.

    Both ``request.form`` and ``request.files`` are backed by Werkzeug's
    cached form parser. The result is also stored on the WSGI environ so that
    repeated dispatch attempts, including ones made by a custom dispatcher,
    cannot sample the body again.
    """
    if req is None:
        req = request._get_current_object()  # type: ignore[assignment]

    sample = req.environ.get(_SAMPLE_ENVIRON_KEY)
    if sample is None:
        sample = BodySample(
            mimetype=(req.mimetype or "").lower(),
            form_fields=frozenset(req.form.keys()),
            file_fields=frozenset(req.files.keys()),
        )
        req.environ[_SAMPLE_ENVIRON_KEY] = sample

    return sample


def _as_tuple(value: str | t.Iterable[str] | None) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        value = (value,)
    return tuple(value)


def _as_methods(value: str | t.Iterable[str] | None) -> frozenset[str] | None:
    if value is None:
        return None
    if isinstance(value, str):
        raise TypeError(
            "Allowed methods must be a list of strings, for example:"
            ' @app.route(..., methods=["POST"])'
        )
    return frozenset(item.upper() for item in value)


def _matches_content_type(pattern: str, mimetype: str) -> bool:
    pattern = pattern.partition(";")[0].strip().lower()
    mimetype = mimetype.partition(";")[0].strip().lower()

    if not pattern or pattern in {"*", "*/*"}:
        return True

    return fnmatchcase(mimetype, pattern)


@dataclass(frozen=True)
class DispatchRule:
    """A handler and the body characteristics that select it."""

    handler: t.Callable[..., t.Any]
    endpoint: str | None = None
    methods: frozenset[str] | None = None
    content_types: tuple[str, ...] = ()
    form_fields: frozenset[str] = field(default_factory=frozenset)
    file_fields: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def create(
        cls,
        handler: t.Callable[..., t.Any],
        *,
        endpoint: str | None = None,
        methods: str | t.Iterable[str] | None = None,
        content_type: str | t.Iterable[str] | None = None,
        content_types: str | t.Iterable[str] | None = None,
        media_type: str | t.Iterable[str] | None = None,
        mimetype: str | t.Iterable[str] | None = None,
        form_fields: str | t.Iterable[str] | None = None,
        required_form_fields: str | t.Iterable[str] | None = None,
        required_fields: str | t.Iterable[str] | None = None,
        file_fields: str | t.Iterable[str] | None = None,
        required_file_fields: str | t.Iterable[str] | None = None,
        required_files: str | t.Iterable[str] | None = None,
        fields: str | t.Iterable[str] | None = None,
        files: str | t.Iterable[str] | None = None,
    ) -> DispatchRule:
        if media_type is not None:
            content_type = media_type if content_type is None else content_type
        if mimetype is not None:
            content_type = mimetype if content_type is None else content_type

        if content_types is None:
            content_types = content_type
        elif content_type is not None:
            content_types = (*_as_tuple(content_types), *_as_tuple(content_type))

        if form_fields is None:
            form_fields = required_form_fields
        if form_fields is None:
            form_fields = required_fields
        if form_fields is None:
            form_fields = fields

        if file_fields is None:
            file_fields = required_file_fields
        if file_fields is None:
            file_fields = required_files
        if file_fields is None:
            file_fields = files

        return cls(
            handler=handler,
            endpoint=endpoint,
            methods=_as_methods(methods),
            content_types=tuple(item.lower() for item in _as_tuple(content_types)),
            form_fields=frozenset(_as_tuple(form_fields)),
            file_fields=frozenset(_as_tuple(file_fields)),
        )

    def matches_method(self, method: str) -> bool:
        if self.methods is None:
            return True

        method = method.upper()
        return method in self.methods or (method == "HEAD" and "GET" in self.methods)

    def matches_content_type(self, mimetype: str) -> bool:
        if not self.content_types:
            return True

        return any(
            _matches_content_type(pattern, mimetype) for pattern in self.content_types
        )

    def missing(self, sample: BodySample) -> tuple[frozenset[str], frozenset[str]]:
        return sample.missing(self.form_fields, self.file_fields)


class DispatchError(HTTPException):
    """Raised when no dispatcher rule matches the request body.

    ``stage`` is one of :class:`DispatchStage`. For field failures,
    ``missing_form_fields`` and ``missing_file_fields`` contain the names that
    were absent. The response is ``415`` for a Content-Type failure, ``405``
    for a method failure, and ``400`` for field failures.
    """

    code = 400

    def __init__(
        self,
        stage: str,
        *,
        content_type: str | None = None,
        missing_form_fields: t.Iterable[str] = (),
        missing_file_fields: t.Iterable[str] = (),
    ) -> None:
        self.stage = stage
        self.failed_stage = stage
        self.request_content_type = content_type
        self.missing_form_fields = frozenset(missing_form_fields)
        self.missing_file_fields = frozenset(missing_file_fields)
        self.missing_fields = self.missing_form_fields | self.missing_file_fields

        if stage == DispatchStage.METHOD:
            self.code = 405
        elif stage == DispatchStage.CONTENT_TYPE:
            self.code = 415
        else:
            self.code = 400

        super().__init__(description=self._make_description())

    def _make_description(self) -> str:
        if self.stage == DispatchStage.METHOD:
            detail = "No handler matched the request method."
        elif self.stage == DispatchStage.CONTENT_TYPE:
            detail = f"No handler matched Content-Type {self.request_content_type!r}."
        else:
            parts = []

            if self.missing_form_fields:
                names = ", ".join(
                    repr(name) for name in sorted(self.missing_form_fields)
                )
                parts.append(f"missing form fields: {names}")

            if self.missing_file_fields:
                names = ", ".join(
                    repr(name) for name in sorted(self.missing_file_fields)
                )
                parts.append(f"missing file fields: {names}")

            detail = "No handler matched the request body"
            if parts:
                detail += " (" + "; ".join(parts) + ")"
            detail += "."

        return f"{detail} Request body dispatch failed at the {self.stage!r} stage."


class RequestDispatcher:
    """Select a handler from the parsed request body.

    The dispatcher can be used as a Flask view directly, or rules can be
    declared through route registration with ``content_type``,
    ``form_fields``, and ``file_fields`` options.
    """

    def __init__(self, rules: t.Iterable[DispatchRule] | None = None) -> None:
        self.rules: list[DispatchRule] = list(rules or ())

    @property
    def methods(self) -> tuple[str, ...]:
        methods: set[str] = set()

        for rule in self.rules:
            if rule.methods is None:
                return ("GET",)
            methods.update(rule.methods)

        return tuple(sorted(methods)) or ("GET",)

    def add(
        self,
        handler: t.Callable[..., t.Any] | None = None,
        *,
        endpoint: str | None = None,
        methods: str | t.Iterable[str] | None = None,
        content_type: str | t.Iterable[str] | None = None,
        content_types: str | t.Iterable[str] | None = None,
        media_type: str | t.Iterable[str] | None = None,
        mimetype: str | t.Iterable[str] | None = None,
        form_fields: str | t.Iterable[str] | None = None,
        required_form_fields: str | t.Iterable[str] | None = None,
        required_fields: str | t.Iterable[str] | None = None,
        file_fields: str | t.Iterable[str] | None = None,
        required_file_fields: str | t.Iterable[str] | None = None,
        required_files: str | t.Iterable[str] | None = None,
        fields: str | t.Iterable[str] | None = None,
        files: str | t.Iterable[str] | None = None,
    ) -> DispatchRule | t.Callable[[t.Callable[..., t.Any]], t.Callable[..., t.Any]]:
        def decorator(func: t.Callable[..., t.Any]) -> t.Callable[..., t.Any]:
            self.rules.append(
                DispatchRule.create(
                    func,
                    endpoint=endpoint,
                    methods=methods,
                    content_type=content_type,
                    content_types=content_types,
                    media_type=media_type,
                    mimetype=mimetype,
                    form_fields=form_fields,
                    required_form_fields=required_form_fields,
                    required_fields=required_fields,
                    file_fields=file_fields,
                    required_file_fields=required_file_fields,
                    required_files=required_files,
                    fields=fields,
                    files=files,
                )
            )
            return func

        if handler is None:
            return decorator

        decorator(handler)
        return self.rules[-1]

    def rule(
        self, **options: t.Any
    ) -> t.Callable[[t.Callable[..., t.Any]], t.Callable[..., t.Any]]:
        """Decorator form of :meth:`add`."""
        return t.cast(
            t.Callable[[t.Callable[..., t.Any]], t.Callable[..., t.Any]],
            self.add(None, **options),
        )

    def dispatch(self, **view_args: t.Any) -> t.Any:
        req = request._get_current_object()
        sample = sample_request_body(req)
        method = req.method.upper()

        method_rules = [rule for rule in self.rules if rule.matches_method(method)]

        if not method_rules:
            raise DispatchError(DispatchStage.METHOD, content_type=sample.mimetype)

        content_rules = [
            rule for rule in method_rules if rule.matches_content_type(sample.mimetype)
        ]

        if not content_rules:
            raise DispatchError(
                DispatchStage.CONTENT_TYPE, content_type=sample.mimetype
            )

        missing_form: set[str] = set()
        missing_file: set[str] = set()

        for rule in content_rules:
            rule_missing_form, rule_missing_file = rule.missing(sample)

            if not rule_missing_form and not rule_missing_file:
                return current_app.ensure_sync(rule.handler)(**view_args)

            missing_form.update(rule_missing_form)
            missing_file.update(rule_missing_file)

        if missing_form:
            stage = DispatchStage.FORM_FIELDS
        elif missing_file:
            stage = DispatchStage.FILE_FIELDS
        else:
            stage = DispatchStage.REQUIRED_FIELDS

        raise DispatchError(
            stage,
            content_type=sample.mimetype,
            missing_form_fields=missing_form,
            missing_file_fields=missing_file,
        )

    def __call__(self, **view_args: t.Any) -> t.Any:
        return self.dispatch(**view_args)


#: Descriptive aliases for the same dispatcher.
ContentTypeDispatcher = RequestDispatcher
RequestBodyDispatcher = RequestDispatcher


__all__ = [
    "BodySample",
    "ContentTypeDispatcher",
    "DispatchError",
    "DispatchRule",
    "DispatchStage",
    "RequestBodyDispatcher",
    "RequestDispatcher",
    "sample_request_body",
]
