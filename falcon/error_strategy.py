# Copyright 2026 by Rackspace Hosting, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Resource-level error conversion strategies.

This module provides a small, declarative mechanism for mapping the
exceptions raised while processing a single resource onto the error
categories used by that resource. Exceptions that are not covered by the
resource strategy are left untouched, so that they fall back to the global
error handlers registered on the :class:`~falcon.App`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable, TYPE_CHECKING

from falcon.http_error import HTTPError

if TYPE_CHECKING:
    from falcon.request import Request


@runtime_checkable
class ErrorStrategy(Protocol):
    """Protocol for objects able to convert exceptions for a resource."""

    def convert(
        self,
        req: Request,
        ex: Exception,
        source: ErrorSource,
        resource: object | None = ...,
    ) -> HTTPError | None: ...


# NOTE: Name of the optional attribute through which a resource opts into a
#   resource-level error conversion strategy.
RESOURCE_ERROR_STRATEGY_ATTR = 'error_strategy'

# NOTE: Name of the request header that carries the correlation identifier.
REQUEST_ID_HEADER = 'X-Request-ID'


class ErrorSource(Enum):
    """Identify the phase of request processing that raised an exception.

    The source enables a resource to classify the same exception type
    differently depending on whether it originated while parsing the request
    media or while executing the resource responder, among other phases.
    """

    ROUTING = 'routing'
    """The exception was raised while routing the request or running request
    middleware, before a resource was selected.
    """

    RESOURCE_MIDDLEWARE = 'resource_middleware'
    """The exception was raised by a ``process_resource`` middleware
    component for the matched resource.
    """

    MEDIA = 'media'
    """The exception was raised while deserializing the request body via
    :meth:`~falcon.Request.get_media`.
    """

    RESPONDER = 'responder'
    """The exception was raised by the resource responder function (an
    ``on_*`` method, hook, or sink).
    """

    RESPONSE_MIDDLEWARE = 'response_middleware'
    """The exception was raised by a ``process_response`` middleware
    component.
    """

    RESPONSE = 'response'
    """The exception was raised while rendering or starting the response.
    """


@dataclass(frozen=True)
class ErrorConversionRecord:
    """Describe a single resource-level error conversion or fallback.

    Attributes:
        source: The phase of request processing that raised the exception.
        exception: The original exception that was evaluated.
        resource: The resource instance selected by routing, if any.
        request_id: Correlation identifier resolved from the request, or
            ``None`` when the client did not provide one.
        matched: Fully-qualified key of the rule that matched, or ``None``
            when no rule applied and the exception fell back to the global
            error handlers.
        converted_to: The :class:`~falcon.HTTPError` produced by the
            strategy, or ``None`` when the exception fell back to the global
            error handlers.
    """

    source: ErrorSource
    exception: Exception
    resource: object | None
    request_id: str | None
    matched: tuple[type[Exception], ErrorSource] | None
    converted_to: HTTPError | None

    @property
    def fell_back(self) -> bool:
        """Return ``True`` when no resource rule matched the exception."""
        return self.matched is None


ErrorConversionReporter = Callable[[ErrorConversionRecord], None]
"""Callable invoked with each resource-level conversion decision."""

ErrorConversionCallable = Callable[[Exception, ErrorSource], HTTPError]
"""Callable that converts an exception into an :class:`~falcon.HTTPError`."""

ErrorConversionRule = ErrorConversionCallable | HTTPError
"""A static :class:`~falcon.HTTPError` or a callable producing one."""

ErrorConversionRules = dict[
    type[Exception] | tuple[type[Exception], ErrorSource],
    ErrorConversionRule,
]


class ResourceErrorStrategy:
    """Convert exceptions for a single resource before global handling.

    A strategy holds a mapping of conversion rules. Each key is either an
    exception type, which matches that exception from any source, or a
    ``(exception_type, ErrorSource)`` tuple, which only matches exceptions of
    that type raised from the given source. The most specific exception type
    in the method resolution order wins; a source-specific rule always takes
    precedence over a generic rule for the same exception type.

    When no rule matches, the exception is left untouched so that the global
    :meth:`~falcon.App.add_error_handler` chain handles it as usual.

    A resource opts in by assigning a strategy instance to its
    ``error_strategy`` attribute::

        strategy = falcon.ResourceErrorStrategy(
            {
                OrderError: falcon.HTTPUnprocessableEntity(),
                (OrderError, falcon.ErrorSource.MEDIA):
                    falcon.HTTPBadRequest(),
            }
        )


        class OrderResource:
            error_strategy = strategy

    Keyword Arguments:
        rules: Mapping of conversion rules, as described above.
        reporter: Optional callable invoked with an
            :class:`ErrorConversionRecord` for every evaluated exception,
            including fallbacks. This is intended for backend observability
            of where each exception was classified.
        request_id_header: Request header used to resolve the correlation
            identifier included in conversion records (default
            ``'X-Request-ID'``).
    """

    def __init__(
        self,
        rules: ErrorConversionRules | None = None,
        *,
        reporter: ErrorConversionReporter | None = None,
        request_id_header: str = REQUEST_ID_HEADER,
    ) -> None:
        self._generic_rules: dict[type[Exception], ErrorConversionRule] = {}
        self._source_rules: dict[
            tuple[type[Exception], ErrorSource], ErrorConversionRule
        ] = {}
        self._reporter = reporter
        self._request_id_header = request_id_header

        if rules:
            for key, rule in rules.items():
                self.add_rule(key, rule)

    def add_rule(
        self,
        key: type[Exception] | tuple[type[Exception], ErrorSource],
        rule: ErrorConversionRule,
    ) -> None:
        """Register a conversion rule.

        Args:
            key: An exception type, or a tuple of an exception type and the
                :class:`ErrorSource` the rule is restricted to.
            rule: An :class:`~falcon.HTTPError` instance to use directly, or
                a callable taking the exception and its source and returning
                an :class:`~falcon.HTTPError`.
        """
        self._validate_rule(rule)

        if isinstance(key, tuple):
            exc_type, source = key
            self._validate_exception_type(exc_type)
            if not isinstance(source, ErrorSource):
                raise TypeError(
                    'the second element of a source-specific rule key must be '
                    'an ErrorSource.'
                )
            self._source_rules[(exc_type, source)] = rule
            return

        self._validate_exception_type(key)
        self._generic_rules[key] = rule

    def convert(
        self,
        req: Request,
        ex: Exception,
        source: ErrorSource,
        resource: object | None = None,
    ) -> HTTPError | None:
        """Convert an exception according to the configured rules.

        The most specific matching rule, based on the method resolution
        order of the exception type, is selected. Source-specific rules take
        precedence over generic rules. When no rule matches, ``None`` is
        returned and the exception is expected to fall back to the global
        error handlers.

        Args:
            req: The request being processed, used to resolve the
                correlation identifier.
            ex: The exception to classify.
            source: The phase of request processing that raised the
                exception.
            resource: The matched resource instance, when available.

        Returns:
            The converted :class:`~falcon.HTTPError`, or ``None`` when no
            rule matched.
        """
        matched, rule = self._find_rule(ex, source)
        converted = self._instantiate(rule, ex, source) if rule else None

        if self._reporter is not None:
            self._reporter(
                ErrorConversionRecord(
                    source=source,
                    exception=ex,
                    resource=resource,
                    request_id=req.get_header(self._request_id_header),
                    matched=matched,
                    converted_to=converted,
                )
            )

        return converted

    def _find_rule(
        self, ex: Exception, source: ErrorSource
    ) -> tuple[tuple[type[Exception], ErrorSource] | None, ErrorConversionRule | None]:
        # NOTE: Iterate the exception lineage from most to least specific so
        #   that subclass rules take precedence over superclass rules.
        for exc_type in type(ex).__mro__[:-1]:
            source_key = (exc_type, source)
            rule = self._source_rules.get(source_key)
            if rule is not None:
                return source_key, rule

        for exc_type in type(ex).__mro__[:-1]:
            rule = self._generic_rules.get(exc_type)
            if rule is not None:
                return (exc_type, source), rule

        return None, None

    @staticmethod
    def _instantiate(
        rule: ErrorConversionRule, ex: Exception, source: ErrorSource
    ) -> HTTPError:
        if isinstance(rule, HTTPError):
            return rule
        return rule(ex, source)

    @staticmethod
    def _validate_exception_type(exc_type: object) -> None:
        if not isinstance(exc_type, type) or not issubclass(exc_type, Exception):
            raise TypeError('rule keys must be exception types.')

    @staticmethod
    def _validate_rule(rule: ErrorConversionRule) -> None:
        if isinstance(rule, HTTPError):
            return
        if callable(rule):
            return
        raise TypeError(
            'a rule must be an HTTPError instance or a callable returning one.'
        )


def is_media_exception(req: Request, ex: Exception) -> bool:
    """Return whether an exception originated from request media parsing.

    Falcon caches the exception raised by a media handler on the request.
    This helper compares the raised exception against that cached value, and
    so also recognizes a re-raised media error after it has been cached.

    Args:
        req: The request being processed.
        ex: The exception to test.

    Returns:
        ``True`` when the exception is the one cached by request media
        deserialization; otherwise ``False``.
    """
    media_error = getattr(req, '_media_error', None)
    return media_error is not None and media_error is ex
