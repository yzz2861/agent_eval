from __future__ import annotations

import collections.abc as cabc
import typing as t
import warnings
import wsgiref.types as wt
from dataclasses import dataclass
from pprint import pformat
from threading import Lock
from urllib.parse import quote
from urllib.parse import urljoin
from urllib.parse import urlsplit
from urllib.parse import urlunsplit

from ..datastructures import HeaderSet
from ..datastructures.structures import MultiDict
from ..exceptions import BadHost
from ..exceptions import HTTPException
from ..exceptions import MethodNotAllowed
from ..exceptions import NotFound
from ..sansio.request import Request as SansIORequest
from ..urls import _urlencode
from ..wrappers.request import Request
from . import converters
from .converters import BaseConverter
from .exceptions import BuildError
from .exceptions import HostRequiredError
from .exceptions import NoMatch
from .exceptions import RequestAliasRedirect
from .exceptions import RequestPath
from .exceptions import RequestRedirect
from .exceptions import WebsocketMismatch
from .matcher import StateMachineMatcher
from .rules import _simple_rule_re
from .rules import Rule

if t.TYPE_CHECKING:
    from .rules import RuleFactory


_PATH_SAFE = "!$&'()*+,/:;=@%"


def _deployment_value(
    data: cabc.Mapping[str, t.Any], *names: str, default: t.Any = None
) -> t.Any:
    for name in names:
        if name in data:
            return data[name]

    lowered = {str(key).lower(): value for key, value in data.items()}

    for name in names:
        if name in lowered:
            return lowered[name]

    return default


@dataclass(frozen=True, init=False, slots=True)
class Deployment:
    """A description of one deployment of an application.

    A deployment records the host, script prefix, and defaults used by one
    environment, such as an intranet server mounted at ``/desk`` or an edge
    server using a different host. It can be passed to :meth:`Map.bind` with
    ``deployment=...`` so an offline script can build and match URLs without a
    live request.

    ``host`` is optional. A host is required for host matching and for
    generating external URLs. If it is missing, building such a URL raises
    :class:`~.HostRequiredError` rather than selecting a host from another
    deployment.

    :param host: The host (``server_name``) of the deployment. This is also
        available as the ``server_name`` attribute.
    :param script_name: The URL path prefix the application is mounted under.
    :param subdomain: The subdomain to use when subdomain matching is enabled.
    :param url_scheme: The default URL scheme, such as ``https``.
    :param default_method: The default HTTP method used for matching.
    :param path_info: The default path under ``script_name``.
    :param query_args: Query arguments used when redirecting.
    :param defaults: Default values used when building URLs.

    .. versionadded:: 3.2
    """

    host: str | None
    script_name: str
    subdomain: str | None
    url_scheme: str
    default_method: str
    path_info: str | None
    query_args: cabc.Mapping[str, t.Any] | str | None
    defaults: cabc.Mapping[str, t.Any] | None

    def __init__(
        self,
        host: str | None = None,
        script_name: str = "/",
        subdomain: str | None = None,
        url_scheme: str = "http",
        default_method: str = "GET",
        path_info: str | None = None,
        query_args: cabc.Mapping[str, t.Any] | str | None = None,
        *,
        server_name: str | None = None,
        defaults: cabc.Mapping[str, t.Any] | None = None,
    ) -> None:
        if host is not None and server_name is not None and host != server_name:
            raise ValueError("Pass only one of 'host' or 'server_name'.")

        if host is None:
            host = server_name

        object.__setattr__(self, "host", host)
        object.__setattr__(self, "script_name", script_name or "/")
        object.__setattr__(self, "subdomain", subdomain)
        object.__setattr__(
            self, "url_scheme", "http" if url_scheme is None else url_scheme
        )
        object.__setattr__(self, "default_method", default_method or "GET")
        object.__setattr__(self, "path_info", path_info)
        object.__setattr__(self, "query_args", query_args)
        object.__setattr__(self, "defaults", dict(defaults) if defaults else None)

    @property
    def server_name(self) -> str | None:
        """Alias for :attr:`host`."""
        return self.host

    @classmethod
    def from_value(cls, value: t.Any) -> Deployment:
        """Normalize a deployment description from a mapping, sequence, or
        object into a :class:`Deployment`.
        """
        if isinstance(value, cls):
            return value

        if isinstance(value, (tuple, list)):
            if not 1 <= len(value) <= 3:
                raise ValueError("A deployment sequence must have 1-3 items.")

            host = value[0]
            script_name = value[1] if len(value) > 1 else "/"
            subdomain = value[2] if len(value) > 2 else None
            return cls(host=host, script_name=script_name, subdomain=subdomain)

        data: dict[str, t.Any]

        if isinstance(value, cabc.Mapping):
            data = dict(value)
        else:
            data = {}

            for name in (
                "host",
                "server_name",
                "http_host",
                "hostname",
                "script_name",
                "script_root",
                "root_path",
                "path_prefix",
                "subdomain",
                "url_scheme",
                "scheme",
                "default_method",
                "method",
                "path_info",
                "path",
                "query_args",
                "query_string",
                "defaults",
                "default_parameters",
                "url_defaults",
            ):
                if hasattr(value, name):
                    data[name] = getattr(value, name)

        host = _deployment_value(
            data, "host", "server_name", "http_host", "hostname"
        )
        script_name = _deployment_value(
            data, "script_name", "script_root", "root_path", "path_prefix", default="/"
        )
        subdomain = _deployment_value(data, "subdomain")
        url_scheme = _deployment_value(
            data, "url_scheme", "scheme", default="http"
        )
        default_method = _deployment_value(
            data, "default_method", "method", default="GET"
        )
        path_info = _deployment_value(data, "path_info", "path")
        query_args = _deployment_value(data, "query_args", "query_string")
        defaults = _deployment_value(
            data, "defaults", "default_parameters", "url_defaults"
        )

        return cls(
            host=host,
            script_name=script_name,
            subdomain=subdomain,
            url_scheme=url_scheme,
            default_method=default_method,
            path_info=path_info,
            query_args=query_args,
            defaults=defaults,
        )


#: Descriptive aliases for :class:`Deployment`.
DeploymentBinding = Deployment
MapDeployment = Deployment

DeploymentDescription = Deployment | cabc.Mapping[str, t.Any] | str
DeploymentCollection = cabc.Mapping[
    str, Deployment | cabc.Mapping[str, t.Any]
]


class Map:
    """The map class stores all the URL rules and some configuration
    parameters.  Some of the configuration values are only stored on the
    `Map` instance since those affect all rules, others are just defaults
    and can be overridden for each rule.  Note that you have to specify all
    arguments besides the `rules` as keyword arguments!

    :param rules: sequence of url rules for this map.
    :param default_subdomain: The default subdomain used by
        :meth:`bind_to_request` and :meth:`bind` if the current subdomain can't
        be determined.
    :param strict_slashes: If a rule ends with a slash but the matched
        URL does not, redirect to the URL with a trailing slash.
    :param merge_slashes: Merge consecutive slashes when matching or
        building URLs. Matches will redirect to the normalized URL.
        Slashes in variable parts are not merged.
    :param redirect_defaults: This will redirect to the default rule if it
                              wasn't visited that way. This helps creating
                              unique URLs.
    :param converters: A dict of converters that adds additional converters
                       to the list of converters. If you redefine one
                       converter this will override the original one.
    :param sort_parameters: If set to `True` the url parameters are sorted.
                            See `url_encode` for more details.
    :param sort_key: The sort key function for `url_encode`.
    :param host_matching: Whether to route based on the full ``Host`` rather
        than subdomains of ``server_name``. Uses the ``host`` parameter for
        each :class:`Rule`.
    :param subdomain_matching: Whether to detect the subdomain from ``Host`` and
        ``server_name``, and route based on it. Uses the ``subdomain`` parameter
        of each :class:`Rule`, which defaults to ``default_subdomain``, which
        defaults to empty. Enabled by default, but always disabled if
        ``host_matching`` is enabled.

    .. versionchanged:: 3.2
        The ``subdomain_matching`` parameter was added.

    .. versionchanged:: 3.0
        The ``charset`` and ``encoding_errors`` parameters were removed.

    .. versionchanged:: 1.0
        If ``url_scheme`` is ``ws`` or ``wss``, only WebSocket rules will match.

    .. versionchanged:: 1.0
        The ``merge_slashes`` parameter was added.

    .. versionchanged:: 0.7
        The ``encoding_errors`` and ``host_matching`` parameters were added.

    .. versionchanged:: 0.5
        The ``sort_parameters`` and ``sort_key``  parameters were added.
    """

    default_converters: t.ClassVar[cabc.Mapping[str, type[BaseConverter]]] = {
        "default": converters.UnicodeConverter,
        "string": converters.UnicodeConverter,
        "any": converters.AnyConverter,
        "path": converters.PathConverter,
        "int": converters.IntegerConverter,
        "float": converters.FloatConverter,
        "uuid": converters.UUIDConverter,
    }
    """Default converters available for variable parts in rules.

    Do not modify this directly. Use the ``converters`` parameter or modify the
    :attr:`converters` attribute when creating the map.
    """

    #: The type of lock to use when updating.
    #:
    #: .. versionadded:: 1.0
    lock_class = Lock

    def __init__(
        self,
        rules: t.Iterable[RuleFactory] | None = None,
        default_subdomain: str = "",
        strict_slashes: bool = True,
        merge_slashes: bool = True,
        redirect_defaults: bool = True,
        converters: dict[str, type[BaseConverter]] | None = None,
        sort_parameters: bool = False,
        sort_key: t.Callable[[t.Any], t.Any] | None = None,
        host_matching: bool = False,
        *,
        subdomain_matching: bool = True,
        deployments: DeploymentCollection | None = None,
    ) -> None:
        self._matcher = StateMachineMatcher(merge_slashes)
        self._rules_by_endpoint: dict[t.Any, list[Rule]] = {}
        self._remap = True
        self._remap_lock = self.lock_class()

        self.default_subdomain = default_subdomain
        self.strict_slashes = strict_slashes
        self.redirect_defaults = redirect_defaults
        self.subdomain_matching = subdomain_matching and not host_matching
        self.host_matching = host_matching
        self.deployments = dict(deployments or {})

        self.converters = dict(self.default_converters)

        if converters:
            self.converters.update(converters)

        self.sort_parameters = sort_parameters
        self.sort_key = sort_key

        for rulefactory in rules or ():
            self.add(rulefactory)

    @property
    def merge_slashes(self) -> bool:
        return self._matcher.merge_slashes

    @merge_slashes.setter
    def merge_slashes(self, value: bool) -> None:
        self._matcher.merge_slashes = value

    def is_endpoint_expecting(self, endpoint: t.Any, *arguments: str) -> bool:
        """Iterate over all rules and check if the endpoint expects
        the arguments provided.  This is for example useful if you have
        some URLs that expect a language code and others that do not and
        you want to wrap the builder a bit so that the current language
        code is automatically added if not provided but endpoints expect
        it.

        :param endpoint: the endpoint to check.
        :param arguments: this function accepts one or more arguments
                          as positional arguments.  Each one of them is
                          checked.
        """
        self.update()
        arguments_set = set(arguments)
        for rule in self._rules_by_endpoint[endpoint]:
            if arguments_set.issubset(rule.arguments):
                return True
        return False

    @property
    def _rules(self) -> list[Rule]:
        return [rule for rules in self._rules_by_endpoint.values() for rule in rules]

    def iter_rules(self, endpoint: t.Any | None = None) -> t.Iterator[Rule]:
        """Iterate over all rules or the rules of an endpoint.

        :param endpoint: if provided only the rules for that endpoint
                         are returned.
        :return: an iterator
        """
        self.update()
        if endpoint is not None:
            return iter(self._rules_by_endpoint[endpoint])
        return iter(self._rules)

    def add(self, rulefactory: RuleFactory) -> None:
        """Add a new rule or factory to the map and bind it.  Requires that the
        rule is not bound to another map.

        :param rulefactory: a :class:`Rule` or :class:`RuleFactory`
        """
        for rule in rulefactory.get_rules(self):
            rule.bind(self)
            if not rule.build_only:
                self._matcher.add(rule)
            self._rules_by_endpoint.setdefault(rule.endpoint, []).append(rule)
        self._remap = True

    def bind(
        self,
        server_name: str | None = None,
        script_name: str | None = None,
        subdomain: str | None = None,
        url_scheme: str | None = None,
        default_method: str | None = None,
        path_info: str | None = None,
        query_args: t.Mapping[str, t.Any] | str | None = None,
        *,
        deployment: DeploymentDescription | None = None,
        deployment_name: str | None = None,
        environment: DeploymentDescription | None = None,
        env: DeploymentDescription | None = None,
        deployments: DeploymentCollection | None = None,
        defaults: cabc.Mapping[str, t.Any] | None = None,
    ) -> MapAdapter:
        """Create a :class:`MapAdapter` to match and build URLs based on the
        given request information. Typically, you should call
        :meth:`bind_to_request` instead to extract the information from a
        request object.

        :param url_scheme: The protocol of the request. Used to match HTTP vs
            WebSocket rules, and when building external URLs.
        :param subdomain: The subdomain part of ``server_name``, used when
            ``subdomain_matching`` is enabled. If not given, uses
            :attr:`default_subdomain`, which default to empty. Must not be
            passed if :attr:``host_matching`` is enabled.
        :param server_name: The ``host:port`` of the request. The port is
            optional if it's the standard port for ``url_scheme``. Used when
            ``host_matching`` is enabled, and required to build external URLs.
        :param default_method: The HTTP method of the request.
        :param script_name: The URL path prefix under which the application is
            served, used to build URLs. Defaults to the root ``/``.
        :param path_info: The path part after ``script_name``, used to match
            rules. Defaults to the base ``/``.
        :param query_args: The part of the URL after ``?``. Used to preserve the
            args when redirecting during matching, not used to match or build.
        :param deployment: A deployment description, or the name of one in
            :attr:`deployments`. The values provided by the description are used
            for the other parameters that are not passed explicitly. A
            deployment may omit the host; external URLs then raise
            :class:`~.HostRequiredError` instead of using another deployment's
            host.
        :param deployments: Deployment descriptions to select from when
            ``deployment`` is a name. Defaults to :attr:`deployments` on the
            map.
        :param defaults: Default values used when building URLs. These are
            merged with, and take lower precedence than, values passed to
            :meth:`MapAdapter.build`.

        .. versionchanged:: 1.0
            If ``url_scheme`` is ``ws`` or ``wss``, only WebSocket rules
            will match.

        .. versionchanged:: 0.15
            ``path_info`` defaults to ``'/'`` if ``None``.

        .. versionchanged:: 0.8
            ``query_args`` can be a string.

        .. versionchanged:: 0.7
            Added ``query_args``.
        """
        if deployment is None:
            if deployment_name is not None:
                deployment = deployment_name
            elif environment is not None:
                deployment = environment
            else:
                deployment = env

        if not isinstance(server_name, (str, type(None))):
            if deployment is not None:
                raise ValueError(
                    "Pass the deployment as 'deployment', not 'server_name'."
                )

            deployment = server_name
            server_name = None

        resolved = self._resolve_deployment(deployment, deployments)

        if resolved is not None:
            if server_name is None:
                server_name = resolved.host

            if script_name is None:
                script_name = resolved.script_name

            if subdomain is None:
                subdomain = resolved.subdomain

            if url_scheme is None:
                url_scheme = resolved.url_scheme

            if default_method is None:
                default_method = resolved.default_method

            if path_info is None:
                path_info = resolved.path_info

            if query_args is None:
                query_args = resolved.query_args

            if defaults is None:
                defaults = resolved.defaults

        if url_scheme is None:
            url_scheme = "http"

        if default_method is None:
            default_method = "GET"

        if self.host_matching:
            if subdomain is not None:
                raise RuntimeError(
                    "Passing 'subdomain' is invalid when host matching is enabled."
                )
        elif subdomain is None:
            subdomain = self.default_subdomain

        if script_name is None:
            script_name = "/"

        if path_info is None:
            path_info = "/"

        if server_name is None:
            server_name = ""

        if server_name:
            # Port isn't part of IDNA, and might push a name over the 63 octet limit.
            server_name, port_sep, port = server_name.lower().partition(":")

            try:
                server_name = server_name.encode("idna").decode("ascii")
            except UnicodeError as e:
                raise BadHost() from e

            server_name = f"{server_name}{port_sep}{port}"

        return MapAdapter(
            map=self,
            url_scheme=url_scheme,
            server_name=server_name,
            subdomain=subdomain,
            default_method=default_method,
            script_name=script_name,
            path_info=path_info,
            query_args=query_args,
            deployment=resolved,
            defaults=defaults,
        )

    def _resolve_deployment(
        self,
        deployment: DeploymentDescription | None,
        deployments: DeploymentCollection | None = None,
    ) -> Deployment | None:
        """Resolve a deployment name or description to a :class:`Deployment`."""
        if deployment is None:
            return None

        registry = self.deployments if deployments is None else deployments

        if isinstance(deployment, str):
            if deployment not in registry:
                raise KeyError(f"Unknown deployment {deployment!r}.")

            deployment = registry[deployment]

        try:
            return Deployment.from_value(deployment)
        except (TypeError, ValueError) as e:
            raise ValueError(f"Invalid deployment description: {e}") from e

    def bind_to_deployment(
        self,
        deployment: DeploymentDescription,
        **kwargs: t.Any,
    ) -> MapAdapter:
        """Bind using a deployment description or a name from
        :attr:`deployments`.

        .. versionadded:: 3.2
        """
        return self.bind(deployment=deployment, **kwargs)

    #: Alias for :meth:`bind_to_deployment`.
    bind_deployment = bind_to_deployment

    def bind_to_environ(
        self,
        environ: wt.WSGIEnvironment | Request,
        server_name: str | None = None,
        subdomain: str | None = None,
        *,
        deployment: DeploymentDescription | None = None,
        deployments: DeploymentCollection | None = None,
    ) -> MapAdapter:
        """Call :meth:`bind` with information from the WSGI environ.
        ``PATH_INFO`` is used so it doesn't need to be passed to
        :meth:`~.MapAdapter.match`.

        The WSGI environ does not have information to determine what subdomain
        was accessed, so ``server_name`` or ``subdomain`` must be passed in for
        :attr:`subdomain_matching`. For example, if ``Host`` is
        ``abc.example.test`` and ``server_name`` is ``example.test``,
        ``subdomain`` is determined to be ``abc``. If the ``server_name`` is not
        a suffix of the current ``Host``, such as when accessed by IP or an
        alternate domain name, then :attr:`default_subdomain` is used.

        :param environ: The WSGI environ for the request. Can also be a
            ``Request`` with an ``environ`` attribute; in that case, its
            :attr:`~.Request.host` is accessed to validate its
            :attr:`~.Request.trusted_hosts`.
        :param server_name: When subdomain matching is enabled and ``subdomain``
            is not given, the subdomain is determined by removing this
            ``host:port`` as a suffix from the request's ``Host``. If the scheme
            is ``http``, ``https``, ``ws``, or ``wss``, the corresponding port
            80 or 443 will be removed.
        :param subdomain: Route using this subdomain rather than determining it
            using ``server_name``.

        .. deprecated:: 3.2
            Will be removed in Werkzeug 4.0. Renamed to ``bind_to_request``,
            which only takes a ``Request`` object, not a WSGI environment.

        .. versionchanged:: 3.2
            If ``server_name`` is not a suffix of ``Host``,
            :attr:`default_subdomain` is used rather than ``"<invalid>"``.

            ``subdomain_matching`` can be disabled.

            ``server_name`` is ignored if ``host_matching`` is enabled.

            If the ``environ`` argument is a ``Request``, access ``request.host``
            to validate``request.trusted_hosts``.

        .. versionchanged:: 1.0.0
            If ``server_name`` specifies port 443, it will match if the scheme
            is ``https`` and ``Host`` does not specify a port.

        .. versionchanged:: 1.0
            A warning is shown when ``server_name`` is not a suffix of ``Host``.

        .. versionchanged:: 0.8
            ``"<invalid>"`` is used as the subdomain if ``server_name`` is not a
            suffix of ``Host``, rather than raising ``ValueError``.

        .. versionchanged:: 0.5
            Removed the ``calculate_subdomain`` parameter which was not used.
        """
        import warnings

        warnings.warn(
            "The 'bind_to_environ' method is renamed to 'bind_to_request',"
            " which only takes a 'Request' object, not a WSGI environment. The"
            " old name is deprecated and will be removed in Werkzeug 4.0.",
            DeprecationWarning,
            stacklevel=2,
        )

        if isinstance(environ, Request):
            request = environ
        else:
            request = Request(environ)

        return self.bind_to_request(
            request,
            server_name=server_name,
            subdomain=subdomain,
            deployment=deployment,
            deployments=deployments,
        )

    def bind_to_request(
        self,
        request: SansIORequest,
        server_name: str | None = None,
        subdomain: str | None = None,
        *,
        deployment: DeploymentDescription | None = None,
        deployments: DeploymentCollection | None = None,
    ) -> MapAdapter:
        """Create a :class:`MapAdapter` to match and build URLs, by calling
        :meth:`bind` with the current request object.

        This accesses :attr:`.Request.host`, which validates its
        :attr:`~.Request.trusted_hosts`.

        The request does not have information to determine what subdomain was
        accessed, so ``server_name`` or ``subdomain`` must be passed when using
        :attr:`subdomain_matching`. For example, if ``Host`` is
        ``abc.example.test`` and ``server_name`` is ``example.test``,
        ``subdomain`` is determined to be ``abc``. If the ``server_name`` is not
        a suffix of the current ``Host``, such as when accessed by IP or an
        alternate domain name, then :attr:`default_subdomain` is used.

        :param request: The request to route.
        :param server_name: When subdomain matching is enabled and ``subdomain``
            is not given, it is determined by removing this ``host:port`` as a
            suffix from the ``Host`` header. If the scheme is ``http``,
            ``https``, ``ws``, or ``wss``, the corresponding port 80 or 443 will
            be removed.
        :param subdomain: Route using this subdomain rather than determining it
            using ``server_name``.

        .. versionadded:: 3.2
        """
        wsgi_server_name = request.host.lower()
        scheme = request.scheme
        resolved = self._resolve_deployment(deployment, deployments)
        deployment_host = None if resolved is None else resolved.host

        if "upgrade" in HeaderSet.from_header(
            request.headers.get("Connection")
        ) and "websocket" in HeaderSet.from_header(request.headers.get("Upgrade")):
            scheme = "wss" if scheme == "https" else "ws"

        if server_name is None or self.host_matching:
            if deployment_host is not None and not wsgi_server_name:
                server_name = deployment_host
            else:
                server_name = wsgi_server_name
        else:
            server_name = server_name.lower()

            # strip standard port to match get_host()
            if scheme in {"http", "ws"} and server_name.endswith(":80"):
                server_name = server_name[:-3]
            elif scheme in {"https", "wss"} and server_name.endswith(":443"):
                server_name = server_name[:-4]

        if subdomain is None and self.subdomain_matching:
            cur_server_name = wsgi_server_name.split(".")
            real_server_name = server_name.split(".")
            offset = -len(real_server_name)

            if cur_server_name[offset:] != real_server_name:
                # Host does not have server_name as a suffix. This can happen if
                # the server was accessed by IP, or other names point to it in
                # DNS. bind will use default_subdomain.
                warnings.warn(
                    "Couldn't determine current subdomain, but subdomain"
                    " matching is enabled. Using configured default"
                    f" {self.default_subdomain!r}.\n"
                    f"Current server name {wsgi_server_name!r} isn't under"
                    f" configured server name {server_name!r}.",
                    stacklevel=2,
                )
            else:
                # Remove server_name as a suffix from Host to get the subdomain.
                subdomain = ".".join(cur_server_name[:offset])

        script_name = request.root_path

        if resolved is not None and not script_name:
            script_name = resolved.script_name

        return self.bind(
            url_scheme=scheme,
            subdomain=subdomain,
            server_name=server_name,
            default_method=request.method,
            script_name=script_name,
            path_info=request.path,
            query_args=request.query_string.decode(),
            deployment=deployment,
            deployments=deployments,
        )

    def update(self) -> None:
        """Called before matching and building to keep the compiled rules
        in the correct order after things changed.
        """
        if not self._remap:
            return

        with self._remap_lock:
            if not self._remap:
                return

            self._matcher.update()
            for rules in self._rules_by_endpoint.values():
                rules.sort(key=lambda x: x.build_compare_key())
            self._remap = False

    def __repr__(self) -> str:
        rules = self.iter_rules()
        return f"{type(self).__name__}({pformat(list(rules))})"


class MapAdapter:
    """Returned by :meth:`Map.bind` or :meth:`Map.bind_to_request` and does
    the URL matching and building based on runtime information.
    """

    def __init__(
        self,
        map: Map,
        server_name: str | None,
        script_name: str,
        subdomain: str | None,
        url_scheme: str,
        path_info: str,
        default_method: str,
        query_args: t.Mapping[str, t.Any] | str | None = None,
        *,
        deployment: DeploymentDescription | None = None,
        environment: DeploymentDescription | None = None,
        defaults: cabc.Mapping[str, t.Any] | None = None,
    ):
        self.map = map

        if deployment is None:
            deployment = environment

        if deployment is not None and not isinstance(deployment, Deployment):
            deployment = map._resolve_deployment(deployment)

        if deployment is not None:
            if server_name is None:
                server_name = deployment.host

            if defaults is None:
                defaults = deployment.defaults

        if not script_name.endswith("/"):
            script_name += "/"

        self.server_name = server_name or ""
        self._has_host = bool(self.server_name)
        self.deployment = deployment
        self.binding = deployment or Deployment(
            host=self.server_name or None,
            script_name=script_name,
            subdomain=subdomain,
            url_scheme=url_scheme,
            default_method=default_method,
            path_info=path_info,
            query_args=query_args,
            defaults=defaults,
        )
        self.defaults = dict(defaults) if defaults else None
        self.script_name = script_name
        self.subdomain = subdomain or ""
        self.url_scheme = url_scheme
        self.path_info = path_info
        self.default_method = default_method
        self.query_args = query_args
        self.websocket = self.url_scheme in {"ws", "wss"}

    @property
    def host(self) -> str | None:
        """The host of this deployment, or ``None`` if it was not provided."""
        return self.server_name if self._has_host else None

    @property
    def _quoted_script_name(self) -> str:
        """The script name, percent encoded while preserving existing quotes."""
        return quote(self.script_name.rstrip("/"), safe=_PATH_SAFE)

    def dispatch(
        self,
        view_func: t.Callable[[str, t.Mapping[str, t.Any]], wt.WSGIApplication],
        path_info: str | None = None,
        method: str | None = None,
        catch_http_exceptions: bool = False,
    ) -> wt.WSGIApplication:
        """Does the complete dispatching process.  `view_func` is called with
        the endpoint and a dict with the values for the view.  It should
        look up the view function, call it, and return a response object
        or WSGI application.  http exceptions are not caught by default
        so that applications can display nicer error messages by just
        catching them by hand.  If you want to stick with the default
        error messages you can pass it ``catch_http_exceptions=True`` and
        it will catch the http exceptions.

        Here a small example for the dispatch usage::

            from werkzeug.wrappers import Request, Response
            from werkzeug.wsgi import responder
            from werkzeug.routing import Map, Rule

            def on_index(request):
                return Response('Hello from the index')

            url_map = Map([Rule('/', endpoint='index')])
            views = {'index': on_index}

            @Request.application
            def application(request):
                urls = url_map.bind_to_request(request)
                return urls.dispatch(
                    lambda e, v: views[e](request, **v),
                    catch_http_exceptions=True
                )

        Keep in mind that this method might return exception objects, too, so
        use :class:`Response.force_type` to get a response object.

        :param view_func: a function that is called with the endpoint as
                          first argument and the value dict as second.  Has
                          to dispatch to the actual view function with this
                          information.  (see above)
        :param path_info: the path info to use for matching.  Overrides the
                          path info specified on binding.
        :param method: the HTTP method used for matching.  Overrides the
                       method specified on binding.
        :param catch_http_exceptions: set to `True` to catch any of the
                                      werkzeug :class:`HTTPException`\\s.
        """
        try:
            try:
                endpoint, args = self.match(path_info, method)
            except RequestRedirect as e:
                return e
            return view_func(endpoint, args)
        except HTTPException as e:
            if catch_http_exceptions:
                return e
            raise

    @t.overload
    def match(
        self,
        path_info: str | None = None,
        method: str | None = None,
        return_rule: t.Literal[False] = False,
        query_args: t.Mapping[str, t.Any] | str | None = None,
        websocket: bool | None = None,
    ) -> tuple[t.Any, t.Mapping[str, t.Any]]: ...

    @t.overload
    def match(
        self,
        path_info: str | None = None,
        method: str | None = None,
        return_rule: t.Literal[True] = True,
        query_args: t.Mapping[str, t.Any] | str | None = None,
        websocket: bool | None = None,
    ) -> tuple[Rule, t.Mapping[str, t.Any]]: ...

    def match(
        self,
        path_info: str | None = None,
        method: str | None = None,
        return_rule: bool = False,
        query_args: t.Mapping[str, t.Any] | str | None = None,
        websocket: bool | None = None,
    ) -> tuple[t.Any | Rule, t.Mapping[str, t.Any]]:
        """The usage is simple: you just pass the match method the current
        path info as well as the method (which defaults to `GET`).  The
        following things can then happen:

        - you receive a `NotFound` exception that indicates that no URL is
          matching.  A `NotFound` exception is also a WSGI application you
          can call to get a default page not found page (happens to be the
          same object as `werkzeug.exceptions.NotFound`)

        - you receive a `MethodNotAllowed` exception that indicates that there
          is a match for this URL but not for the current request method.
          This is useful for RESTful applications.

        - you receive a `RequestRedirect` exception with a `new_url`
          attribute.  This exception is used to notify you about a request
          Werkzeug requests from your WSGI application.  This is for example the
          case if you request ``/foo`` although the correct URL is ``/foo/``
          You can use the `RequestRedirect` instance as response-like object
          similar to all other subclasses of `HTTPException`.

        - you receive a ``WebsocketMismatch`` exception if the only
          match is a WebSocket rule but the bind is an HTTP request, or
          if the match is an HTTP rule but the bind is a WebSocket
          request.

        - you get a tuple in the form ``(endpoint, arguments)`` if there is
          a match (unless `return_rule` is True, in which case you get a tuple
          in the form ``(rule, arguments)``)

        If the path info is not passed to the match method the default path
        info of the map is used (defaults to the root URL if not defined
        explicitly).

        All of the exceptions raised are subclasses of `HTTPException` so they
        can be used as WSGI responses. They will all render generic error or
        redirect pages.

        Here is a small example for matching:

        >>> m = Map([
        ...     Rule('/', endpoint='index'),
        ...     Rule('/downloads/', endpoint='downloads/index'),
        ...     Rule('/downloads/<int:id>', endpoint='downloads/show')
        ... ])
        >>> urls = m.bind("example.com", "/")
        >>> urls.match("/", "GET")
        ('index', {})
        >>> urls.match("/downloads/42")
        ('downloads/show', {'id': 42})

        And here is what happens on redirect and missing URLs:

        >>> urls.match("/downloads")
        Traceback (most recent call last):
          ...
        RequestRedirect: http://example.com/downloads/
        >>> urls.match("/missing")
        Traceback (most recent call last):
          ...
        NotFound: 404 Not Found

        :param path_info: the path info to use for matching.  Overrides the
                          path info specified on binding.
        :param method: the HTTP method used for matching.  Overrides the
                       method specified on binding.
        :param return_rule: return the rule that matched instead of just the
                            endpoint (defaults to `False`).
        :param query_args: optional query arguments that are used for
                           automatic redirects as string or dictionary.  It's
                           currently not possible to use the query arguments
                           for URL matching.
        :param websocket: Match WebSocket instead of HTTP requests. A
            websocket request has a ``ws`` or ``wss``
            :attr:`url_scheme`. This overrides that detection.

        .. versionadded:: 1.0
            Added ``websocket``.

        .. versionchanged:: 0.8
            ``query_args`` can be a string.

        .. versionadded:: 0.7
            Added ``query_args``.

        .. versionadded:: 0.6
            Added ``return_rule``.
        """
        self.map.update()

        if path_info is None:
            path_info = self.path_info

        url_domain = None

        if "://" in path_info:
            parts = urlsplit(path_info)

            if parts.scheme in {"http", "https", "ws", "wss"} and parts.netloc:
                url_domain = parts.netloc.lower()
                path_info = parts.path

                if query_args is None and parts.query:
                    query_args = parts.query

        elif "?" in path_info:
            path_info, _, relative_query = path_info.partition("?")

            if query_args is None and relative_query:
                query_args = relative_query

        if query_args is None:
            query_args = self.query_args or {}

        method = (method or self.default_method).upper()

        if websocket is None:
            websocket = self.websocket

        if self.map.host_matching and not self._has_host:
            # A host is required to select the correct host-specific rule. Do
            # not let the matcher fall back to an empty or arbitrary host.
            raise HostRequiredError(
                method=method,
                adapter=self,
                message=(
                    "Cannot match a host-matching map because the deployment"
                    " does not provide a host."
                ),
            )

        if url_domain is not None:
            if not self._has_host:
                raise HostRequiredError(
                    method=method,
                    adapter=self,
                    message=(
                        "Cannot match an external URL because the deployment"
                        " does not provide a host."
                    ),
                )

            if self.map.host_matching:
                domain_part = url_domain
            elif self.map.subdomain_matching:
                base = self.server_name.lower()

                if url_domain == base:
                    domain_part = ""
                elif url_domain.endswith(f".{base}"):
                    domain_part = url_domain[: -len(base) - 1]
                else:
                    raise NotFound() from None
            else:
                if url_domain != self.server_name.lower():
                    raise NotFound() from None

                domain_part = ""
        elif self.map.subdomain_matching:
            domain_part = self.subdomain
        elif self.map.host_matching:
            domain_part = self.server_name
        else:
            domain_part = ""

        path_part = f"/{path_info.lstrip('/')}" if path_info else ""
        stripped_path_info = self._strip_script_name(path_info)
        stripped_path_part = (
            f"/{stripped_path_info.lstrip('/')}" if stripped_path_info else ""
        )

        try:
            result = self._match_path(
                domain_part, path_part, stripped_path_part, method, websocket
            )
        except RequestPath as e:
            # safe = https://url.spec.whatwg.org/#url-path-segment-string
            new_path = quote(e.path_info, safe="!$&'()*+,/:;=@")
            raise RequestRedirect(
                self.make_redirect_url(new_path, query_args)
            ) from None
        except RequestAliasRedirect as e:
            raise RequestRedirect(
                self.make_alias_redirect_url(
                    f"{domain_part}|{path_part}",
                    e.endpoint,
                    e.matched_values,
                    method,
                    query_args,
                )
            ) from None
        except NoMatch as e:
            if e.have_match_for:
                raise MethodNotAllowed(valid_methods=list(e.have_match_for)) from None

            if e.websocket_mismatch:
                raise WebsocketMismatch() from None

            raise NotFound() from None
        else:
            rule, rv = result

            if self.map.redirect_defaults:
                redirect_url = self.get_default_redirect(rule, method, rv, query_args)
                if redirect_url is not None:
                    raise RequestRedirect(redirect_url)

            if rule.redirect_to is not None:
                if isinstance(rule.redirect_to, str):

                    def _handle_match(match: t.Match[str]) -> str:
                        value = rv[match.group(1)]
                        return rule._converters[match.group(1)].to_url(value)

                    redirect_url = _simple_rule_re.sub(_handle_match, rule.redirect_to)
                else:
                    redirect_url = rule.redirect_to(self, **rv)

                if self.subdomain:
                    netloc = f"{self.subdomain}.{self.server_name}"
                else:
                    netloc = self.server_name

                raise RequestRedirect(
                    urljoin(self._external_base_url(netloc), redirect_url)
                )

            if return_rule:
                return rule, rv
            else:
                return rule.endpoint, rv

    def _match_path(
        self,
        domain_part: str,
        path_part: str,
        stripped_path_part: str,
        method: str,
        websocket: bool,
    ) -> tuple[Rule, t.MutableMapping[str, t.Any]]:
        """Match the path, falling back to the path after the script name.

        The normal routing API expects a path relative to ``script_name``. For
        offline round trips, also accept a path that still includes the
        deployment's script prefix. The unprefixed interpretation is tried
        first so a route that legitimately starts with the same text is not
        changed.
        """
        try:
            return self.map._matcher.match(
                domain_part, path_part, method, websocket
            )
        except NoMatch as error:
            if (
                stripped_path_part == path_part
                or error.have_match_for
                or error.websocket_mismatch
            ):
                raise

            try:
                return self.map._matcher.match(
                    domain_part, stripped_path_part, method, websocket
                )
            except NoMatch:
                raise error from None

    def _strip_script_name(self, path_info: str) -> str:
        """Accept a full deployment path in addition to the path after the
        script name. This makes it possible to feed a URL built by the same
        adapter back into :meth:`match`.
        """
        if not path_info.startswith("/"):
            return path_info

        prefixes = [self.script_name.rstrip("/"), self._quoted_script_name]

        for prefix in prefixes:
            if not prefix:
                continue

            if path_info == prefix:
                return "/"

            if path_info.startswith(f"{prefix}/"):
                return path_info[len(prefix) :]

        return path_info

    def _external_base_url(self, netloc: str | None = None) -> str:
        """Build the scheme, host, and script name prefix for an external URL.

        Raises :class:`HostRequiredError` if the deployment did not provide a
        host, rather than borrowing the host from a rule in another deployment.
        """
        if netloc is None:
            netloc = self.server_name

        if not self._has_host:
            raise HostRequiredError(adapter=self)

        return (
            f"{self.url_scheme or 'http'}://{netloc}"
            f"{self._quoted_script_name}/"
        )

    def test(self, path_info: str | None = None, method: str | None = None) -> bool:
        """Test if a rule would match.  Works like `match` but returns `True`
        if the URL matches, or `False` if it does not exist.

        :param path_info: the path info to use for matching.  Overrides the
                          path info specified on binding.
        :param method: the HTTP method used for matching.  Overrides the
                       method specified on binding.
        """
        try:
            self.match(path_info, method)
        except RequestRedirect:
            pass
        except HTTPException:
            return False
        return True

    def allowed_methods(self, path_info: str | None = None) -> t.Iterable[str]:
        """Returns the valid methods that match for a given path.

        .. versionadded:: 0.7
        """
        try:
            self.match(path_info, method="--")
        except MethodNotAllowed as e:
            return e.valid_methods
        except HTTPException:
            pass
        return []

    def get_host(self, domain_part: str | None) -> str:
        """Figures out the full host name for the given domain part.  The
        domain part is a subdomain in case host matching is disabled or
        a full host name.
        """
        if self.map.host_matching:
            if domain_part is None:
                return self.server_name

            return domain_part

        if domain_part is None:
            subdomain = self.subdomain
        else:
            subdomain = domain_part

        if subdomain:
            return f"{subdomain}.{self.server_name}"
        else:
            return self.server_name

    def get_default_redirect(
        self,
        rule: Rule,
        method: str,
        values: t.MutableMapping[str, t.Any],
        query_args: t.Mapping[str, t.Any] | str,
    ) -> str | None:
        """A helper that returns the URL to redirect to if it finds one.
        This is used for default redirecting only.

        :internal:
        """
        assert self.map.redirect_defaults
        for r in self.map._rules_by_endpoint[rule.endpoint]:
            # every rule that comes after this one, including ourself
            # has a lower priority for the defaults.  We order the ones
            # with the highest priority up for building.
            if r is rule:
                break
            if r.provides_defaults_for(rule) and r.suitable_for(values, method):
                values.update(r.defaults)  # type: ignore[arg-type]
                domain_part, path = r.build(values)  # type: ignore[misc]
                return self.make_redirect_url(path, query_args, domain_part=domain_part)
        return None

    def encode_query_args(self, query_args: t.Mapping[str, t.Any] | str) -> str:
        if not isinstance(query_args, str):
            return _urlencode(query_args)
        return query_args

    def make_redirect_url(
        self,
        path_info: str,
        query_args: t.Mapping[str, t.Any] | str | None = None,
        domain_part: str | None = None,
    ) -> str:
        """Creates a redirect URL.

        :internal:
        """
        if query_args is None:
            query_args = self.query_args

        if query_args:
            query_str = self.encode_query_args(query_args)
        else:
            query_str = None

        scheme = self.url_scheme or "http"
        host = self.get_host(domain_part)

        if not self._has_host:
            raise HostRequiredError(adapter=self)

        path = f"{self._quoted_script_name}/{path_info.lstrip('/')}"
        return urlunsplit((scheme, host, path, query_str, None))

    def make_alias_redirect_url(
        self,
        path: str,
        endpoint: t.Any,
        values: t.Mapping[str, t.Any],
        method: str,
        query_args: t.Mapping[str, t.Any] | str,
    ) -> str:
        """Internally called to make an alias redirect URL."""
        url = self.build(
            endpoint, values, method, append_unknown=False, force_external=True
        )
        if query_args:
            url += f"?{self.encode_query_args(query_args)}"
        assert url != path, "detected invalid alias setting. No canonical URL found"
        return url

    def _partial_build(
        self,
        endpoint: t.Any,
        values: t.Mapping[str, t.Any],
        method: str | None,
        append_unknown: bool,
    ) -> tuple[str, str, bool] | None:
        """Helper for :meth:`build`.  Returns subdomain and path for the
        rule that accepts this endpoint, values and method.

        :internal:
        """
        # in case the method is none, try with the default method first
        if method is None:
            rv = self._partial_build(
                endpoint, values, self.default_method, append_unknown
            )
            if rv is not None:
                return rv

        # Default method did not match or a specific method is passed.
        # Check all for first match with matching host. If no matching
        # host is found, go with first result.
        first_match = None

        for rule in self.map._rules_by_endpoint.get(endpoint, ()):
            if rule.suitable_for(values, method):
                build_rv = rule.build(values, append_unknown)

                if build_rv is not None:
                    rv = (build_rv[0], build_rv[1], rule.websocket)
                    if self.map.host_matching:
                        if rv[0] == self.server_name:
                            return rv
                        elif first_match is None:
                            first_match = rv
                    else:
                        return rv

        return first_match

    def build(
        self,
        endpoint: t.Any,
        values: t.Mapping[str, t.Any] | None = None,
        method: str | None = None,
        force_external: bool = False,
        append_unknown: bool = True,
        url_scheme: str | None = None,
    ) -> str:
        """Build a URL by filling in any variable slots in the endpoint's rule
        with the provided values.

        This produces relative URLs (path only, no host) by default, which is
        appropriate for most use cases. When using subdomain or host matching,
        the URL will be absolute if the endpoint is not on the same host as the
        current request. If you need an absolute URL no matter what, such as
        when adding a link to an email, pass ``force_external=True``.

        Characters that are not allowed directly in URLs will be percent-encoded
        using UTF-8.

        Additional values that don't match any rule parts are added to the query
        (``?key=value``) part of the URL.

        If a rule is not found, an :exc:`.BuildError` is raised. Converters may
        also raise exceptions when preparing a value.

        Unlike matching, building does not perform comprehensive validation of
        the values, it's assumed that they are trusted and correct. It's also
        possible to build a URL for one endpoint that will be matched by
        another, or will not match. This is very unlikely to happen or to matter
        in most applications, especially with testing. If you need a
        stronger guarantee, you can use a helper to verify that
        ``match(build(endpoint)) == endpoint``.

        :param endpoint: The endpoint for the rule to build.
        :param values: Values for the variable parts of the rule, which will be
            converted using the part's converter's
            :meth:`~.BaseConverter.to_url` method. Keys that don't match
            variable parts will be converted to a query string unless
            ``append_unknown`` is disabled.
        :param method: Further match the rule to build by this HTTP method, for
            when there are multiple rules for the same endpoint that vary based
            on method.
        :param force_external: Always produce an absolute URL, for external use.
            If ``scheme`` is not set, this produces a protocol-relative URL.
        :param append_unknown: Convert values that don't match any rule parts
            to a query string. Disable to ignore such values.
        :param url_scheme: Scheme to use for absolute URLs. Defaults to
            :attr:`url_scheme`.

        .. versionchanged:: 2.0
            Added the ``url_scheme`` parameter.

        .. versionadded:: 0.6
           Added the ``append_unknown`` parameter.
        """
        self.map.update()

        if values:
            if isinstance(values, MultiDict):
                values = {
                    k: (v[0] if len(v) == 1 else v)
                    for k, v in dict.items(values)
                    if len(v) != 0
                }
            else:  # plain dict
                values = {k: v for k, v in values.items() if v is not None}
        else:
            values = {}

        if self.defaults:
            values = {**self.defaults, **values}

        rv = self._partial_build(endpoint, values, method, append_unknown)
        if rv is None:
            raise BuildError(endpoint, values, method, self)

        domain_part, path, websocket = rv
        host = self.get_host(domain_part)

        if url_scheme is None:
            url_scheme = self.url_scheme

        # Always build WebSocket routes with the scheme (browsers
        # require full URLs). If bound to a WebSocket, ensure that HTTP
        # routes are built with an HTTP scheme.
        secure = url_scheme in {"https", "wss"}

        if websocket:
            force_external = True
            url_scheme = "wss" if secure else "ws"
        elif url_scheme:
            url_scheme = "https" if secure else "http"

        # Return a plain path if neither host or subdomain matching is enabled,
        # or if they are enabled and the current host matches.
        if not force_external and (
            not (self.map.subdomain_matching or self.map.host_matching)
            or (self.map.subdomain_matching and domain_part == self.subdomain)
            or (self.map.host_matching and host == self.server_name)
        ):
            return f"{self._quoted_script_name}/{path.lstrip('/')}"

        if not self._has_host:
            raise HostRequiredError(
                endpoint=endpoint, values=values, method=method, adapter=self
            )

        scheme = f"{url_scheme}:" if url_scheme else ""
        return f"{scheme}//{host}{self._quoted_script_name}/{path.lstrip('/')}"
