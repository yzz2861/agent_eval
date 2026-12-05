from __future__ import annotations

import collections.abc as c
import hashlib
import typing as t
from collections.abc import MutableMapping
from datetime import datetime
from datetime import UTC
from enum import StrEnum

from itsdangerous import BadSignature
from itsdangerous import URLSafeTimedSerializer
from werkzeug.datastructures import CallbackDict

from .json.tag import TaggedJSONSerializer

if t.TYPE_CHECKING:  # pragma: no cover
    import typing_extensions as te

    from .app import Flask
    from .wrappers import Request
    from .wrappers import Response


class SessionCallbackPhase(StrEnum):
    """Where in the request/response lifecycle a session callback runs.

    Backends that defer their write until the response is streaming use this
    to tell whether a failure happened before the response was finalized or
    after the body had started.

    .. versionadded:: 3.2
    """

    FINALIZE = "finalize"
    """The response was not delivered. The failure occurred while dispatching
    the request, finalizing the response (including prepare_session), or
    calling the WSGI start_response callback. State staged by
    prepare_session is still pending and must be reclaimed.
    """

    STREAM = "stream"
    """The response had started and its body iterator was advanced when the
    failure occurred, for example while rendering the first chunk of a
    streaming response.
    """

    CLOSE = "close"
    """The WSGI response iterator was closed before it was exhausted, for
    example because the client disconnected.
    """


class SessionMixin(MutableMapping[str, t.Any]):
    """Expands a basic dictionary with session attributes."""

    @property
    def permanent(self) -> bool:
        """This reflects the ``'_permanent'`` key in the dict."""
        return self.get("_permanent", False)  # type: ignore[no-any-return]

    @permanent.setter
    def permanent(self, value: bool) -> None:
        self["_permanent"] = bool(value)

    #: Some implementations can detect whether a session is newly
    #: created, but that is not guaranteed. Use with caution. The mixin
    # default is hard-coded ``False``.
    new = False

    #: Some implementations can detect changes to the session and set
    #: this when that happens. The mixin default is hard coded to
    #: ``True``.
    modified = True

    accessed = False
    """Indicates if the session was accessed, even if it was not modified. This
    is set when the session object is accessed through the request context,
    including the global :data:`.session` proxy. A ``Vary: cookie`` header will
    be added if this is ``True``.

    .. versionchanged:: 3.1.3
        This is tracked by the request context.
    """


class SecureCookieSession(CallbackDict[str, t.Any], SessionMixin):
    """Base class for sessions based on signed cookies.

    This session backend will set the :attr:`modified` and
    :attr:`accessed` attributes. It cannot reliably track whether a
    session is new (vs. empty), so :attr:`new` remains hard coded to
    ``False``.
    """

    #: When data is changed, this is set to ``True``. Only the session
    #: dictionary itself is tracked; if the session contains mutable
    #: data (for example a nested dict) then this must be set to
    #: ``True`` manually when modifying that data. The session cookie
    #: will only be written to the response if this is ``True``.
    modified = False

    def __init__(
        self,
        initial: c.Mapping[str, t.Any] | None = None,
    ) -> None:
        def on_update(self: te.Self) -> None:
            self.modified = True

        super().__init__(initial, on_update)


class NullSession(SecureCookieSession):
    """Class used to generate nicer error messages if sessions are not
    available.  Will still allow read-only access to the empty session
    but fail on setting.
    """

    def _fail(self, *args: t.Any, **kwargs: t.Any) -> t.NoReturn:
        raise RuntimeError(
            "The session is unavailable because no secret "
            "key was set.  Set the secret_key on the "
            "application to something unique and secret."
        )

    __setitem__ = __delitem__ = clear = pop = popitem = update = setdefault = _fail
    del _fail


class SessionInterface:
    """The basic interface you have to implement in order to replace the
    default session interface which uses werkzeug's securecookie
    implementation.  The only methods you have to implement are
    :meth:`open_session` and :meth:`save_session`, the others have
    useful defaults which you don't need to change.

    The session object returned by the :meth:`open_session` method has to
    provide a dictionary like interface plus the properties and methods
    from the :class:`SessionMixin`.  We recommend just subclassing a dict
    and adding that mixin::

        class Session(dict, SessionMixin):
            pass

    If :meth:`open_session` returns ``None`` Flask will call into
    :meth:`make_null_session` to create a session that acts as replacement
    if the session support cannot work because some requirement is not
    fulfilled.  The default :class:`NullSession` class that is created
    will complain that the secret key was not set.

    To replace the session interface on an application all you have to do
    is to assign :attr:`flask.Flask.session_interface`::

        app = Flask(__name__)
        app.session_interface = MySessionInterface()

    Multiple requests with the same session may be sent and handled
    concurrently. When implementing a new session interface, consider
    whether reads or writes to the backing store must be synchronized.
    There is no guarantee on the order in which the session for each
    request is opened or saved, it will occur in the order that requests
    begin and end processing.

    .. versionadded:: 0.8
    """

    #: :meth:`make_null_session` will look here for the class that should
    #: be created when a null session is requested.  Likewise the
    #: :meth:`is_null_session` method will perform a typecheck against
    #: this type.
    null_session_class = NullSession

    #: A flag that indicates if the session interface is pickle based.
    #: This can be used by Flask extensions to make a decision in regards
    #: to how to deal with the session object.
    #:
    #: .. versionadded:: 0.10
    pickle_based = False

    def make_null_session(self, app: Flask) -> NullSession:
        """Creates a null session which acts as a replacement object if the
        real session support could not be loaded due to a configuration
        error.  This mainly aids the user experience because the job of the
        null session is to still support lookup without complaining but
        modifications are answered with a helpful error message of what
        failed.

        This creates an instance of :attr:`null_session_class` by default.
        """
        return self.null_session_class()

    def is_null_session(self, obj: object) -> bool:
        """Checks if a given object is a null session.  Null sessions are
        not asked to be saved.

        This checks if the object is an instance of :attr:`null_session_class`
        by default.
        """
        return isinstance(obj, self.null_session_class)

    def get_cookie_name(self, app: Flask) -> str:
        """The name of the session cookie. Uses``app.config["SESSION_COOKIE_NAME"]``."""
        return app.config["SESSION_COOKIE_NAME"]  # type: ignore[no-any-return]

    def get_cookie_domain(self, app: Flask) -> str | None:
        """The value of the ``Domain`` parameter on the session cookie. If not set,
        browsers will only send the cookie to the exact domain it was set from.
        Otherwise, they will send it to any subdomain of the given value as well.

        Uses the :data:`SESSION_COOKIE_DOMAIN` config.

        .. versionchanged:: 2.3
            Not set by default, does not fall back to ``SERVER_NAME``.
        """
        return app.config["SESSION_COOKIE_DOMAIN"]  # type: ignore[no-any-return]

    def get_cookie_path(self, app: Flask) -> str:
        """Returns the path for which the cookie should be valid.  The
        default implementation uses the value from the ``SESSION_COOKIE_PATH``
        config var if it's set, and falls back to ``APPLICATION_ROOT`` or
        uses ``/`` if it's ``None``.
        """
        return app.config["SESSION_COOKIE_PATH"] or app.config["APPLICATION_ROOT"]  # type: ignore[no-any-return]

    def get_cookie_httponly(self, app: Flask) -> bool:
        """Returns True if the session cookie should be httponly.  This
        currently just returns the value of the ``SESSION_COOKIE_HTTPONLY``
        config var.
        """
        return app.config["SESSION_COOKIE_HTTPONLY"]  # type: ignore[no-any-return]

    def get_cookie_secure(self, app: Flask) -> bool:
        """Returns True if the cookie should be secure.  This currently
        just returns the value of the ``SESSION_COOKIE_SECURE`` setting.
        """
        return app.config["SESSION_COOKIE_SECURE"]  # type: ignore[no-any-return]

    def get_cookie_samesite(self, app: Flask) -> str | None:
        """Return ``'Strict'`` or ``'Lax'`` if the cookie should use the
        ``SameSite`` attribute. This currently just returns the value of
        the :data:`SESSION_COOKIE_SAMESITE` setting.
        """
        return app.config["SESSION_COOKIE_SAMESITE"]  # type: ignore[no-any-return]

    def get_cookie_partitioned(self, app: Flask) -> bool:
        """Returns True if the cookie should be partitioned. By default, uses
        the value of :data:`SESSION_COOKIE_PARTITIONED`.

        .. versionadded:: 3.1
        """
        return app.config["SESSION_COOKIE_PARTITIONED"]  # type: ignore[no-any-return]

    def get_expiration_time(self, app: Flask, session: SessionMixin) -> datetime | None:
        """A helper method that returns an expiration date for the session
        or ``None`` if the session is linked to the browser session.  The
        default implementation returns now + the permanent session
        lifetime configured on the application.
        """
        if session.permanent:
            return datetime.now(UTC) + app.permanent_session_lifetime
        return None

    def should_set_cookie(self, app: Flask, session: SessionMixin) -> bool:
        """Used by session backends to determine if a ``Set-Cookie`` header
        should be set for this session cookie for this response. If the session
        has been modified, the cookie is set. If the session is permanent and
        the ``SESSION_REFRESH_EACH_REQUEST`` config is true, the cookie is
        always set.

        This check is usually skipped if the session was deleted.

        .. versionadded:: 0.11
        """

        return session.modified or (
            session.permanent and app.config["SESSION_REFRESH_EACH_REQUEST"]
        )

    def open_session(self, app: Flask, request: Request) -> SessionMixin | None:
        """This is called at the beginning of each request, after
        pushing the request context, before matching the URL.

        This must return an object which implements a dictionary-like
        interface as well as the :class:`SessionMixin` interface.

        This will return ``None`` to indicate that loading failed in
        some way that is not immediately an error. The request
        context will fall back to using :meth:`make_null_session`
        in this case.
        """
        raise NotImplementedError()

    def save_session(
        self, app: Flask, session: SessionMixin, response: Response
    ) -> None:
        """This is called at the end of each request, after generating
        a response, before removing the request context. It is skipped
        if :meth:`is_null_session` returns ``True``.
        """
        raise NotImplementedError()

    def prepare_session(
        self, app: Flask, session: SessionMixin, response: Response
    ) -> None:
        """Prepare the session for the response that is about to be sent.

        This runs at the same point in the lifecycle as save_session did
        historically: after all after_request functions have run and before
        the response is returned to the WSGI server. It may set the session
        cookie or other headers on response.

        The default implementation delegates to save_session, so existing
        session interfaces that only implement open_session and
        save_session keep writing the session at the existing timing without
        changes.

        A server-side backend that wants to acknowledge a read or write only
        after a streaming response has started can override this to stage the
        change instead of committing it, for example by storing a pending
        record or reserving a lease. Flask then calls confirm_session once
        the first body chunk is produced successfully, or once an empty
        stream finishes, and calls abort_session if the response fails
        before that point.

        When this method is overridden, Flask no longer calls save_session
        for the request. Call self.save_session(app, session, response) from
        the override, or call super().prepare_session(...), to retain the
        legacy single-phase write.

        .. versionadded:: 3.2
        """
        self.save_session(app, session, response)

    def confirm_session(
        self, app: Flask, session: SessionMixin, response: Response
    ) -> None:
        """Confirm a session that was staged with prepare_session.

        Called exactly once per request, after the response body has started
        successfully: after the first chunk was produced without an error,
        or after an empty response iterator was exhausted. This is where a
        deferred server-side write can be committed or a prepared lease
        acknowledged.

        The request context has usually been popped by the time this runs
        because the WSGI server iterates the body after wsgi_app returns.
        Use the app, session and response arguments rather than the session
        or current_app proxies.

        The default implementation does nothing, preserving the behavior of
        interfaces that use the legacy save_session timing.

        .. versionadded:: 3.2
        """

    def abort_session(
        self,
        app: Flask,
        session: SessionMixin,
        response: Response | None,
        exc: BaseException | None,
        *,
        phase: SessionCallbackPhase,
        confirmed: bool,
    ) -> None:
        """Reclaim a session staged with prepare_session after the response
        could not be confirmed.

        phase indicates where the failure happened and is one of the
        SessionCallbackPhase values. exc is the exception that caused the
        failure, or None for an early close.

        confirmed is True when confirm_session already ran, meaning the
        first chunk had been produced; the backend may then need to
        compensate an already committed change. When it is False, the state
        staged by prepare_session is still pending and should be discarded
        or released.

        The default implementation does nothing, so legacy interfaces are
        unaffected. Exceptions raised by this callback are logged by Flask
        and do not replace the original response error.

        .. versionadded:: 3.2
        """


session_json_serializer = TaggedJSONSerializer()


def _lazy_sha1(string: bytes = b"") -> t.Any:
    """Don't access ``hashlib.sha1`` until runtime. FIPS builds may not include
    SHA-1, in which case the import and use as a default would fail before the
    developer can configure something else.
    """
    return hashlib.sha1(string)


class SessionRequestLifecycle:
    """Drive the prepare/confirm/abort callbacks for one WSGI request.

    Internal plumbing used by Flask.wsgi_app. The finalized response is bound
    after dispatch, and the WSGI iterator is wrapped so confirmation runs
    after the first successful chunk, or after successful exhaustion of an
    empty stream. Iteration failures and early closes report
    abort_session with the matching phase; failures before the iterator is
    returned are reported with SessionCallbackPhase.FINALIZE.
    """

    def __init__(self, app: Flask) -> None:
        self.app = app
        self.interface = app.session_interface
        self.session: SessionMixin | None = None
        self.response: Response | None = None
        self.confirmed = False
        self._aborted = False

    def bind(self, session: SessionMixin, response: Response) -> None:
        """Bind the session and finalized response for terminal callbacks."""
        self.session = session
        self.response = response

    def confirm(self) -> None:
        """Run SessionInterface.confirm_session once."""
        if (
            self.confirmed
            or self.session is None
            or self.response is None
            or self.interface.is_null_session(self.session)
        ):
            return

        self.interface.confirm_session(self.app, self.session, self.response)
        self.confirmed = True

    def abort(
        self,
        exc: BaseException | None,
        *,
        phase: SessionCallbackPhase,
    ) -> None:
        """Run SessionInterface.abort_session at most once."""
        if self._aborted:
            return

        self._aborted = True

        if self.session is None or self.interface.is_null_session(self.session):
            return

        try:
            self.interface.abort_session(
                self.app,
                self.session,
                self.response,
                exc,
                phase=phase,
                confirmed=self.confirmed,
            )
        except Exception:
            self.app.logger.exception(
                "The session interface abort callback raised an error"
            )

    def wrap_iterable(self, app_iter: c.Iterable[bytes]) -> c.Iterable[bytes]:
        """Wrap a WSGI body iterator with the session lifecycle callbacks."""
        if self.session is None or self.interface.is_null_session(self.session):
            # The session could not be opened (for example a failing
            # open_session during error handling); there is no prepared
            # state to settle, so preserve the original iterator.
            return app_iter
        return self._iterate(app_iter)

    def _confirm_or_abort(self) -> None:
        try:
            self.confirm()
        except BaseException as exc:
            self.abort(exc, phase=SessionCallbackPhase.STREAM)
            raise

    def _iterate(self, app_iter: c.Iterable[bytes]) -> t.Iterator[bytes]:
        try:
            iterator = iter(app_iter)
        except BaseException as exc:  # pragma: no cover - defensive
            self.abort(exc, phase=SessionCallbackPhase.STREAM)
            raise

        try:
            while True:
                try:
                    chunk = next(iterator)
                except StopIteration:
                    if not self.confirmed:
                        # An empty stream started and finished successfully.
                        self._confirm_or_abort()
                    return
                except BaseException as exc:
                    self.abort(exc, phase=SessionCallbackPhase.STREAM)
                    raise

                if not self.confirmed:
                    # The first chunk rendered successfully: the stream is
                    # up, so the prepared session may be acknowledged.
                    self._confirm_or_abort()

                yield chunk
        except GeneratorExit:
            self.abort(None, phase=SessionCallbackPhase.CLOSE)
            raise
        finally:
            close = getattr(iterator, "close", None)
            if callable(close):
                close()


class SecureCookieSessionInterface(SessionInterface):
    """The default session interface that stores sessions in signed cookies
    through the :mod:`itsdangerous` module.
    """

    #: the salt that should be applied on top of the secret key for the
    #: signing of cookie based sessions.
    salt = "cookie-session"
    #: the hash function to use for the signature.  The default is sha1
    digest_method = staticmethod(_lazy_sha1)
    #: the name of the itsdangerous supported key derivation.  The default
    #: is hmac.
    key_derivation = "hmac"
    #: A python serializer for the payload.  The default is a compact
    #: JSON derived serializer with support for some extra Python types
    #: such as datetime objects or tuples.
    serializer = session_json_serializer
    session_class = SecureCookieSession

    def get_signing_serializer(self, app: Flask) -> URLSafeTimedSerializer | None:
        if not app.secret_key:
            return None

        keys: list[str | bytes] = []

        if fallbacks := app.config["SECRET_KEY_FALLBACKS"]:
            keys.extend(fallbacks)

        keys.append(app.secret_key)  # itsdangerous expects current key at top
        return URLSafeTimedSerializer(
            keys,  # type: ignore[arg-type]
            salt=self.salt,
            serializer=self.serializer,
            signer_kwargs={
                "key_derivation": self.key_derivation,
                "digest_method": self.digest_method,
            },
        )

    def open_session(self, app: Flask, request: Request) -> SecureCookieSession | None:
        s = self.get_signing_serializer(app)
        if s is None:
            return None
        val = request.cookies.get(self.get_cookie_name(app))
        if not val:
            return self.session_class()
        max_age = int(app.permanent_session_lifetime.total_seconds())
        try:
            data = s.loads(val, max_age=max_age)
            return self.session_class(data)
        except BadSignature:
            return self.session_class()

    def save_session(
        self, app: Flask, session: SessionMixin, response: Response
    ) -> None:
        name = self.get_cookie_name(app)
        domain = self.get_cookie_domain(app)
        path = self.get_cookie_path(app)
        secure = self.get_cookie_secure(app)
        partitioned = self.get_cookie_partitioned(app)
        samesite = self.get_cookie_samesite(app)
        httponly = self.get_cookie_httponly(app)

        # Add a "Vary: Cookie" header if the session was accessed at all.
        if session.accessed:
            response.vary.add("Cookie")

        # If the session is modified to be empty, remove the cookie.
        # If the session is empty, return without setting the cookie.
        if not session:
            if session.modified:
                response.delete_cookie(
                    name,
                    domain=domain,
                    path=path,
                    secure=secure,
                    partitioned=partitioned,
                    samesite=samesite,
                    httponly=httponly,
                )
                response.vary.add("Cookie")

            return

        if not self.should_set_cookie(app, session):
            return

        expires = self.get_expiration_time(app, session)
        val = self.get_signing_serializer(app).dumps(dict(session))  # type: ignore[union-attr]
        response.set_cookie(
            name,
            val,
            expires=expires,
            httponly=httponly,
            domain=domain,
            path=path,
            secure=secure,
            partitioned=partitioned,
            samesite=samesite,
        )
        response.vary.add("Cookie")
