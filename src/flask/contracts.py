from __future__ import annotations

import typing as t
from collections.abc import Mapping

from werkzeug.exceptions import HTTPException
from werkzeug.wrappers import Response as BaseResponse

if t.TYPE_CHECKING:
    from .app import Flask
    from .wrappers import Response

#: Response produced by an ordinary view return value (dict, list, str,
#: bytes, a tuple, ...).
KIND_RESULT: t.Final[str] = "result"
#: Response returned explicitly as a Flask Response (or another WSGI
#: response object) from a view.
KIND_RESPONSE: t.Final[str] = "response"
#: Response produced by an error handler, the default error page, or the
#: internal 500 handling.
KIND_ERROR: t.Final[str] = "error"

#: All response categories a declaration can opt into.
RESPONSE_KINDS: t.Final[tuple[str, ...]] = (
    KIND_RESULT,
    KIND_RESPONSE,
    KIND_ERROR,
)

#: Header used to carry the version of the effective declaration that was
#: applied to a response. The value is the declaration's version.
DEFAULT_RECEIPT_HEADER: t.Final[str] = "X-Response-Version"

#: Stable receipt header always written alongside the configured header.
CANONICAL_RECEIPT_HEADER: t.Final[str] = "X-Version-Receipt"

#: register_blueprint option keys accepted for carrying a contract. The
#: first key present in the options is used.
CONTRACT_OPTION_KEYS: t.Final[tuple[str, ...]] = (
    "response_version_contract",
    "response_contract",
    "version_contract",
    "contract",
)

TransformCallable = t.Callable[["Response"], "Response | None"]


def coerce_kinds(kinds: t.Any) -> frozenset[str]:
    """Normalize the kinds argument of a declaration.

    Returns a frozenset of the supported response category names. None
    and "all" mean every category. A single category string is accepted
    as is any iterable of category strings.
    """
    if kinds is None or kinds == "all":
        return frozenset(RESPONSE_KINDS)
    if isinstance(kinds, str):
        kinds = (kinds,)
    try:
        normalized = frozenset(str(kind) for kind in kinds)
    except TypeError as e:
        raise TypeError(
            "Response version declaration 'kinds' must be a category string"
            " or an iterable of category strings."
        ) from e
    unknown = normalized.difference(RESPONSE_KINDS)
    if unknown:
        raise ValueError(
            f"Unknown response kind(s) {sorted(unknown)!r}; expected one of"
            f" {RESPONSE_KINDS!r}."
        )
    return normalized


class ResponseVersionDeclaration:
    """A single versioned declaration inside a ResponseVersionContract.

    A declaration records the response structure version a blueprint mount
    is contracted to and optionally a transform callable that adapts a
    finalized Response to that structure. The kinds set selects which
    response categories the declaration converts: KIND_RESULT for ordinary
    view return values, KIND_RESPONSE for explicitly returned responses,
    and KIND_ERROR for error pages.

    The last declaration of a contract is the effective (most recent)
    declaration. Older declarations remain available for review.

    :param version: The contract version identifier, for example "v2" or
        2. It is written to the receipt headers.
    :param transform: Called with the finalized response when this
        declaration applies to the response category. It may mutate and
        return the same response or return a new response. Returning None
        keeps the original response.
    :param kinds: Response categories to transform. Defaults to all three.
    :param receipt_header: Header that receives the version receipt.
    :param receipt: When True (the default), stamp the receipt headers.
    :param description: Optional human-readable note for audits.
    """

    def __init__(
        self,
        version: t.Any,
        transform: TransformCallable | None = None,
        *,
        kinds: t.Any = RESPONSE_KINDS,
        receipt_header: str = DEFAULT_RECEIPT_HEADER,
        receipt: bool = True,
        description: str | None = None,
    ) -> None:
        if version is None:
            raise ValueError("A response version declaration requires a version.")
        self.version = version
        self.transform = transform
        self.kinds = coerce_kinds(kinds)
        self.receipt_header = receipt_header
        self.receipt = receipt
        self.description = description

    def applies_to(self, kind: str) -> bool:
        """Return whether this declaration converts responses of kind."""
        return kind in self.kinds

    def receipt_values(self) -> dict[str, str]:
        """Return the receipt headers stamped for this declaration.

        The configured header is always included, along with the canonical
        CANONICAL_RECEIPT_HEADER unless it is the same header.
        """
        value = str(self.version)
        headers = {self.receipt_header: value}
        if self.receipt_header != CANONICAL_RECEIPT_HEADER:
            headers[CANONICAL_RECEIPT_HEADER] = value
        return headers

    def apply(self, response: Response, kind: str) -> Response:
        """Apply this declaration to response if it handles kind.

        When the declaration does not apply to the category, the response is
        returned untouched and no receipt is stamped.
        """
        if not self.applies_to(kind):
            return response

        if self.transform is not None:
            updated = self.transform(response)
            if updated is not None:
                response = updated

        if self.receipt:
            for header, value in self.receipt_values().items():
                response.headers[header] = value
            try:
                response.version_receipt = str(self.version)  # type: ignore[attr-defined]
                response.response_contract_version = str(self.version)  # type: ignore[attr-defined]
            except (AttributeError, TypeError):
                pass

        return response

    def __repr__(self) -> str:
        return (
            "ResponseVersionDeclaration("
            f"version={self.version!r}, kinds={sorted(self.kinds)!r})"
        )


class ContractReview:
    """An auditable snapshot of the declarations effective for one mount."""

    def __init__(
        self,
        contract: ResponseVersionContract,
        declaration: ResponseVersionDeclaration,
        *,
        mount: str | None = None,
    ) -> None:
        self.contract = contract
        self.declaration = declaration
        self.mount = mount

    @property
    def version(self) -> t.Any:
        """The version of the effective (most recent) declaration."""
        return self.declaration.version

    @property
    def declarations(self) -> tuple[ResponseVersionDeclaration, ...]:
        """All declarations carried by the contract, oldest first."""
        return self.contract.declarations

    @property
    def effective(self) -> ResponseVersionDeclaration:
        """The effective (most recent) declaration."""
        return self.declaration

    def decision(self, kind: str) -> bool:
        """Return whether the effective declaration transforms kind."""
        return self.declaration.applies_to(kind)

    def kind_decisions(self) -> dict[str, bool]:
        """Map every response category to the effective decision."""
        return {kind: self.declaration.applies_to(kind) for kind in RESPONSE_KINDS}

    def as_dict(self) -> dict[str, t.Any]:
        """Return a JSON-friendly representation of the review."""
        return {
            "mount": self.mount,
            "version": self.version,
            "effective": repr(self.declaration),
            "decisions": self.kind_decisions(),
            "declarations": [
                {"version": d.version, "kinds": sorted(d.kinds)}
                for d in self.declarations
            ],
        }

    def __repr__(self) -> str:
        return f"ContractReview(mount={self.mount!r}, version={self.version!r})"


class ResponseVersionContract:
    """An ordered collection of declarations carried by a registration.

    Declarations are appended over time as the upstream interface changes.
    The last declaration is the most recent and therefore the effective
    one: its kinds decide whether ordinary results, explicit responses and
    error pages are transformed. Earlier declarations are retained so the
    effective state can be reviewed and audited.

    The contract is resolved per request through the application's
    per-mount registry. It is never stored on the shared blueprint
    instance, so two mounts of one blueprint keep independent receipts.
    """

    def __init__(
        self,
        *declarations: ResponseVersionDeclaration,
        name: str | None = None,
        receipt_header: str = DEFAULT_RECEIPT_HEADER,
        **latest: t.Any,
    ) -> None:
        self.name = name
        self.receipt_header = receipt_header
        self._declarations: list[ResponseVersionDeclaration] = []

        # Convenience shorthand: ResponseVersionContract("v2", transform)
        # creates a single declaration from a version and optional callable.
        if (
            declarations
            and isinstance(declarations[0], (str, int))
            and not isinstance(declarations[0], bool)
        ):
            version = declarations[0]
            transform = declarations[1] if len(declarations) > 1 else None
            if len(declarations) > 2 or (
                transform is not None and not callable(transform)
            ):
                raise TypeError(
                    "ResponseVersionContract(version, transform) accepts at most"
                    " a version and a transform callable positionally."
                )
            self.declare(version, transform, receipt_header=receipt_header)
        else:
            for declaration in declarations:
                if isinstance(declaration, Mapping):
                    self.add(ResponseVersionDeclaration(**dict(declaration)))
                else:
                    self.add(declaration)

        if "version" in latest:
            version = latest.pop("version")
            transform = latest.pop("transform", None)
            self.declare(
                version,
                transform,
                receipt_header=latest.pop("receipt_header", receipt_header),
                **latest,
            )

    def add(self, declaration: ResponseVersionDeclaration) -> ResponseVersionContract:
        """Append an existing declaration to the contract."""
        if not isinstance(declaration, ResponseVersionDeclaration):
            raise TypeError(
                "ResponseVersionContract only accepts ResponseVersionDeclaration"
                f" objects, got {type(declaration).__name__}."
            )
        self._declarations.append(declaration)
        return self

    def declare(
        self,
        version: t.Any,
        transform: TransformCallable | None = None,
        *,
        kinds: t.Any = RESPONSE_KINDS,
        receipt_header: str | None = None,
        receipt: bool = True,
        description: str | None = None,
    ) -> ResponseVersionContract:
        """Append a new declaration and return the contract (fluent API)."""
        self._declarations.append(
            ResponseVersionDeclaration(
                version=version,
                transform=transform,
                kinds=kinds,
                receipt_header=receipt_header or self.receipt_header,
                receipt=receipt,
                description=description,
            )
        )
        return self

    @property
    def declarations(self) -> tuple[ResponseVersionDeclaration, ...]:
        """All declarations, oldest first."""
        return tuple(self._declarations)

    @property
    def latest(self) -> ResponseVersionDeclaration:
        """The most recent (effective) declaration."""
        if not self._declarations:
            raise LookupError("ResponseVersionContract has no declarations.")
        return self._declarations[-1]

    #: Alias for the latest property.
    current = latest

    #: Alias for the latest property.
    effective = latest

    def applies_to(self, kind: str) -> bool:
        """Return whether the most recent declaration transforms kind."""
        return self.latest.applies_to(kind)

    def apply(self, response: Response, kind: str) -> Response:
        """Apply the most recent declaration to response for kind."""
        return self.latest.apply(response, kind)

    def review(self, *, mount: str | None = None) -> ContractReview:
        """Return an auditable review of the effective declaration."""
        return ContractReview(self, self.latest, mount=mount)

    def __len__(self) -> int:
        return len(self._declarations)

    def __iter__(self) -> t.Iterator[ResponseVersionDeclaration]:
        return iter(self._declarations)

    def __repr__(self) -> str:
        return f"ResponseVersionContract(name={self.name!r}, latest={self.latest!r})"


def coerce_contract(value: t.Any) -> ResponseVersionContract:
    """Coerce a registration option value into a contract.

    A contract is returned as-is; a single declaration is wrapped in a new
    contract; a mapping is passed to the declaration constructor.
    """
    if isinstance(value, ResponseVersionContract):
        return value
    if isinstance(value, ResponseVersionDeclaration):
        return ResponseVersionContract(value)
    if isinstance(value, Mapping):
        return ResponseVersionContract(
            ResponseVersionDeclaration(**dict(value)),
        )
    raise TypeError(
        "A blueprint response version contract must be a"
        " ResponseVersionContract or ResponseVersionDeclaration, got"
        f" {type(value).__name__}."
    )


def extract_contract(
    options: Mapping[str, t.Any],
) -> ResponseVersionContract | None:
    """Find and coerce a contract carried by register_blueprint options.

    Returns None when no contract option is present.
    """
    for key in CONTRACT_OPTION_KEYS:
        value = options.get(key)
        if value is not None:
            return coerce_contract(value)
    return None


def resolve_contract(
    app: Flask, blueprint_names: t.Sequence[str]
) -> tuple[ResponseVersionContract | None, str | None]:
    """Resolve the contract for a request's blueprint chain.

    blueprint_names is ordered deepest blueprint first (as returned by
    Request.blueprints). The first mount that carries a contract wins,
    giving a nested mount its own contract while falling back to a parent
    mount's contract.
    """
    registry = getattr(app, "response_contracts", None)
    if not registry:
        return None, None
    for name in blueprint_names:
        contract = registry.get(name)
        if contract is not None:
            return contract, name
    return None, None


def resolve_contract_for_name(
    app: Flask, name: str
) -> tuple[ResponseVersionContract | None, str | None]:
    """Resolve a contract for a blueprint name, walking dotted parents.

    For example "outer.inner" checks "outer.inner" then "outer".
    """
    registry = getattr(app, "response_contracts", None)
    if not registry:
        return None, None
    parts = name.split(".")
    for index in range(len(parts), 0, -1):
        candidate = ".".join(parts[:index])
        contract = registry.get(candidate)
        if contract is not None:
            return contract, candidate
    return None, None


def classify_response_kind(
    rv: t.Any,
    *,
    from_error_handler: bool = False,
    marked_kind: str | None = None,
) -> str:
    """Classify a finalize_request return value into a response category.

    An explicit marker set by the error-handling path takes precedence,
    then the from_error_handler flag, then structural inspection of the
    raw return value (including tuple bodies and HTTPException defaults).
    """
    if marked_kind in RESPONSE_KINDS:
        return marked_kind
    if from_error_handler:
        return KIND_ERROR

    body: t.Any = rv
    if isinstance(rv, tuple):
        body = rv[0] if rv else None

    if isinstance(body, HTTPException):
        return KIND_ERROR
    if isinstance(body, BaseResponse):
        return KIND_RESPONSE
    return KIND_RESULT


def build_review(
    contract: ResponseVersionContract, mount: str | None = None
) -> ContractReview:
    """Build a ContractReview for a contract and optional mount."""
    return contract.review(mount=mount)


# Short aliases for the public API naming variants.
VersionContract = ResponseVersionContract
ResponseContract = ResponseVersionContract
VersionDeclaration = ResponseVersionDeclaration
ResponseDeclaration = ResponseVersionDeclaration
ContractDeclaration = ResponseVersionDeclaration
