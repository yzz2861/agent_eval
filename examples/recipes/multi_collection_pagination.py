"""Namespaced cursor pagination for a claim review response."""

from __future__ import annotations

import base64
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import asdict
from dataclasses import dataclass
from dataclasses import replace
import hashlib
import hmac
import json
import os
from typing import Any, Final, Union
from wsgiref.simple_server import make_server

import falcon
import falcon.asgi

COLLECTION_NAMES: Final[tuple[str, ...]] = (
    'settlements',
    'issues',
    'references',
)
DEMO_CLAIM_ID: Final[str] = 'CLM-2026-001'
PROTOCOL_VERSION: Final[str] = 'namespaced-multi-collection-cursor/v1'
ANCHOR_VERSION: Final[str] = 'mc1'
DEFAULT_PAGE_LIMIT: Final[int] = 2
MAX_PAGE_LIMIT: Final[int] = 10
ANCHOR_SECRET: Final[bytes] = os.environ.get(
    'FALCON_RECIPE_ANCHOR_SECRET',
    'falcon-recipe-demo-anchor-secret',
).encode('utf-8')

Record = dict[str, Any]
QueryParams = Mapping[str, Union[str, list[str]]]


SETTLEMENT_RECORDS: Final[tuple[Record, ...]] = (
    {
        'id': 'SET-01',
        'status': 'draft',
        'amount': 320.0,
        'updated_at': '2026-11-01T08:00:00Z',
    },
    {
        'id': 'SET-02',
        'status': 'approved',
        'amount': 1280.5,
        'updated_at': '2026-11-02T09:15:00Z',
    },
    {
        'id': 'SET-03',
        'status': 'paid',
        'amount': 845.25,
        'updated_at': '2026-11-03T10:30:00Z',
    },
    {
        'id': 'SET-04',
        'status': 'approved',
        'amount': 2100.0,
        'updated_at': '2026-11-04T11:45:00Z',
    },
    {
        'id': 'SET-05',
        'status': 'draft',
        'amount': 560.75,
        'updated_at': '2026-11-05T12:00:00Z',
    },
    {
        'id': 'SET-06',
        'status': 'paid',
        'amount': 1750.0,
        'updated_at': '2026-11-06T13:20:00Z',
    },
    {
        'id': 'SET-07',
        'status': 'approved',
        'amount': 999.99,
        'updated_at': '2026-11-07T14:40:00Z',
    },
)

ISSUE_RECORDS: Final[tuple[Record, ...]] = (
    {
        'id': 'ISS-01',
        'severity': 'high',
        'status': 'open',
        'message': 'Policy wording does not match the repair estimate.',
        'created_at': '2026-11-01T08:10:00Z',
    },
    {
        'id': 'ISS-02',
        'severity': 'medium',
        'status': 'open',
        'message': 'Missing deductible calculation.',
        'created_at': '2026-11-01T09:20:00Z',
    },
    {
        'id': 'ISS-03',
        'severity': 'low',
        'status': 'resolved',
        'message': 'Duplicate photograph reference.',
        'created_at': '2026-11-02T10:30:00Z',
    },
    {
        'id': 'ISS-04',
        'severity': 'high',
        'status': 'in_review',
        'message': 'Estimate exceeds the coverage limit.',
        'created_at': '2026-11-02T11:40:00Z',
    },
    {
        'id': 'ISS-05',
        'severity': 'medium',
        'status': 'open',
        'message': 'Vendor invoice does not match the estimate.',
        'created_at': '2026-11-03T12:50:00Z',
    },
    {
        'id': 'ISS-06',
        'severity': 'low',
        'status': 'resolved',
        'message': 'Photograph caption is missing.',
        'created_at': '2026-11-03T14:00:00Z',
    },
    {
        'id': 'ISS-07',
        'severity': 'high',
        'status': 'open',
        'message': 'Salvage value has not been applied.',
        'created_at': '2026-11-04T15:10:00Z',
    },
    {
        'id': 'ISS-08',
        'severity': 'medium',
        'status': 'resolved',
        'message': 'Approver assignment is missing.',
        'created_at': '2026-11-04T16:20:00Z',
    },
)

REFERENCE_RECORDS: Final[tuple[Record, ...]] = (
    {
        'id': 'REF-01',
        'code': 'REF-001',
        'source': 'policy',
        'value': 'Coverage section 4.2 applies to this repair.',
        'observed_at': '2026-11-01T07:00:00Z',
    },
    {
        'id': 'REF-02',
        'code': 'REF-002',
        'source': 'policy',
        'value': 'The applicable deductible is 500 CNY.',
        'observed_at': '2026-11-01T07:05:00Z',
    },
    {
        'id': 'REF-03',
        'code': 'REF-003',
        'source': 'claim',
        'value': 'Original estimate amount is 1840.00 CNY.',
        'observed_at': '2026-11-02T08:00:00Z',
    },
    {
        'id': 'REF-04',
        'code': 'REF-004',
        'source': 'claim',
        'value': 'The claimant submitted two repair invoices.',
        'observed_at': '2026-11-02T08:15:00Z',
    },
    {
        'id': 'REF-05',
        'code': 'REF-005',
        'source': 'external',
        'value': 'Repair shop rate card, revision 2026-11.',
        'observed_at': '2026-11-03T09:00:00Z',
    },
    {
        'id': 'REF-06',
        'code': 'REF-006',
        'source': 'external',
        'value': 'Parts catalog revision 12 contains the matching parts.',
        'observed_at': '2026-11-03T09:30:00Z',
    },
)


@dataclass(frozen=True)
class FilterField:
    """Describe one supported filter and its record key."""

    record_key: str
    allowed_values: frozenset[str] | None = None


@dataclass(frozen=True)
class CollectionSpec:
    """Describe the stable ordering and filtering rules for one collection."""

    name: str
    records: tuple[Record, ...]
    default_sort: str
    sort_fields: Mapping[str, str]
    filter_fields: Mapping[str, FilterField]
    default_limit: int = DEFAULT_PAGE_LIMIT
    max_limit: int = MAX_PAGE_LIMIT


COLLECTION_SPECS: Final[Mapping[str, CollectionSpec]] = {
    'settlements': CollectionSpec(
        name='settlements',
        records=SETTLEMENT_RECORDS,
        default_sort='-updated_at',
        sort_fields={
            'id': 'id',
            'updated_at': 'updated_at',
            'amount': 'amount',
        },
        filter_fields={
            'status': FilterField(
                'status',
                frozenset({'draft', 'approved', 'paid'}),
            ),
        },
    ),
    'issues': CollectionSpec(
        name='issues',
        records=ISSUE_RECORDS,
        default_sort='id',
        sort_fields={
            'id': 'id',
            'created_at': 'created_at',
        },
        filter_fields={
            'status': FilterField(
                'status',
                frozenset({'open', 'in_review', 'resolved'}),
            ),
            'severity': FilterField(
                'severity',
                frozenset({'low', 'medium', 'high'}),
            ),
        },
    ),
    'references': CollectionSpec(
        name='references',
        records=REFERENCE_RECORDS,
        default_sort='code',
        sort_fields={
            'code': 'code',
            'observed_at': 'observed_at',
        },
        filter_fields={
            'source': FilterField(
                'source',
                frozenset({'policy', 'claim', 'external'}),
            ),
        },
    ),
}


class CollectionParamError(Exception):
    """Represent an invalid parameter scoped to one collection."""

    def __init__(
        self,
        code: str,
        message: str,
        param: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.param = param
        self.details: dict[str, Any] = dict(details or {})

    def to_dict(self) -> dict[str, Any]:
        """Return the error as a JSON-serializable response object."""
        return {
            'code': self.code,
            'message': str(self),
            'param': self.param,
            'details': self.details,
        }


class AnchorError(ValueError):
    """Indicate that a page anchor is malformed or failed verification."""


@dataclass(frozen=True)
class AnchorPayload:
    """Store the collection context and offset encoded in a page anchor."""

    collection: str
    sort: str
    direction: str
    filter: str
    offset: int


@dataclass(frozen=True)
class SortContext:
    """Represent a validated sort expression."""

    public_field: str
    record_key: str
    direction: str
    canonical: str


@dataclass(frozen=True)
class FilterContext:
    """Represent validated filter clauses and their canonical summary."""

    clauses: tuple[tuple[str, str], ...]
    summary: str


@dataclass(frozen=True)
class CollectionRequest:
    """Represent the validated pagination request for one collection."""

    spec: CollectionSpec
    sort: SortContext
    filters: FilterContext
    limit: int
    offset: int


def _encode_base64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode('ascii').rstrip('=')


def _decode_base64(value: str) -> bytes:
    padding = '=' * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


class PageAnchorCodec:
    """Create and verify signed anchors bound to collection query context."""

    def __init__(self, secret: bytes = ANCHOR_SECRET) -> None:
        self._secret = secret

    def encode(self, payload: AnchorPayload) -> str:
        """Encode and sign a page-anchor payload."""
        body = json.dumps(
            asdict(payload),
            sort_keys=True,
            separators=(',', ':'),
        ).encode('utf-8')
        encoded_body = _encode_base64(body)
        signature = hmac.new(
            self._secret,
            encoded_body.encode('ascii'),
            hashlib.sha256,
        ).digest()
        return '.'.join((ANCHOR_VERSION, encoded_body, _encode_base64(signature)))

    def decode(self, anchor: str) -> AnchorPayload:
        """Verify and decode a page anchor."""
        try:
            version, encoded_body, encoded_signature = anchor.split('.')
            if version != ANCHOR_VERSION:
                raise AnchorError('Unsupported page-anchor version.')

            expected_signature = hmac.new(
                self._secret,
                encoded_body.encode('ascii'),
                hashlib.sha256,
            ).digest()
            provided_signature = _decode_base64(encoded_signature)
            if not hmac.compare_digest(expected_signature, provided_signature):
                raise AnchorError('Page-anchor signature does not match.')

            payload_data = json.loads(_decode_base64(encoded_body).decode('utf-8'))
            payload = AnchorPayload(**payload_data)
        except AnchorError:
            raise
        except (ValueError, TypeError) as ex:
            raise AnchorError('Malformed page anchor.') from ex

        if not self._is_valid_payload(payload):
            raise AnchorError('Page-anchor payload is invalid.')
        return payload

    @staticmethod
    def _is_valid_payload(payload: AnchorPayload) -> bool:
        return (
            isinstance(payload.collection, str)
            and bool(payload.collection)
            and isinstance(payload.sort, str)
            and isinstance(payload.direction, str)
            and isinstance(payload.filter, str)
            and isinstance(payload.offset, int)
            and not isinstance(payload.offset, bool)
            and payload.offset >= 0
        )


def _param_value(params: QueryParams, key: str) -> str | None:
    value = params.get(key)
    if isinstance(value, list):
        return value[-1] if value else None
    return value


def _parse_sort(
    collection_name: str,
    raw_sort: str | None,
    spec: CollectionSpec,
) -> SortContext:
    requested = raw_sort.strip() if raw_sort else spec.default_sort
    if requested.startswith('-'):
        public_field = requested[1:]
        direction = 'desc'
    else:
        public_field = requested
        direction = 'asc'

    record_key = spec.sort_fields.get(public_field)
    if not public_field or record_key is None:
        raise CollectionParamError(
            code='invalid_sort',
            message=(
                f'Unsupported sort field {public_field!r} for {collection_name!r}.'
            ),
            param=f'{collection_name}[sort]',
            details={
                'received': requested,
                'allowed': sorted(spec.sort_fields),
            },
        )

    canonical = f'-{public_field}' if direction == 'desc' else public_field
    return SortContext(public_field, record_key, direction, canonical)


def _parse_filters(
    collection_name: str,
    raw_filter: str | None,
    spec: CollectionSpec,
) -> FilterContext:
    if raw_filter is None or not raw_filter.strip():
        return FilterContext((), '')

    clauses: list[tuple[str, str]] = []
    seen_fields: set[str] = set()
    for clause in raw_filter.split(';'):
        clause = clause.strip()
        field, separator, value = clause.partition('=')
        field = field.strip()
        value = value.strip()
        field_spec = spec.filter_fields.get(field)

        if not separator or not field or not value or field_spec is None:
            raise CollectionParamError(
                code='invalid_filter',
                message=f'Invalid filter expression for {collection_name!r}.',
                param=f'{collection_name}[filter]',
                details={
                    'received': raw_filter,
                    'allowed_fields': sorted(spec.filter_fields),
                },
            )
        if field in seen_fields:
            raise CollectionParamError(
                code='invalid_filter',
                message=f'Duplicate filter field {field!r}.',
                param=f'{collection_name}[filter]',
                details={'received': raw_filter},
            )
        seen_fields.add(field)

        allowed_values = field_spec.allowed_values
        if allowed_values is not None and value not in allowed_values:
            raise CollectionParamError(
                code='invalid_filter',
                message=f'Invalid {field!r} filter value for {collection_name!r}.',
                param=f'{collection_name}[filter]',
                details={
                    'field': field,
                    'received': value,
                    'allowed_values': sorted(allowed_values),
                },
            )
        clauses.append((field, value))

    canonical_clauses = tuple(sorted(clauses))
    summary = ';'.join(f'{field}={value}' for field, value in canonical_clauses)
    return FilterContext(canonical_clauses, summary)


def _parse_limit(
    collection_name: str,
    raw_limit: str | None,
    spec: CollectionSpec,
) -> int:
    if raw_limit is None:
        return spec.default_limit
    try:
        limit = int(raw_limit)
    except ValueError as ex:
        raise CollectionParamError(
            code='invalid_limit',
            message='Page limit must be an integer.',
            param=f'{collection_name}[limit]',
            details={'received': raw_limit},
        ) from ex

    if not 1 <= limit <= spec.max_limit:
        raise CollectionParamError(
            code='invalid_limit',
            message=(
                f'Page limit must be between 1 and {spec.max_limit} '
                f'for {collection_name!r}.'
            ),
            param=f'{collection_name}[limit]',
            details={'received': limit, 'maximum': spec.max_limit},
        )
    return limit


def _parse_collection_request(
    collection_name: str,
    params: QueryParams,
    specs: Mapping[str, CollectionSpec],
    codec: PageAnchorCodec,
) -> CollectionRequest:
    spec = specs[collection_name]
    sort = _parse_sort(
        collection_name,
        _param_value(params, f'{collection_name}[sort]'),
        spec,
    )
    filters = _parse_filters(
        collection_name,
        _param_value(params, f'{collection_name}[filter]'),
        spec,
    )
    limit = _parse_limit(
        collection_name,
        _param_value(params, f'{collection_name}[limit]'),
        spec,
    )

    offset = 0
    raw_anchor = _param_value(params, f'{collection_name}[cursor]')
    if raw_anchor is not None:
        try:
            payload = codec.decode(raw_anchor)
        except AnchorError as ex:
            raise CollectionParamError(
                code='invalid_anchor',
                message=str(ex),
                param=f'{collection_name}[cursor]',
            ) from ex

        if payload.collection != collection_name:
            raise CollectionParamError(
                code='anchor_collection_mismatch',
                message=('The page anchor belongs to a different collection.'),
                param=f'{collection_name}[cursor]',
                details={
                    'expected': collection_name,
                    'received': payload.collection,
                },
            )

        if (
            payload.sort != sort.canonical
            or payload.direction != sort.direction
            or payload.filter != filters.summary
        ):
            raise CollectionParamError(
                code='anchor_context_mismatch',
                message=(
                    'The page anchor was created for a different sort or '
                    'filter summary.'
                ),
                param=f'{collection_name}[cursor]',
                details={
                    'anchor': {
                        'sort': payload.sort,
                        'direction': payload.direction,
                        'filter': payload.filter,
                    },
                    'request': {
                        'sort': sort.canonical,
                        'direction': sort.direction,
                        'filter': filters.summary,
                    },
                },
            )
        offset = payload.offset

    return CollectionRequest(spec, sort, filters, limit, offset)


def _ordered_records(request: CollectionRequest) -> list[Record]:
    records = list(request.spec.records)
    for field, value in request.filters.clauses:
        field_spec = request.spec.filter_fields[field]
        records = [
            record for record in records if str(record[field_spec.record_key]) == value
        ]

    records.sort(key=lambda record: record['id'])
    records.sort(
        key=lambda record: record[request.sort.record_key],
        reverse=request.sort.direction == 'desc',
    )
    return records


def _build_pagination(
    request: CollectionRequest,
    ordered_records: Sequence[Record],
    page_items: Sequence[Record],
    codec: PageAnchorCodec,
) -> dict[str, Any]:
    total = len(ordered_records)
    end_offset = request.offset + request.limit
    has_more = end_offset < total
    current_payload = AnchorPayload(
        collection=request.spec.name,
        sort=request.sort.canonical,
        direction=request.sort.direction,
        filter=request.filters.summary,
        offset=request.offset,
    )
    next_payload = replace(current_payload, offset=end_offset) if has_more else None
    return {
        'collection': request.spec.name,
        'sort': request.sort.canonical,
        'filter': request.filters.summary or None,
        'limit': request.limit,
        'anchor': codec.encode(current_payload),
        'next_anchor': codec.encode(next_payload) if next_payload else None,
        'has_more': has_more,
        'returned': len(page_items),
        'total': total,
    }


def _error_pagination(
    collection_name: str,
    params: QueryParams,
    spec: CollectionSpec,
) -> dict[str, Any]:
    raw_limit = _param_value(params, f'{collection_name}[limit]')
    try:
        limit = int(raw_limit) if raw_limit is not None else spec.default_limit
    except ValueError:
        limit = None

    raw_sort = _param_value(params, f'{collection_name}[sort]')
    raw_filter = _param_value(params, f'{collection_name}[filter]')
    return {
        'collection': collection_name,
        'sort': raw_sort.strip() if raw_sort else spec.default_sort,
        'filter': raw_filter or None,
        'limit': limit,
        'anchor': None,
        'next_anchor': None,
        'has_more': False,
        'returned': 0,
        'total': None,
    }


def build_collection_result(
    collection_name: str,
    params: QueryParams,
    specs: Mapping[str, CollectionSpec] = COLLECTION_SPECS,
    codec: PageAnchorCodec | None = None,
) -> dict[str, Any]:
    """Build one collection's items, bound pagination metadata, or error."""
    active_codec = codec or PageAnchorCodec()
    try:
        request = _parse_collection_request(
            collection_name,
            params,
            specs,
            active_codec,
        )
        ordered_records = _ordered_records(request)
        end_offset = request.offset + request.limit
        page_items = ordered_records[request.offset : end_offset]
        pagination = _build_pagination(
            request,
            ordered_records,
            page_items,
            active_codec,
        )
        return {
            'status': 'ok',
            'items': page_items,
            'pagination': pagination,
            'error': None,
        }
    except CollectionParamError as error:
        return {
            'status': 'error',
            'items': [],
            'pagination': _error_pagination(
                collection_name,
                params,
                specs[collection_name],
            ),
            'error': error.to_dict(),
        }


def build_claim_review(
    claim_id: str,
    params: QueryParams,
    codec: PageAnchorCodec | None = None,
) -> dict[str, Any]:
    """Build the aggregate response for all three independently paged lists."""
    if claim_id != DEMO_CLAIM_ID:
        raise falcon.HTTPNotFound(
            title='Claim review not found',
            description=(f'No multi-collection review is available for {claim_id!r}.'),
        )

    active_codec = codec or PageAnchorCodec()
    collections = {
        collection_name: build_collection_result(
            collection_name,
            params,
            COLLECTION_SPECS,
            active_codec,
        )
        for collection_name in COLLECTION_NAMES
    }
    errors = [
        collections[collection_name]['error']
        for collection_name in COLLECTION_NAMES
        if collections[collection_name]['error'] is not None
    ]
    return {
        'claim_id': claim_id,
        'protocol': PROTOCOL_VERSION,
        'collections': collections,
        'errors': errors,
    }


class ClaimReviewResource:
    """Serve the aggregate claim review over the WSGI flavor."""

    def on_get(
        self,
        req: falcon.Request,
        resp: falcon.Response,
        claim_id: str,
    ) -> None:
        """Return all three collections with independent pagination state."""
        review = build_claim_review(claim_id, req.params)
        resp.media = review
        resp.status = falcon.HTTP_207 if review['errors'] else falcon.HTTP_200


class ASGIClaimReviewResource:
    """Serve the same aggregate review over the ASGI flavor."""

    async def on_get(
        self,
        req: falcon.asgi.Request,
        resp: falcon.asgi.Response,
        claim_id: str,
    ) -> None:
        """Return all three collections with independent pagination state."""
        review = build_claim_review(claim_id, req.params)
        resp.media = review
        resp.status = falcon.HTTP_207 if review['errors'] else falcon.HTTP_200


application = falcon.App()
application.add_route(
    '/claims/{claim_id}/review',
    ClaimReviewResource(),
)

asgi_application = falcon.asgi.App()
asgi_application.add_route(
    '/claims/{claim_id}/review',
    ASGIClaimReviewResource(),
)


def main() -> None:
    """Run the WSGI recipe server for manual exploration."""
    with make_server('127.0.0.1', 8000, application) as server:
        print(
            'Multi-collection pagination recipe: '
            f'http://127.0.0.1:8000/claims/{DEMO_CLAIM_ID}/review'
        )
        server.serve_forever()


if __name__ == '__main__':
    main()
