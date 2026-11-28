# coding: utf-8
"""
Offline retention planning for archived certificate validation results.

The planner does not perform any network access and does not re-verify
signatures. It assumes the supplied paths were validated at their respective
``moment`` values, and answers a narrower archival question:

    Given the evidence that is available offline, how long can each archived
    result still be re-validated, and what happens if one piece of evidence is
    not retained?

Evidence is content-addressed and stored once. Each case keeps its own proof
route, so two cases may share the same CRL or OCSP response without sharing a
deadline.
"""
from __future__ import unicode_literals, division, absolute_import, print_function

import binascii
import hashlib
from datetime import datetime

from asn1crypto import crl, ocsp, pem, x509
from asn1crypto.util import timezone

from ._errors import pretty_message
from ._types import byte_cls, str_cls, type_name
from .errors import RetentionError, RetentionProofError
from .path import ValidationPath


__all__ = [
    'REVALIDATABLE',
    'INCOMPLETE',
    'MISSING_NO_EVIDENCE',
    'MISSING_NOT_COVERING',
    'MISSING_REVOKED',
    'MISSING_CERTIFICATE_NOT_VALID',
    'RetentionPlanner',
    'RetentionPlan',
    'RetentionSelection',
    'RetentionMaterial',
    'RetentionRoute',
    'RetentionCaseResult',
    'RetentionLoss',
    'plan_retention',
    'build_retention_plan',
]


REVALIDATABLE = 'revalidatable'
INCOMPLETE = 'incomplete'

MISSING_NO_EVIDENCE = 'no_evidence'
MISSING_NOT_COVERING = 'not_covering'
MISSING_REVOKED = 'revoked'
MISSING_CERTIFICATE_NOT_VALID = 'certificate_not_valid'


_MIN_DT = datetime.min.replace(tzinfo=timezone.utc)
_REVOCATION_MODES = set(['soft-fail', 'hard-fail', 'require'])


def _as_utc(value):
    """
    Normalizes a datetime to an aware UTC value. Naive values are treated as
    UTC, matching the way X.509 times are represented by asn1crypto.
    """

    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _now():
    return datetime.now(timezone.utc)


def _format_datetime(value):
    if value is None:
        return None
    return _as_utc(value).strftime('%Y-%m-%dT%H:%M:%SZ')


def _total_seconds(delta):
    # timedelta.total_seconds() is not available on Python 2.6
    return delta.days * 86400 + delta.seconds + delta.microseconds / 1000000.0


def _window_contains(start, end, moment):
    if start is not None and moment < start:
        return False
    if end is not None and moment > end:
        return False
    return True


def _min_end(values):
    bounded = [value for value in values if value is not None]
    if not bounded:
        return None
    return min(bounded)


def _max_start(values):
    bounded = [value for value in values if value is not None]
    if not bounded:
        return None
    return max(bounded)


def _earliest(values):
    bounded = [value for value in values if value is not None]
    if not bounded:
        return None
    return min(bounded)


def _end_at_least(end, candidate):
    if candidate is None:
        return True
    if end is None:
        return True
    return end >= candidate


def _sha256_key(obj):
    return 'sha256:' + hashlib.sha256(obj.dump()).hexdigest()


def _normalize_whitelist(values):
    output = set()
    if values is None:
        return output
    for value in values:
        if isinstance(value, byte_cls) and len(value) == 20:
            output.add(value)
            continue
        if isinstance(value, byte_cls):
            try:
                value = value.decode('ascii')
            except UnicodeDecodeError:
                output.add(value)
                continue
        if not isinstance(value, str_cls):
            raise TypeError(pretty_message(
                '''
                whitelisted_certs must contain only byte strings or unicode
                strings, not %s
                ''',
                type_name(value)
            ))
        value = value.replace(' ', '').replace(':', '').replace('-', '')
        try:
            output.add(binascii.unhexlify(value.encode('ascii')))
        except (TypeError, binascii.Error):
            raise ValueError(pretty_message(
                '''
                whitelisted_certs must contain SHA-1 fingerprints encoded as
                hex strings, not %s
                ''',
                repr(value)
            ))
    return output


def _listify(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _load_pem_or_der(value, loader, type_label):
    if isinstance(value, byte_cls):
        if pem.detect(value):
            output = []
            for _, _, der_bytes in pem.unarmor(value, multiple=True):
                output.append(loader(der_bytes))
            return output
        return [loader(value)]
    raise TypeError(pretty_message(
        '''
        %s must be a byte string or an object, not %s
        ''',
        type_label,
        type_name(value)
    ))


def _coerce_certificates(value):
    if isinstance(value, x509.Certificate):
        return [value]
    return _load_pem_or_der(value, x509.Certificate.load, 'certificate')


def _coerce_crls(value):
    if isinstance(value, crl.CertificateList):
        return [value]
    return _load_pem_or_der(value, crl.CertificateList.load, 'CRL')


def _coerce_ocsps(value):
    if isinstance(value, ocsp.OCSPResponse):
        return [value]
    return _load_pem_or_der(value, ocsp.OCSPResponse.load, 'OCSP response')


def _coerce_path(value):
    if isinstance(value, ValidationPath):
        return list(value)
    if isinstance(value, (x509.Certificate, byte_cls)):
        return _coerce_certificates(value)
    if isinstance(value, (list, tuple)):
        output = []
        for item in value:
            output.extend(_coerce_certificates(item))
        return output
    raise TypeError(pretty_message(
        '''
        path must be a certvalidator.path.ValidationPath object, a certificate,
        a byte string, or a list/tuple of certificates, not %s
        ''',
        type_name(value)
    ))


class RetentionMaterial(object):
    """
    A single piece of evidence, stored once and referenced by content hash.

    :ivar key:
        A unicode string of the form ``sha256:<hex digest>``

    :ivar kind:
        ``certificate``, ``crl`` or ``ocsp``

    :ivar value:
        The original asn1crypto object

    :ivar not_before:
        None or a datetime of the start of the evidence validity window

    :ivar not_after:
        None or a datetime of the end of the evidence validity window. None
        means the evidence is not time-bounded for the purpose of retention.
    """

    def __init__(self, key, kind, value, not_before, not_after, label):
        self.key = key
        self.kind = kind
        self.value = value
        self.not_before = _as_utc(not_before)
        self.not_after = _as_utc(not_after)
        self.label = label
        self.size = len(value.dump())

    @property
    def start(self):
        return self.not_before

    @property
    def end(self):
        return self.not_after

    def to_dict(self):
        return {
            'key': self.key,
            'kind': self.kind,
            'label': self.label,
            'not_before': _format_datetime(self.not_before),
            'not_after': _format_datetime(self.not_after),
            'size': self.size,
        }


class _Option(object):
    """
    One way to prove one certificate at a validation moment.
    """

    def __init__(self, keys, start, end, unbounded=(), starts=None, limits=None):
        self.keys = tuple(keys)
        self.start = _as_utc(start)
        self.end = _as_utc(end)
        self.unbounded = frozenset(unbounded)
        self.starts = dict(starts or {})
        self.limits = dict(limits or {})


def _option_sort_key(option):
    return (
        0 if option.end is None else 1,
        option.end if option.end is not None else _MIN_DT,
        option.keys,
    )


def _dedupe_options(options):
    by_keys = {}
    for option in options:
        existing = by_keys.get(option.keys)
        if existing is None:
            by_keys[option.keys] = option
            continue
        start = _earliest([existing.start, option.start])
        if existing.end is None or option.end is None:
            end = None
        else:
            end = max(existing.end, option.end)
        unbounded = set(existing.unbounded)
        unbounded.update(option.unbounded)
        starts = {}
        limits = {}
        for key in set(existing.starts) | set(option.starts):
            if key not in option.starts:
                starts[key] = existing.starts[key]
            elif key not in existing.starts:
                starts[key] = option.starts[key]
            else:
                left = existing.starts[key]
                right = option.starts[key]
                starts[key] = None if left is None or right is None else min(left, right)

            if key not in option.limits:
                limits[key] = existing.limits[key]
            elif key not in existing.limits:
                limits[key] = option.limits[key]
            else:
                left = existing.limits[key]
                right = option.limits[key]
                limits[key] = None if left is None or right is None else max(left, right)
        by_keys[option.keys] = _Option(
            option.keys,
            start,
            end,
            unbounded,
            starts,
            limits
        )
    output = list(by_keys.values())
    output.sort(key=_option_sort_key)
    return output


def _best_combination(option_lists, moment):
    """
    Finds the combination of per-certificate options with the latest minimum
    end time. Since choices are independent per certificate, this can be
    computed without enumerating the full Cartesian product.

    :return:
        A 2-element tuple of (list of _Option or None, deadline or None)
    """

    if not option_lists:
        return [], None

    for options in option_lists:
        if not options:
            return None, None

    candidates = set()
    for options in option_lists:
        for option in options:
            candidates.add(option.end)

    ordered = sorted([candidate for candidate in candidates if candidate is not None], reverse=True)

    for candidate in ordered:
        chosen = []
        possible = True
        for options in option_lists:
            viable = []
            for option in options:
                if not _window_contains(option.start, option.end, moment):
                    continue
                if _end_at_least(option.end, candidate):
                    viable.append(option)
            if not viable:
                possible = False
                break
            viable.sort(key=_option_sort_key)
            chosen.append(viable[0])
        if possible:
            return chosen, candidate

    # All material windows are unbounded
    chosen = []
    for options in option_lists:
        viable = [
            option for option in options
            if option.end is None and _window_contains(option.start, option.end, moment)
        ]
        if not viable:
            return None, None
        viable.sort(key=_option_sort_key)
        chosen.append(viable[0])
    return chosen, None


def _product_count(option_lists, cap):
    total = 1
    for options in option_lists:
        total *= len(options)
        if total > cap:
            return cap + 1
    return total


def _enumerate_combinations(option_lists, cap):
    """
    Enumerates complete combinations up to a cap. Returns (combinations,
    truncated). The best combination is computed separately, so truncation
    never changes the reported deadline.
    """

    combinations = []

    def _walk(index, current):
        if len(combinations) >= cap:
            return
        if index == len(option_lists):
            combinations.append(list(current))
            return
        for option in option_lists[index]:
            current.append(option)
            _walk(index + 1, current)
            current.pop()
            if len(combinations) >= cap:
                return

    _walk(0, [])
    truncated = len(combinations) >= cap and _product_count(option_lists, cap) > cap
    return combinations, truncated


class RetentionRoute(object):
    """
    One complete re-verification route for a case.

    The deadline is the earliest end time of any certificate or revocation
    material on the route. A deadline of None means the route is unbounded.
    """

    def __init__(self, case_id, moment, material_keys, limits, start, deadline,
                 unbounded_keys=(), starts=None):
        self.case_id = case_id
        self.moment = _as_utc(moment)
        self.material_keys = tuple(sorted(material_keys))
        self.limits = dict(limits)
        self.starts = dict(starts or {})
        self.start = _as_utc(start)
        self.deadline = _as_utc(deadline)
        self.unbounded_keys = tuple(sorted(unbounded_keys))

    @property
    def retention_seconds(self):
        if self.deadline is None:
            return None
        return _total_seconds(self.deadline - self.moment)

    def covers(self, moment):
        return _window_contains(self.start, self.deadline, _as_utc(moment))

    def to_dict(self):
        return {
            'case_id': self.case_id,
            'moment': _format_datetime(self.moment),
            'start': _format_datetime(self.start),
            'deadline': _format_datetime(self.deadline),
            'retention_seconds': self.retention_seconds,
            'material_keys': list(self.material_keys),
            'unbounded_keys': list(self.unbounded_keys),
            'starts': dict((key, _format_datetime(value)) for key, value in sorted(self.starts.items())),
            'limits': dict((key, _format_datetime(value)) for key, value in sorted(self.limits.items())),
        }


class RetentionCaseResult(object):
    """
    The retention result for one archived validation case.
    """

    def __init__(self, case_id, moment, status, routes, missing, reason,
                 option_lists=None, routes_truncated=False):
        self.case_id = case_id
        self.moment = _as_utc(moment)
        self.status = status
        self.routes = list(routes)
        self.missing = list(missing)
        self.reason = reason
        self.routes_truncated = routes_truncated
        self._option_lists = option_lists or []
        self.best_route = self.routes[0] if self.routes else None

    @property
    def is_revalidatable(self):
        return self.status == REVALIDATABLE

    @property
    def is_missing(self):
        return self.status == INCOMPLETE

    @property
    def deadline(self):
        if self.best_route is None:
            return None
        return self.best_route.deadline

    @property
    def retention_seconds(self):
        if self.best_route is None:
            return None
        return self.best_route.retention_seconds

    @property
    def material_keys(self):
        keys = set()
        for route in self.routes:
            keys.update(route.material_keys)
        return tuple(sorted(keys))

    def can_reverify_at(self, moment):
        if not self.is_revalidatable:
            return False
        moment = _as_utc(moment)
        return any(route.covers(moment) for route in self.routes)

    def to_dict(self):
        return {
            'case_id': self.case_id,
            'status': self.status,
            'moment': _format_datetime(self.moment),
            'deadline': _format_datetime(self.deadline),
            'retention_seconds': self.retention_seconds,
            'reason': self.reason,
            'route': self.best_route.to_dict() if self.best_route is not None else None,
            'routes': [route.to_dict() for route in self.routes],
            'routes_truncated': self.routes_truncated,
            'missing': list(self.missing),
        }


class RetentionLoss(object):
    """
    The effect of not retaining one material.

    :ivar unverifiable_case_ids:
        Cases that no longer have any re-verification route

    :ivar degraded:
        A dict of case id to the new deadline for cases that remain
        re-verifiable but lose retention time

    :ivar unaffected_case_ids:
        Cases that still have a route and the same deadline
    """

    def __init__(self, material_key, unverifiable_case_ids, degraded, unaffected_case_ids):
        self.material_key = material_key
        self.unverifiable_case_ids = tuple(sorted(unverifiable_case_ids))
        self.degraded = dict(degraded)
        self.unaffected_case_ids = tuple(sorted(unaffected_case_ids))

    @property
    def has_impact(self):
        return bool(self.unverifiable_case_ids or self.degraded)

    def to_dict(self):
        return {
            'material_key': self.material_key,
            'unverifiable_case_ids': list(self.unverifiable_case_ids),
            'degraded': dict(
                (case_id, _format_datetime(deadline))
                for case_id, deadline in sorted(self.degraded.items())
            ),
            'unaffected_case_ids': list(self.unaffected_case_ids),
        }


class RetentionPlan(object):
    """
    A deduplicated set of materials plus per-case retention proofs.
    """

    def __init__(self, materials, cases, unbounded_keys=None):
        self.materials = materials
        self.cases = cases
        self.unbounded_keys = set(unbounded_keys or [])
        self._loss_cache = {}

    @property
    def case_ids(self):
        return tuple(sorted(self.cases.keys()))

    @property
    def revalidatable_cases(self):
        return tuple(case_id for case_id in self.case_ids if self.cases[case_id].is_revalidatable)

    @property
    def missing_cases(self):
        return tuple(case_id for case_id in self.case_ids if self.cases[case_id].is_missing)

    @property
    def deadlines(self):
        return dict((case_id, self.cases[case_id].deadline) for case_id in self.case_ids)

    @property
    def used_by(self):
        output = {}
        for case_id in self.case_ids:
            case = self.cases[case_id]
            for route in case.routes:
                for key in route.material_keys:
                    output.setdefault(key, set()).add(case_id)
        return dict((key, tuple(sorted(ids))) for key, ids in output.items())

    @property
    def shared_materials(self):
        return dict(
            (key, ids) for key, ids in self.used_by.items()
            if len(ids) > 1
        )

    @property
    def total_size(self):
        return sum(material.size for material in self.materials.values())

    @property
    def naive_size(self):
        total = 0
        for case in self.cases.values():
            if case.best_route is None:
                continue
            for key in case.best_route.material_keys:
                total += self.materials[key].size
        return total

    @property
    def saved_bytes(self):
        return max(0, self.naive_size - self.total_size)

    def case(self, case_id):
        if case_id not in self.cases:
            raise KeyError(case_id)
        return self.cases[case_id]

    def material(self, key):
        if key not in self.materials:
            raise KeyError(key)
        return self.materials[key]

    def retention_deadline(self, case_id):
        return self.case(case_id).deadline

    def can_reverify(self, case_id, moment):
        return self.case(case_id).can_reverify_at(moment)

    def proof(self, case_id):
        case = self.case(case_id)
        best = case.best_route
        return {
            'case_id': case.case_id,
            'status': case.status,
            'moment': _format_datetime(case.moment),
            'deadline': _format_datetime(case.deadline),
            'retention_seconds': case.retention_seconds,
            'reason': case.reason,
            'route': best.to_dict() if best is not None else None,
            'alternatives': [route.to_dict() for route in case.routes],
            'single_points_of_failure': list(self.single_points_of_failure(case_id)),
            'missing': list(case.missing),
        }

    def assert_provable(self, case_id):
        """
        Recomputes a case's best-route deadline from the material registry.

        This makes the per-case deadline independent of deduplication: even if
        two cases share a material, each proof can be checked on its own.
        """

        case = self.case(case_id)
        if not case.is_revalidatable or case.best_route is None:
            raise RetentionProofError(pretty_message(
                '''
                Case %s is not re-validatable offline, so it has no provable
                deadline
                ''',
                case_id
            ))

        route = case.best_route
        material_values = []
        for key in route.material_keys:
            if key not in self.materials:
                raise RetentionProofError(pretty_message(
                    '''
                    Case %s references material %s that is not registered in
                    the plan
                    ''',
                    case_id,
                    key
                ))
            material_values.append(self.materials[key])

        start = _max_start(route.starts.values())
        deadline = _min_end(route.limits.values())
        if set(route.starts) != set(route.material_keys) or \
                set(route.limits) != set(route.material_keys):
            raise RetentionProofError(pretty_message(
                '''
                Case %s has a route whose per-material windows do not cover
                every material key
                ''',
                case_id
            ))
        if start != route.start or deadline != route.deadline:
            raise RetentionProofError(pretty_message(
                '''
                Case %s has an inconsistent retention proof: route records
                start %s and deadline %s, but the registered materials imply
                start %s and deadline %s
                ''',
                case_id,
                repr(route.start),
                repr(route.deadline),
                repr(start),
                repr(deadline)
            ))

        for material in material_values:
            material_start = route.starts[material.key]
            material_end = route.limits[material.key]
            if material_start is not None and material.not_before is not None \
                    and material_start < material.not_before:
                raise RetentionProofError(pretty_message(
                    '''
                    Case %s uses material %s before the material is valid
                    ''',
                    case_id,
                    material.key
                ))
            if material_end is not None and material.not_after is not None \
                    and material_end > material.not_after:
                raise RetentionProofError(pretty_message(
                    '''
                    Case %s uses material %s after the material expires
                    ''',
                    case_id,
                    material.key
                ))

        if not _window_contains(start, deadline, case.moment):
            raise RetentionProofError(pretty_message(
                '''
                Case %s cannot be proven at %s by a route covering %s through
                %s
                ''',
                case_id,
                repr(case.moment),
                repr(start),
                repr(deadline)
            ))

        return True

    def single_points_of_failure(self, case_id, kinds=None):
        """
        Returns material keys that, if lost, leave the case with no route.
        """

        case = self.case(case_id)
        if not case.is_revalidatable:
            return tuple()
        keys = set()
        for options in case._option_lists:
            for option in options:
                keys.update(option.keys)
        output = []
        for key in sorted(keys):
            if kinds is not None and self.materials[key].kind not in kinds:
                continue
            loss = self.loss_impact(key)
            if case_id in loss.unverifiable_case_ids:
                output.append(key)
        return tuple(output)

    def loss_impact(self, material_key):
        """
        Computes which cases become unverifiable, or lose deadline, if the
        specified material is not retained.
        """

        if material_key in self._loss_cache:
            return self._loss_cache[material_key]

        unverifiable = []
        degraded = {}
        unaffected = []

        for case_id in self.case_ids:
            case = self.cases[case_id]
            if not case.is_revalidatable:
                continue

            references = False
            for options in case._option_lists:
                for option in options:
                    if material_key in option.keys:
                        references = True
                        break
                if references:
                    break
            if not references:
                unaffected.append(case_id)
                continue

            remaining_lists = []
            possible = True
            for options in case._option_lists:
                remaining = [option for option in options if material_key not in option.keys]
                if not remaining:
                    possible = False
                    break
                remaining_lists.append(remaining)

            if not possible:
                unverifiable.append(case_id)
                continue

            chosen, deadline = _best_combination(remaining_lists, case.moment)
            if chosen is None:
                unverifiable.append(case_id)
                continue

            if deadline != case.deadline:
                degraded[case_id] = deadline
            else:
                unaffected.append(case_id)

        loss = RetentionLoss(material_key, unverifiable, degraded, unaffected)
        self._loss_cache[material_key] = loss
        return loss

    def loss_impacts(self, kinds=None):
        output = {}
        for key in sorted(self.materials):
            if kinds is not None and self.materials[key].kind not in kinds:
                continue
            loss = self.loss_impact(key)
            if loss.has_impact:
                output[key] = loss
        return output

    def select(self, case_ids=None):
        """
        Chooses the best route for each requested case and returns the unique
        set of materials needed to retain all of those proofs together.
        """

        if case_ids is None:
            selected_ids = list(self.revalidatable_cases)
        else:
            if isinstance(case_ids, str_cls):
                case_ids = [case_ids]
            selected_ids = list(case_ids)

        unknown = [case_id for case_id in selected_ids if case_id not in self.cases]
        if unknown:
            raise KeyError(unknown[0])

        selected_materials = {}
        proofs = {}
        selected_used_by = {}
        naive_size = 0
        for case_id in selected_ids:
            case = self.cases[case_id]
            if case.best_route is None:
                proofs[case_id] = self.proof(case_id)
                continue
            route = case.best_route
            proof = self.proof(case_id)
            # A selection retains only the best route, so alternatives are no
            # longer available if a selected material is lost.
            proof['alternatives'] = [route.to_dict()]
            proof['single_points_of_failure'] = list(route.material_keys)
            proofs[case_id] = proof
            for key in route.material_keys:
                selected_materials[key] = self.materials[key]
                selected_used_by.setdefault(key, set()).add(case_id)
                naive_size += self.materials[key].size

        shared = dict(
            (key, tuple(sorted(ids))) for key, ids in selected_used_by.items()
            if len(ids) > 1
        )
        return RetentionSelection(
            tuple(sorted(selected_ids)),
            selected_materials,
            proofs,
            shared,
            naive_size
        )

    def manifest(self):
        return {
            'case_ids': list(self.case_ids),
            'storage': {
                'unique_materials': len(self.materials),
                'unique_bytes': self.total_size,
                'naive_bytes': self.naive_size,
                'saved_bytes': self.saved_bytes,
            },
            'unbounded_keys': sorted(self.unbounded_keys),
            'materials': [
                self.materials[key].to_dict() for key in sorted(self.materials)
            ],
            'used_by': dict(
                (key, list(ids)) for key, ids in sorted(self.used_by.items())
            ),
            'shared_materials': dict(
                (key, list(ids)) for key, ids in sorted(self.shared_materials.items())
            ),
            'cases': dict(
                (case_id, self.proof(case_id)) for case_id in self.case_ids
            ),
            'loss_impact': dict(
                (key, loss.to_dict()) for key, loss in sorted(self.loss_impacts().items())
            ),
        }

    def to_dict(self):
        return self.manifest()


class RetentionSelection(object):
    """
    The result of choosing one best route per case and deduplicating the
    required materials.
    """

    def __init__(self, case_ids, materials, cases, shared_materials, naive_size):
        self.case_ids = tuple(case_ids)
        self.materials = materials
        self.cases = cases
        self.shared_materials = shared_materials
        self.naive_size = naive_size

    @property
    def total_size(self):
        return sum(material.size for material in self.materials.values())

    @property
    def saved_bytes(self):
        return max(0, self.naive_size - self.total_size)

    def manifest(self):
        return {
            'case_ids': list(self.case_ids),
            'storage': {
                'unique_materials': len(self.materials),
                'unique_bytes': self.total_size,
                'naive_bytes': self.naive_size,
                'saved_bytes': self.saved_bytes,
            },
            'materials': [
                self.materials[key].to_dict() for key in sorted(self.materials)
            ],
            'cases': self.cases,
            'shared_materials': dict(
                (key, list(ids)) for key, ids in sorted(self.shared_materials.items())
            ),
        }

    def to_dict(self):
        return self.manifest()


class RetentionPlanner(object):
    """
    Builds offline retention plans from validation results and evidence.

    :param crls:
        None or a list of asn1crypto.crl.CertificateList objects or DER/PEM
        byte strings

    :param ocsps:
        None or a list of asn1crypto.ocsp.OCSPResponse objects or DER/PEM
        byte strings

    :param other_certs:
        None or a list of certificates that may be needed to validate OCSP
        responses, such as delegated responder certificates

    :param moment:
        None or a default aware datetime for cases that do not specify one

    :param revocation_mode:
        ``soft-fail``, ``hard-fail`` or ``require``. The planner does not fetch
        anything; this only controls whether revocation evidence is required.

    :param whitelisted_certs:
        None or a list of SHA-1 fingerprints of certificates whose validity
        dates should not bound retention

    :param max_routes:
        The maximum number of alternative routes to materialize per case. The
        best route and deadline are always computed even if this is exceeded.
    """

    def __init__(self, crls=None, ocsps=None, other_certs=None, moment=None,
                 revocation_mode='soft-fail', whitelisted_certs=None,
                 max_routes=128):
        if revocation_mode not in _REVOCATION_MODES:
            raise ValueError(pretty_message(
                '''
                revocation_mode must be one of "soft-fail", "hard-fail" or
                "require", not %s
                ''',
                repr(revocation_mode)
            ))

        self.moment = _as_utc(moment)
        self.revocation_mode = revocation_mode
        self.max_routes = max(1, int(max_routes))
        self._whitelisted = _normalize_whitelist(whitelisted_certs)

        self._pool = {}
        self._used = {}
        self._cases = {}

        self._crl_pool = []
        self._ocsp_pool = []
        self._unbounded_keys = set()

        for value in _listify(other_certs):
            for cert in _coerce_certificates(value):
                self._register_certificate(cert)

        for value in _listify(crls):
            for certificate_list in _coerce_crls(value):
                self._crl_pool.append(self._register_crl(certificate_list))

        for value in _listify(ocsps):
            for response in _coerce_ocsps(value):
                self._ocsp_pool.append(self._register_ocsp(response))

        self._complete_crls = [
            material for material in self._crl_pool
            if material.value.delta_crl_indicator_value is None
        ]
        self._delta_crls = [
            material for material in self._crl_pool
            if material.value.delta_crl_indicator_value is not None
        ]

    def _register_material(self, key, kind, value, not_before, not_after, label):
        if key in self._pool:
            return self._pool[key]
        material = RetentionMaterial(key, kind, value, not_before, not_after, label)
        self._pool[key] = material
        return material

    def _register_certificate(self, cert):
        key = _sha256_key(cert)
        label = 'certificate: ' + cert.subject.human_friendly
        return self._register_material(key, 'certificate', cert, None, None, label)

    def _register_crl(self, certificate_list):
        key = _sha256_key(certificate_list)
        tbs = certificate_list['tbs_cert_list']
        not_before = tbs['this_update'].native
        not_after = tbs['next_update'].native if tbs['next_update'] is not None else None
        label = 'crl: ' + certificate_list.issuer.human_friendly
        return self._register_material(key, 'crl', certificate_list, not_before, not_after, label)

    def _register_ocsp(self, response):
        key = _sha256_key(response)
        this_updates = []
        next_updates = []
        if response['response_status'].native == 'successful':
            response_bytes = response['response_bytes']
            if response_bytes['response_type'].native == 'basic_ocsp_response':
                parsed = response_bytes['response'].parsed
                for single_response in parsed['tbs_response_data']['responses']:
                    this_updates.append(single_response['this_update'].native)
                    next_update = single_response['next_update'].native
                    if next_update is not None:
                        next_updates.append(next_update)
        not_before = _earliest(this_updates)
        not_after = max(next_updates) if next_updates else None
        return self._register_material(key, 'ocsp', response, not_before, not_after, 'ocsp response')

    def _use(self, material):
        self._used[material.key] = material
        return material

    def _certificate_material(self, cert, is_anchor=False):
        material = self._register_certificate(cert)
        if is_anchor or self._is_whitelisted(cert):
            self._unbounded_keys.add(material.key)
        validity = cert['tbs_certificate']['validity']
        material.not_before = _as_utc(validity['not_before'].native)
        material.not_after = _as_utc(validity['not_after'].native)
        return material

    def _is_whitelisted(self, cert):
        return cert.sha1 in self._whitelisted

    def _is_anchor(self, certificates, index):
        if index != 0:
            return False
        if len(certificates) > 1:
            return True
        return certificates[0].self_signed in set(['yes', 'maybe'])

    def _requires_revocation(self, cert, require_revocation):
        if require_revocation is not None:
            return bool(require_revocation)
        if self.revocation_mode == 'require':
            return True
        return bool(cert.ocsp_urls or cert.crl_distribution_points)

    def _crl_issuer_matches(self, certificate_list, cert):
        if certificate_list.issuer == cert.issuer:
            return True
        for distribution_point in cert.crl_distribution_points or []:
            names = distribution_point['crl_issuer']
            if not isinstance(names, x509.GeneralNames):
                continue
            for name in names:
                if name.name == 'directory_name' and name.chosen == certificate_list.issuer:
                    return True
        return False

    def _crl_revokes(self, certificate_list, cert):
        try:
            revoked = certificate_list['tbs_cert_list']['revoked_certificates']
        except KeyError:
            return False
        if not revoked.native:
            return False
        for entry in revoked:
            if entry['user_certificate'].native != cert.serial_number:
                continue
            issuer_names = entry.certificate_issuer_value
            if issuer_names is not None:
                matches = False
                for name in issuer_names:
                    if name.name == 'directory_name' and name.chosen == cert.issuer:
                        matches = True
                        break
                if not matches:
                    continue
            return True
        return False

    def _crl_in_scope(self, certificate_list, cert):
        idp = certificate_list.issuing_distribution_point_value
        if idp is None:
            return True
        if idp['only_contains_user_certs'].native and cert.ca:
            return False
        if idp['only_contains_ca_certs'].native and not cert.ca:
            return False
        if idp['only_contains_attribute_certs'].native:
            return False
        # A CRL covering only some revocation reasons cannot by itself prove
        # the full absence of revocation
        if idp['only_some_reasons'].native:
            return False
        return True

    def _crl_options(self, cert, moment):
        seen = []
        options = []
        revoked = []

        for base in self._complete_crls:
            if not self._crl_issuer_matches(base.value, cert):
                continue
            if not self._crl_in_scope(base.value, cert):
                continue
            seen.append(base)
            if self._crl_revokes(base.value, cert):
                if _window_contains(base.not_before, base.not_after, moment):
                    revoked.append(base)
                continue
            if not _window_contains(base.not_before, base.not_after, moment):
                continue
            options.append(_Option(
                (base.key,),
                base.not_before,
                base.not_after,
                starts={base.key: base.not_before},
                limits={base.key: base.not_after}
            ))

            base_number = base.value.crl_number_value
            if base_number is None:
                continue
            for delta in self._delta_crls:
                if not self._crl_issuer_matches(delta.value, cert):
                    continue
                if not self._crl_in_scope(delta.value, cert):
                    continue
                indicator = delta.value.delta_crl_indicator_value
                if indicator is None or indicator.native != base_number.native:
                    continue
                if not _window_contains(delta.not_before, delta.not_after, moment):
                    continue
                start = _max_start([base.not_before, delta.not_before])
                end = _min_end([base.not_after, delta.not_after])
                if not _window_contains(start, end, moment):
                    continue
                options.append(_Option(
                    (base.key, delta.key),
                    start,
                    end,
                    starts={
                        base.key: base.not_before,
                        delta.key: delta.not_before,
                    },
                    limits={
                        base.key: base.not_after,
                        delta.key: delta.not_after,
                    }
                ))

        for delta in self._delta_crls:
            if self._crl_issuer_matches(delta.value, cert):
                seen.append(delta)

        return seen, _dedupe_options(options), revoked

    def _ocsp_cert_id_matches(self, cert_id, cert, issuer):
        hash_algo = cert_id['hash_algorithm']['algorithm'].native
        try:
            name_hash = getattr(cert.issuer, hash_algo)
            key_hash = getattr(issuer.public_key, hash_algo)
        except (AttributeError, ValueError):
            return False
        if cert_id['issuer_name_hash'].native != name_hash:
            return False
        if cert_id['issuer_key_hash'].native != key_hash:
            return False
        return cert_id['serial_number'].native == cert.serial_number

    def _find_responder_cert(self, parsed_response, tbs_response):
        certs = parsed_response['certs']
        if not certs:
            return None
        responder_id = tbs_response['responder_id']
        for candidate in certs:
            if responder_id.name == 'by_name':
                if candidate.subject == responder_id.chosen:
                    return candidate
            elif responder_id.name == 'by_key':
                if candidate.key_identifier == responder_id.chosen.native:
                    return candidate
        return None

    def _match_ocsp(self, response, cert, issuer, moment):
        if issuer is None:
            return None
        if response['response_status'].native != 'successful':
            return None
        response_bytes = response['response_bytes']
        if response_bytes['response_type'].native != 'basic_ocsp_response':
            return None
        parsed = response_bytes['response'].parsed
        tbs_response = parsed['tbs_response_data']

        matches = []
        for single_response in tbs_response['responses']:
            if not self._ocsp_cert_id_matches(single_response['cert_id'], cert, issuer):
                continue
            matches.append(single_response)
        if not matches:
            return None

        def _rank(single_response):
            status = single_response['cert_status'].name
            next_update = single_response['next_update'].native
            if status == 'revoked':
                return (2, _MIN_DT if next_update is None else next_update)
            if status == 'good':
                return (1, _MIN_DT if next_update is None else next_update)
            return (0, _MIN_DT if next_update is None else next_update)

        covering = [
            single_response for single_response in matches
            if _window_contains(
                single_response['this_update'].native,
                single_response['next_update'].native,
                moment
            )
        ]
        candidates = covering if covering else matches
        candidates.sort(key=_rank, reverse=True)
        chosen = candidates[0]
        status = chosen['cert_status'].name
        this_update = chosen['this_update'].native
        next_update = chosen['next_update'].native
        responder = self._find_responder_cert(parsed, tbs_response)
        return status, this_update, next_update, responder

    def _ocsp_options(self, cert, issuer, moment):
        seen = []
        options = []
        revoked = []

        for material in self._ocsp_pool:
            match = self._match_ocsp(material.value, cert, issuer, moment)
            if match is None:
                continue
            seen.append(material)
            status, this_update, next_update, responder = match
            if not _window_contains(this_update, next_update, moment):
                continue
            if status == 'revoked':
                revoked.append(material)
                continue
            if status != 'good':
                continue

            keys = [material.key]
            starts = [this_update]
            ends = [next_update]
            unbounded = set()
            starts_by_key = {material.key: this_update}
            limits_by_key = {material.key: next_update}
            if responder is not None:
                responder_material = self._certificate_material(responder)
                keys.append(responder_material.key)
                if self._is_whitelisted(responder):
                    unbounded.add(responder_material.key)
                    starts_by_key[responder_material.key] = None
                    limits_by_key[responder_material.key] = None
                else:
                    if not _window_contains(
                        responder_material.not_before,
                        responder_material.not_after,
                        moment
                    ):
                        continue
                    starts.append(responder_material.not_before)
                    ends.append(responder_material.not_after)
                    starts_by_key[responder_material.key] = responder_material.not_before
                    limits_by_key[responder_material.key] = responder_material.not_after

            start = _max_start(starts)
            end = _min_end(ends)
            if not _window_contains(start, end, moment):
                continue
            options.append(_Option(
                keys,
                start,
                end,
                unbounded,
                starts_by_key,
                limits_by_key
            ))

        return seen, _dedupe_options(options), revoked

    def _missing_entry(self, cert, reason, evidence):
        return {
            'certificate': cert.subject.human_friendly,
            'serial_number': cert.serial_number,
            'reason': reason,
            'evidence': sorted(set(material.key for material in evidence)),
        }

    def _build_route(self, case_id, moment, options):
        keys = set()
        declared_unbounded = set()
        starts = {}
        limits = {}
        for option in options:
            keys.update(option.keys)
            declared_unbounded.update(option.unbounded)
            for key, value in option.starts.items():
                if key not in starts:
                    starts[key] = value
                else:
                    starts[key] = _max_start([starts[key], value])
            for key, value in option.limits.items():
                if key not in limits:
                    limits[key] = value
                else:
                    limits[key] = _min_end([limits[key], value])
        material_values = [self._used[key] for key in keys]
        for material in material_values:
            if material.key not in starts:
                starts[material.key] = (
                    None if material.key in declared_unbounded else material.not_before
                )
            if material.key not in limits:
                limits[material.key] = (
                    None if material.key in declared_unbounded else material.not_after
                )
        unbounded = set(
            key for key in keys
            if starts.get(key) is None and limits.get(key) is None
        )
        start = _max_start(starts.values())
        end = _min_end(limits.values())
        return RetentionRoute(case_id, moment, keys, limits, start, end, unbounded, starts)

    def add_case(self, case_id, path, moment=None, require_revocation=None):
        """
        Adds one archived validation result.

        :param case_id:
            A unicode string uniquely identifying the case

        :param path:
            A certvalidator.path.ValidationPath, a list of certificates ordered
            from trust anchor to end entity, a single certificate, or a
            DER/PEM byte string

        :param moment:
            None or the aware datetime at which the path was validated

        :param require_revocation:
            None to infer from the certificate and revocation mode, or a bool
            to force/disable revocation evidence for non-anchor certificates

        :return:
            A RetentionCaseResult object
        """

        if not isinstance(case_id, str_cls):
            case_id = str_cls(case_id)
        if case_id in self._cases:
            raise ValueError(pretty_message(
                '''
                A case with the id %s has already been added
                ''',
                repr(case_id)
            ))

        certificates = _coerce_path(path)
        if not certificates:
            raise ValueError('path must contain at least one certificate')

        moment = _as_utc(moment)
        if moment is None:
            moment = self.moment if self.moment is not None else _now()

        option_lists = []
        missing = []

        for index, cert in enumerate(certificates):
            is_anchor = self._is_anchor(certificates, index)
            cert_material = self._use(self._certificate_material(cert, is_anchor))
            cert_unbounded = is_anchor or self._is_whitelisted(cert)
            if cert_unbounded:
                cert_start = None
                cert_end = None
            else:
                cert_start = cert_material.not_before
                cert_end = cert_material.not_after

            if not _window_contains(cert_start, cert_end, moment):
                missing.append(self._missing_entry(cert, MISSING_CERTIFICATE_NOT_VALID, []))
                option_lists.append([])
                continue

            if is_anchor or not self._requires_revocation(cert, require_revocation):
                unbounded = (cert_material.key,) if cert_unbounded else ()
                option_lists.append([
                    _Option(
                        (cert_material.key,),
                        cert_start,
                        cert_end,
                        unbounded,
                        starts={cert_material.key: cert_start},
                        limits={cert_material.key: cert_end}
                    )
                ])
                continue

            issuer = certificates[index - 1] if index > 0 else None
            seen, crl_options, crl_revoked = self._crl_options(cert, moment)
            ocsp_seen, ocsp_options, ocsp_revoked = self._ocsp_options(cert, issuer, moment)
            seen = seen + ocsp_seen
            revoked = crl_revoked + ocsp_revoked
            revocation_options = _dedupe_options(crl_options + ocsp_options)

            if not revocation_options:
                if revoked:
                    reason = MISSING_REVOKED
                elif not seen:
                    reason = MISSING_NO_EVIDENCE
                else:
                    reason = MISSING_NOT_COVERING
                missing.append(self._missing_entry(cert, reason, seen + revoked))
                option_lists.append([])
                continue

            combined = []
            for option in revocation_options:
                keys = [cert_material.key]
                keys.extend(key for key in option.keys if key != cert_material.key)
                unbounded = set(option.unbounded)
                if cert_unbounded:
                    unbounded.add(cert_material.key)
                starts_by_key = dict(option.starts)
                limits_by_key = dict(option.limits)
                starts_by_key[cert_material.key] = cert_start
                limits_by_key[cert_material.key] = cert_end
                start = _max_start([cert_start, option.start])
                end = _min_end([cert_end, option.end])
                if not _window_contains(start, end, moment):
                    continue
                combined.append(_Option(
                    keys,
                    start,
                    end,
                    unbounded,
                    starts_by_key,
                    limits_by_key
                ))

            combined = _dedupe_options(combined)
            if not combined:
                missing.append(self._missing_entry(cert, MISSING_NOT_COVERING, seen))
                option_lists.append([])
                continue

            for option in combined:
                for key in option.keys:
                    self._use(self._pool[key])
            option_lists.append(combined)

        if missing:
            reason = '; '.join(
                '%s:%s' % (entry['certificate'], entry['reason']) for entry in missing
            )
            result = RetentionCaseResult(
                case_id,
                moment,
                INCOMPLETE,
                [],
                missing,
                reason,
                option_lists=option_lists
            )
            self._cases[case_id] = result
            return result

        best_options, best_deadline = _best_combination(option_lists, moment)
        if best_options is None:
            result = RetentionCaseResult(
                case_id,
                moment,
                INCOMPLETE,
                [],
                [self._missing_entry(certificates[-1], MISSING_NOT_COVERING, [])],
                'no complete re-verification route',
                option_lists=option_lists
            )
            self._cases[case_id] = result
            return result

        combinations, truncated = _enumerate_combinations(option_lists, self.max_routes)
        routes = []
        seen_routes = set()
        for combination in combinations:
            route = self._build_route(case_id, moment, combination)
            if route.material_keys in seen_routes:
                continue
            seen_routes.add(route.material_keys)
            routes.append(route)

        best_route = self._build_route(case_id, moment, best_options)
        if best_route.material_keys in seen_routes:
            routes = [route for route in routes if route.material_keys != best_route.material_keys]
        routes.insert(0, best_route)

        unbounded = [route for route in routes if route.deadline is None]
        bounded = [route for route in routes if route.deadline is not None]
        unbounded.sort(key=lambda route: route.material_keys)
        bounded.sort(key=lambda route: route.material_keys)
        bounded.sort(key=lambda route: route.deadline, reverse=True)
        routes = unbounded + bounded
        routes.remove(best_route)
        routes.insert(0, best_route)

        # best_deadline is used as an internal assertion of the exact algorithm
        if best_route.deadline != best_deadline:
            raise RetentionError(pretty_message(
                '''
                internal error computing the best retention route: built %s,
                expected %s
                ''',
                repr(best_route.deadline),
                repr(best_deadline)
            ))

        result = RetentionCaseResult(
            case_id,
            moment,
            REVALIDATABLE,
            routes,
            [],
            '',
            option_lists=option_lists,
            routes_truncated=truncated
        )
        self._cases[case_id] = result
        return result

    def add_validation(self, case_id, validation_path, moment=None, require_revocation=None):
        return self.add_case(
            case_id,
            validation_path,
            moment=moment,
            require_revocation=require_revocation
        )

    def plan(self):
        return RetentionPlan(dict(self._used), dict(self._cases), self._unbounded_keys)

    def retention_plan(self):
        return self.plan()


def plan_retention(cases, crls=None, ocsps=None, other_certs=None, moment=None,
                   revocation_mode='soft-fail', whitelisted_certs=None,
                   max_routes=128):
    """
    Convenience function for building a retention plan.

    ``cases`` may be:

     - a list of ``(case_id, path)`` tuples
     - a dict of case id to path
     - a list of dicts with ``case_id`` and ``path`` keys
     - a single ValidationPath or certificate

    All other parameters are passed to RetentionPlanner().
    """

    planner = RetentionPlanner(
        crls=crls,
        ocsps=ocsps,
        other_certs=other_certs,
        moment=moment,
        revocation_mode=revocation_mode,
        whitelisted_certs=whitelisted_certs,
        max_routes=max_routes
    )

    if isinstance(cases, dict):
        if 'path' in cases or 'validation_path' in cases:
            cases = [cases]
        else:
            cases = list(cases.items())
    elif isinstance(cases, ValidationPath) or isinstance(cases, x509.Certificate) \
            or isinstance(cases, byte_cls):
        cases = [cases]
    elif isinstance(cases, (list, tuple)) and cases \
            and all(isinstance(item, x509.Certificate) for item in cases):
        cases = [cases]
    elif isinstance(cases, tuple) and len(cases) == 2 \
            and isinstance(cases[0], (str_cls, int)):
        cases = [cases]

    if not isinstance(cases, (list, tuple)):
        raise TypeError(pretty_message(
            '''
            cases must be a list, tuple or dict, not %s
            ''',
            type_name(cases)
        ))

    for index, case in enumerate(cases):
        default_id = 'case-%d' % (index + 1)
        if isinstance(case, dict):
            spec = dict(case)
            case_id = spec.pop('case_id', None)
            if case_id is None:
                case_id = spec.pop('id', None)
            if case_id is None:
                case_id = default_id
            path = spec.pop('path', None)
            if path is None:
                path = spec.pop('validation_path', None)
            if path is None:
                raise ValueError('each case dict must contain a path')
            case_moment = spec.pop('moment', moment)
            require_revocation = spec.pop('require_revocation', None)
            if spec:
                raise ValueError(pretty_message(
                    '''
                    unknown case keys: %s
                    ''',
                    ', '.join(sorted(spec.keys()))
                ))
            planner.add_case(
                case_id,
                path,
                moment=case_moment,
                require_revocation=require_revocation
            )
            continue

        if isinstance(case, (list, tuple)) and len(case) == 2 \
                and isinstance(case[0], (str_cls, int)):
            planner.add_case(case[0], case[1], moment=moment)
            continue

        planner.add_case(default_id, case, moment=moment)

    return planner.plan()


build_retention_plan = plan_retention
