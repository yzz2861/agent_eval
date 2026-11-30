# coding: utf-8
"""
Candidate-oriented review helpers for certificate paths.

The regular validation entry points answer one question: is the path valid
for the requested usage?  A reviewer often needs a different view: given a
known path, which caller names are still permitted, which purpose is actually
authorized, and where in path processing did each restriction take effect?

The functions in this module intentionally keep those answers separate.  A
path can be valid while a candidate name is outside a name constraint, and a
valid path can still lack the extended key usage that the caller requested.
"""
from __future__ import unicode_literals, division, absolute_import, print_function

import re
import socket

try:
    from urllib.parse import urlsplit
except ImportError:  # pragma: no cover - Python 2
    from urlparse import urlsplit

from asn1crypto import pem, x509

from ._errors import pretty_message
from ._types import byte_cls, str_cls, type_name
from .context import ValidationContext
from .errors import PathBuildingError, ValidationError
from .path import ValidationPath
from .validate import validate_path


_NAME_TYPES = set([
    'dns_name',
    'rfc822_name',
    'uniform_resource_identifier',
    'ip_address',
    'directory_name',
    'registered_id',
    'other_name',
])

_NAME_TYPE_ALIASES = {
    'dns': 'dns_name',
    'dnsname': 'dns_name',
    'dns_name': 'dns_name',
    'hostname': 'dns_name',
    'email': 'rfc822_name',
    'email_address': 'rfc822_name',
    'rfc822': 'rfc822_name',
    'rfc822_name': 'rfc822_name',
    'uri': 'uniform_resource_identifier',
    'url': 'uniform_resource_identifier',
    'uniform_resource_identifier': 'uniform_resource_identifier',
    'ip': 'ip_address',
    'ip_address': 'ip_address',
    'directory': 'directory_name',
    'directory_name': 'directory_name',
    'dn': 'directory_name',
    'registered_id': 'registered_id',
    'oid': 'registered_id',
}

_EKU_OID_TO_NAME = dict(x509.KeyPurposeId._map)
_EKU_NAME_TO_OID = dict((value, key) for key, value in x509.KeyPurposeId._map.items())

_IPV4_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')


class _ReviewRecord(object):
    """
    Small attribute/mapping hybrid used by the review result objects.  Using a
    mapping view keeps the report convenient to serialize while attribute
    access remains natural for callers.
    """

    _field_names = ()

    def __getitem__(self, key):
        if key in self._field_names and hasattr(self, key):
            return getattr(self, key)
        raise KeyError(key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key):
        return key in self._field_names

    def keys(self):
        return list(self._field_names)

    def items(self):
        return [(key, self[key]) for key in self._field_names if hasattr(self, key)]

    def as_dict(self):
        return dict(self.items())

    to_dict = as_dict


class Finding(_ReviewRecord):
    """
    The result of one restriction or identity check for one candidate.
    """

    _field_names = (
        'kind',
        'rule',
        'step',
        'phase',
        'applied_at_step',
        'source_step',
        'outcome',
        'name_type',
        'value',
        'cert_index',
        'cert_role',
        'cert_subject',
        'derived_from',
        'source',
        'detail',
        'required',
        'actual',
        'missing',
    )

    def __init__(self, kind, rule, step, phase, outcome, **kwargs):
        self.kind = kind
        self.rule = rule
        self.step = step
        self.phase = phase
        self.outcome = outcome
        self.applied_at_step = kwargs.get('applied_at_step')
        self.source_step = kwargs.get('source_step', step)
        self.name_type = kwargs.get('name_type')
        self.value = kwargs.get('value')
        self.cert_index = kwargs.get('cert_index')
        self.cert_role = kwargs.get('cert_role')
        self.cert_subject = kwargs.get('cert_subject')
        self.derived_from = kwargs.get('derived_from')
        self.source = kwargs.get('derived_from')
        self.detail = kwargs.get('detail')
        self.required = kwargs.get('required')
        self.actual = kwargs.get('actual')
        self.missing = kwargs.get('missing')

    @property
    def allowed(self):
        return self.outcome in set(['satisfied', 'matched', 'not_applicable', 'not_present'])

    def __repr__(self):
        return '<Finding %s/%s at %s: %s>' % (self.kind, self.rule, self.step, self.outcome)


class NameConstraintRule(_ReviewRecord):
    """
    A name constraint copied from one certificate in the reviewed path.
    """

    _field_names = (
        'rule',
        'name_type',
        'value',
        'minimum',
        'maximum',
        'cert_index',
        'cert_role',
        'cert_subject',
        'step',
        'source_step',
        'applied_at_step',
        'phase',
        'source',
    )

    def __init__(self, rule, base, minimum, maximum, cert_index, cert_role,
                 cert_subject, step, source_step, applied_at_step, phase):
        self.rule = rule
        self.name_type = base.name
        self.value = _general_name_text(base)
        self.minimum = minimum
        self.maximum = maximum
        self.cert_index = cert_index
        self.cert_role = cert_role
        self.cert_subject = cert_subject
        self.step = step
        self.source_step = source_step
        self.applied_at_step = applied_at_step
        self.phase = phase
        self.source = 'name_constraints'
        self._base = base

    def matches(self, value):
        return _matches_constraint(self._base, value, self.minimum, self.maximum)

    def __repr__(self):
        return '<NameConstraintRule %s %s %s from %s>' % (
            self.rule,
            self.name_type,
            self.value,
            self.cert_role
        )


class CandidateReview(_ReviewRecord):
    """
    The complete review for one caller-provided name/purpose candidate.
    """

    _field_names = (
        'candidate',
        'name',
        'name_type',
        'key_usage',
        'extended_key_usage',
        'chain_valid',
        'chain',
        'path_valid',
        'chain_checked',
        'chain_error',
        'constraints_allowed',
        'name_constraints_allowed',
        'path_name_allowed',
        'leaf_name_checked',
        'leaf_name_allowed',
        'name_allowed',
        'purpose_checked',
        'purpose_allowed',
        'purpose_granted',
        'usage_allowed',
        'allowed',
        'status',
        'conclusion',
        'decision',
        'verdict',
        'reason',
        'denial_reasons',
        'missing_key_usage',
        'missing_extended_key_usage',
        'findings',
        'steps',
        'trace',
    )

    def __init__(self, **kwargs):
        for field in self._field_names:
            setattr(self, field, kwargs.get(field))
        self.findings = kwargs.get('findings', [])
        self.steps = self.findings
        self.trace = self.findings

    def __bool__(self):
        return bool(self.allowed)

    __nonzero__ = __bool__

    def __repr__(self):
        return '<CandidateReview %s (%s): %s>' % (self.name, self.name_type, self.status)

    def as_dict(self):
        output = {}
        for key in self._field_names:
            value = getattr(self, key, None)
            if key in set(['findings', 'steps', 'trace']):
                value = [_finding_to_dict(item) for item in (value or [])]
            elif isinstance(value, set):
                value = sorted(value)
            output[key] = value
        return output

    to_dict = as_dict

    def findings_for(self, step=None, kind=None):
        output = []
        for finding in self.findings:
            if step is not None and finding.step != step:
                continue
            if kind is not None and finding.kind != kind:
                continue
            output.append(finding)
        return output


class ReviewReport(_ReviewRecord):
    """
    The full audit result for a path and one or more candidates.
    """

    _field_names = (
        'chain_valid',
        'chain',
        'chain_checked',
        'chain_error',
        'path',
        'path_summary',
        'constraints',
        'candidates',
        'results',
        'all_allowed',
        'allowed',
    )

    def __init__(self, chain_valid, chain_checked, chain_error, path,
                 constraints, candidates):
        self.chain_valid = chain_valid
        self.chain = {
            'valid': chain_valid,
            'checked': chain_checked,
            'error': chain_error,
        }
        self.chain_checked = chain_checked
        self.chain_error = chain_error
        self.path = path
        self.path_summary = _path_summary(path)
        self.constraints = constraints
        self.candidates = candidates
        self.results = candidates
        self.all_allowed = bool(candidates) and all(candidate.allowed for candidate in candidates)
        self.allowed = self.all_allowed

    def __iter__(self):
        return iter(self.candidates)

    def __len__(self):
        return len(self.candidates)

    def __getitem__(self, key):
        if isinstance(key, int):
            return self.candidates[key]
        if isinstance(key, str_cls):
            candidate = self.candidate(key)
            if candidate is not None:
                return candidate
        return super(ReviewReport, self).__getitem__(key)

    def candidate(self, name):
        for candidate in self.candidates:
            if candidate.name == name or candidate.candidate == name:
                return candidate
        return None

    def __repr__(self):
        return '<ReviewReport chain_valid=%s candidates=%s>' % (
            self.chain_valid,
            len(self.candidates)
        )

    def as_dict(self):
        return {
            'chain_valid': self.chain_valid,
            'chain': self.chain,
            'chain_checked': self.chain_checked,
            'chain_error': self.chain_error,
            'path_summary': self.path_summary,
            'constraints': [_rule_to_dict(rule) for rule in self.constraints],
            'candidates': [candidate.as_dict() for candidate in self.candidates],
            'results': [candidate.as_dict() for candidate in self.candidates],
            'all_allowed': self.all_allowed,
            'allowed': self.allowed,
        }

    to_dict = as_dict


def review_path(validation_context, path, candidates=None, key_usage=None,
                extended_key_usage=None, extended_optional=False,
                name_type=None, purpose=None, purposes=None,
                check_chain=True, require_leaf_name='auto',
                check_leaf_names=None, names=None, candidate_names=None):
    """
    Reviews one certificate path against candidate caller names and purposes.

    Unlike :meth:`CertificateValidator.validate_usage`, this function does not
    stop at the first failure, and it does not treat a valid path as proof that
    a candidate name or purpose is authorized.  Each result carries its own
    ``name_allowed``, ``purpose_allowed`` and ``allowed`` values plus a list of
    findings showing the step at which the restriction was applied.

    :param validation_context:
        A certvalidator.context.ValidationContext object.  When None and
        check_chain is True, a minimal context is built from the path.

    :param path:
        A certvalidator.path.ValidationPath object, or a list/tuple of
        certificates ordered from trust anchor to end entity.

    :param candidates:
        None, a single candidate, or a list of candidates.  A candidate may be
        a unicode string, an asn1crypto.x509.Name object, a dict, or a tuple.
        Dict keys supported: ``name`` (or ``value``/``hostname``), ``name_type``
        (or ``type``), ``key_usage``, ``extended_key_usage``, ``purpose``,
        ``purposes`` and ``require_leaf_name``.  Passing None derives names from
        the end-entity certificate subjectAltName/CN.

    :param key_usage:
        A set/list/tuple of key usage names required for every candidate.

    :param extended_key_usage:
        A set/list/tuple of extended key usage names or OIDs required for every
        candidate.

    :param extended_optional:
        A bool - if an absent end-entity EKU extension is acceptable.

    :param name_type:
        None or a name type such as "dns_name", "rfc822_name", "ip_address",
        "uniform_resource_identifier" or "directory_name".  When None the type
        is inferred from the candidate value.

    :param purpose:
        None, a unicode string, or a dict.  A string is treated as one required
        extended key usage.  A dict may contain ``key_usage`` and
        ``extended_key_usage``.

    :param purposes:
        None or an iterable of extended key usage names/OIDs.

    :param check_chain:
        A bool - if RFC 5280 path validation should be run.  The result is kept
        separate from candidate name and purpose decisions.

    :param require_leaf_name:
        ``"auto"`` (the default), True or False.  In auto mode leaf identity is
        required only when at least one candidate is covered by the end-entity
        certificate.  This allows both certificate-backed names and purely
        hypothetical names to be reviewed against path name rules.  The leaf
        identity result is always reported as ``leaf_name_allowed``.

    :param check_leaf_names:
        Backwards-friendly alias for require_leaf_name.

    :return:
        A certvalidator.review.ReviewReport object
    """

    if path is None:
        raise TypeError(pretty_message('path must not be None'))

    path = _coerce_path(path)
    if len(path) == 0:
        raise ValueError(pretty_message('path must contain at least one certificate'))

    if candidates is None:
        if names is not None:
            candidates = names
        elif candidate_names is not None:
            candidates = candidate_names

    if check_leaf_names is not None:
        require_leaf_name = bool(check_leaf_names)

    if validation_context is None:
        if not check_chain:
            validation_context = None
        else:
            validation_context = ValidationContext(
                trust_roots=[path.first],
                other_certs=list(path)[1:-1]
            )
    elif not isinstance(validation_context, ValidationContext):
        raise TypeError(pretty_message(
            '''
            validation_context must be an instance of
            certvalidator.context.ValidationContext, not %s
            ''',
            type_name(validation_context)
        ))

    global_key_usage = _usage_set(key_usage, 'key_usage')
    if extended_key_usage is None and global_key_usage:
        if all(_is_eku_value(value) for value in global_key_usage):
            extended_key_usage = set(global_key_usage)
            global_key_usage = set()
    global_eku = _usage_set(extended_key_usage, 'extended_key_usage')
    global_eku |= _usage_set(purposes, 'purposes')
    if purpose is not None:
        if isinstance(purpose, dict):
            global_key_usage |= _usage_set(purpose.get('key_usage'), 'key_usage')
            global_eku |= _usage_set(purpose.get('extended_key_usage'), 'extended_key_usage')
            global_eku |= _usage_set(purpose.get('purposes'), 'purposes')
        else:
            global_eku |= _usage_set(purpose, 'purpose')

    normalized_candidates = _normalize_candidates(
        candidates,
        path[-1],
        global_key_usage,
        global_eku,
        name_type
    )

    if require_leaf_name == 'auto':
        require_leaf_name = _any_candidate_leaf_matches(path[-1], normalized_candidates)
    else:
        require_leaf_name = bool(require_leaf_name)

    constraints = _collect_name_constraints(path)

    chain_checked = bool(check_chain)
    chain_valid = None
    chain_error = None
    if chain_checked:
        try:
            validate_path(validation_context, path)
            chain_valid = True
        except ValidationError as exception:
            chain_valid = False
            chain_error = str_cls(exception)

    results = []
    for candidate in normalized_candidates:
        results.append(_review_candidate(
            validation_context,
            path,
            candidate,
            constraints,
            chain_valid,
            chain_checked,
            chain_error,
            extended_optional,
            require_leaf_name
        ))

    return ReviewReport(
        chain_valid,
        chain_checked,
        chain_error,
        path,
        constraints,
        results
    )


def review_certificate(end_entity_cert, intermediate_certs=None,
                       validation_context=None, candidates=None,
                       trust_roots=None, check_chain=True, moment=None,
                       context_kwargs=None, **kwargs):
    """
    Builds the available paths for an end-entity certificate and reviews the
    first valid path (or the first buildable path when no path validates).

    This is the convenience entry point for callers that already have DER/PEM
    or asn1crypto certificate objects.  It performs no network access.

    :param end_entity_cert:
        A byte string or asn1crypto.x509.Certificate object

    :param intermediate_certs:
        None or a list of byte strings/asn1crypto.x509.Certificate objects

    :param validation_context:
        None or a ValidationContext object.  When None, trust_roots and the
        intermediates are used to construct one.

    :param candidates:
        See review_path()

    :param trust_roots:
        None or a list of trust anchor certificates/byte strings.  Only used
        when validation_context is None.

    :param check_chain:
        A bool - if path validation should be attempted

    :param moment:
        None or a timezone-aware datetime passed to ValidationContext() when a
        context is constructed

    :param context_kwargs:
        None or a dict of additional ValidationContext() keyword arguments

    :return:
        A certvalidator.review.ReviewReport object
    """

    if not isinstance(end_entity_cert, x509.Certificate):
        if not isinstance(end_entity_cert, byte_cls):
            raise TypeError(pretty_message(
                '''
                end_entity_cert must be a byte string or an
                asn1crypto.x509.Certificate object, not %s
                ''',
                type_name(end_entity_cert)
            ))
        if pem.detect(end_entity_cert):
            _, _, end_entity_cert = pem.unarmor(end_entity_cert)
        end_entity_cert = x509.Certificate.load(end_entity_cert)

    if intermediate_certs is not None and not isinstance(intermediate_certs, list):
        intermediate_certs = list(intermediate_certs)
    if trust_roots is not None and not isinstance(trust_roots, list):
        trust_roots = list(trust_roots)

    if validation_context is None:
        validation_context_kwargs = dict(context_kwargs or {})
        if moment is not None:
            validation_context_kwargs['moment'] = moment
        validation_context = ValidationContext(
            trust_roots=trust_roots,
            other_certs=intermediate_certs,
            **validation_context_kwargs
        )
    elif not isinstance(validation_context, ValidationContext):
        raise TypeError(pretty_message(
            '''
            validation_context must be an instance of
            certvalidator.context.ValidationContext, not %s
            ''',
            type_name(validation_context)
        ))
    elif intermediate_certs:
        for cert in intermediate_certs:
            validation_context.certificate_registry.add_other_cert(cert)

    paths = validation_context.certificate_registry.build_paths(end_entity_cert)
    if not paths:
        raise PathBuildingError(pretty_message(
            '''
            Unable to build a certificate path for the end-entity certificate
            '''
        ))

    selected_path = paths[0]
    selected_error = None
    selected_valid = None

    if check_chain:
        selected_valid = False
        for candidate_path in paths:
            try:
                validate_path(validation_context, candidate_path)
                selected_path = candidate_path
                selected_valid = True
                selected_error = None
                break
            except ValidationError as exception:
                if selected_error is None:
                    selected_error = str_cls(exception)

    report = review_path(
        validation_context,
        selected_path,
        candidates=candidates,
        check_chain=False,
        **kwargs
    )

    if check_chain:
        report.chain_checked = True
        report.chain_valid = selected_valid
        report.chain_error = selected_error
        report.chain = {
            'valid': selected_valid,
            'checked': True,
            'error': selected_error,
        }
        for candidate in report.candidates:
            candidate.chain_checked = True
            candidate.chain_valid = selected_valid
            candidate.chain_error = selected_error
            _apply_final_decision(candidate)
        report.all_allowed = bool(report.candidates) and all(
            candidate.allowed for candidate in report.candidates
        )
        report.allowed = report.all_allowed

    return report


def review_chain(end_entity_cert, intermediate_certs=None, **kwargs):
    """
    Alias for review_certificate().
    """

    return review_certificate(end_entity_cert, intermediate_certs, **kwargs)


def review_validator(validator, candidates=None, key_usage=None,
                     extended_key_usage=None, extended_optional=False,
                     require_leaf_name='auto', check_leaf_names=None,
                     name_type=None, purpose=None, purposes=None,
                     names=None, candidate_names=None):
    """
    Reviews the path managed by a CertificateValidator instance.

    :param validator:
        A certvalidator.CertificateValidator object

    :return:
        A certvalidator.review.ReviewReport object
    """

    from . import CertificateValidator

    if not isinstance(validator, CertificateValidator):
        raise TypeError(pretty_message(
            '''
            validator must be an instance of
            certvalidator.CertificateValidator, not %s
            ''',
            type_name(validator)
        ))

    chain_valid = None
    chain_error = None
    path = None

    try:
        validator._validate_path()
        path = validator._path
        chain_valid = True
    except (ValidationError, PathBuildingError) as exception:
        chain_valid = False
        chain_error = str_cls(exception)
        try:
            paths = validator._context.certificate_registry.build_paths(validator._certificate)
            if paths:
                path = paths[0]
        except PathBuildingError:
            path = None

    if path is None:
        path = ValidationPath(validator._certificate)

    report = review_path(
        validator._context,
        path,
        candidates=candidates,
        key_usage=key_usage,
        extended_key_usage=extended_key_usage,
        extended_optional=extended_optional,
        name_type=name_type,
        purpose=purpose,
        purposes=purposes,
        check_chain=False,
        require_leaf_name=require_leaf_name,
        check_leaf_names=check_leaf_names,
        names=names,
        candidate_names=candidate_names
    )

    report.chain_checked = True
    report.chain_valid = chain_valid
    report.chain_error = chain_error
    report.chain = {
        'valid': chain_valid,
        'checked': True,
        'error': chain_error,
    }
    for candidate in report.candidates:
        candidate.chain_checked = True
        candidate.chain_valid = chain_valid
        candidate.chain_error = chain_error
        _apply_final_decision(candidate)
    report.all_allowed = bool(report.candidates) and all(
        candidate.allowed for candidate in report.candidates
    )
    report.allowed = report.all_allowed

    return report


def _coerce_path(path):
    """
    Accepts a ValidationPath or a list/tuple ordered from anchor to end entity.
    """

    if isinstance(path, ValidationPath):
        return path

    if isinstance(path, (list, tuple)):
        if not path:
            raise ValueError(pretty_message('path must contain at least one certificate'))
        if len(path) > 1:
            anchor_first = path[0].subject == path[1].issuer
            end_entity_first = path[0].issuer == path[1].subject
            if end_entity_first and not anchor_first:
                path = list(reversed(path))
        output = ValidationPath(path[0])
        for cert in path[1:]:
            output.append(cert)
        return output

    raise TypeError(pretty_message(
        '''
        path must be a certvalidator.path.ValidationPath object or a list/tuple
        of certificates, not %s
        ''',
        type_name(path)
    ))


def _usage_set(value, variable_name):
    """
    Normalizes a usage argument to a set of unicode strings.
    """

    if value is None:
        return set()
    if isinstance(value, byte_cls):
        value = value.decode('utf-8')
    if isinstance(value, str_cls):
        return set([value])
    if isinstance(value, (list, tuple, set, frozenset)):
        output = set()
        for item in value:
            if isinstance(item, byte_cls):
                item = item.decode('utf-8')
            if not isinstance(item, str_cls):
                raise TypeError(pretty_message(
                    '''
                    %s must contain only unicode strings, not %s
                    ''',
                    variable_name,
                    type_name(item)
                ))
            output.add(item)
        return output
    raise TypeError(pretty_message(
        '''
        %s must be a unicode string, list, tuple or set, not %s
        ''',
        variable_name,
        type_name(value)
    ))


def _normalize_name_type(value):
    if value is None:
        return None
    if isinstance(value, byte_cls):
        value = value.decode('utf-8')
    if not isinstance(value, str_cls):
        raise TypeError(pretty_message(
            '''
            name_type must be a unicode string, not %s
            ''',
            type_name(value)
        ))
    normalized = value.lower().replace('-', '_').replace(' ', '_')
    normalized = _NAME_TYPE_ALIASES.get(normalized, normalized)
    if normalized not in _NAME_TYPES:
        raise ValueError(pretty_message(
            '''
            name_type must be one of %s, not %s
            ''',
            ', '.join(sorted(_NAME_TYPES)),
            repr(value)
        ))
    return normalized


def _infer_name_type(value):
    """
    Infers the GeneralName type for a caller-provided value.
    """

    if isinstance(value, x509.Name):
        return 'directory_name'
    if isinstance(value, x509.GeneralName):
        return value.name
    if isinstance(value, byte_cls):
        value = value.decode('utf-8')
    if not isinstance(value, str_cls):
        return 'directory_name'

    text = value.strip()
    lower = text.lower()
    for prefix, name_type in [
            ('dns:', 'dns_name'),
            ('email:', 'rfc822_name'),
            ('rfc822:', 'rfc822_name'),
            ('uri:', 'uniform_resource_identifier'),
            ('url:', 'uniform_resource_identifier'),
            ('ip:', 'ip_address'),
            ('dir:', 'directory_name')]:
        if lower.startswith(prefix):
            return name_type

    if '@' in text and '://' not in text:
        return 'rfc822_name'
    if '://' in text:
        return 'uniform_resource_identifier'
    if _is_ip_address(text):
        return 'ip_address'
    return 'dns_name'


def _strip_name_prefix(value, name_type):
    if not isinstance(value, str_cls):
        return value
    text = value.strip()
    prefixes = {
        'dns_name': ('dns:',),
        'rfc822_name': ('email:', 'rfc822:'),
        'uniform_resource_identifier': ('uri:', 'url:'),
        'ip_address': ('ip:',),
        'directory_name': ('dir:',),
    }
    for prefix in prefixes.get(name_type, ()):
        if text.lower().startswith(prefix):
            return text[len(prefix):].strip()
    return text


def _normalize_candidates(candidates, end_entity_cert, global_key_usage,
                          global_eku, global_name_type):
    """
    Converts the accepted candidate forms into a list of dicts with stable
    keys for the review loop.
    """

    if candidates is None:
        output = []
        for name, name_type in _certificate_names(end_entity_cert):
            output.append({
                'candidate': name,
                'name': name,
                'name_type': name_type,
                'key_usage': set(global_key_usage),
                'extended_key_usage': set(global_eku),
                'require_leaf_name': None,
            })
        return output

    if isinstance(candidates, (str_cls, byte_cls, x509.Name, x509.GeneralName)) or isinstance(candidates, dict):
        candidates = [candidates]

    if not isinstance(candidates, (list, tuple)):
        raise TypeError(pretty_message(
            '''
            candidates must be a string, dict, list or tuple, not %s
            ''',
            type_name(candidates)
        ))

    output = []
    for item in candidates:
        candidate = {
            'candidate': item,
            'name': None,
            'name_type': None,
            'key_usage': set(global_key_usage),
            'extended_key_usage': set(global_eku),
            'require_leaf_name': None,
        }

        if isinstance(item, dict):
            name = item.get('name')
            if name is None:
                name = item.get('value')
            if name is None:
                name = item.get('hostname')
            if name is None:
                name = item.get('dns_name')
            if name is None:
                name = item.get('subject')
            if name is None:
                raise ValueError(pretty_message(
                    '''
                    candidate dict must contain a name, value, hostname, dns_name
                    or subject key
                    '''
                ))
            candidate['candidate'] = item
            candidate['name'] = name
            candidate['name_type'] = item.get('name_type', item.get('type', item.get('general_name_type')))
            if 'key_usage' in item:
                candidate['key_usage'] = _usage_set(item['key_usage'], 'key_usage')
            if 'extended_key_usage' in item:
                candidate['extended_key_usage'] = _usage_set(item['extended_key_usage'], 'extended_key_usage')
            candidate['extended_key_usage'] |= _usage_set(item.get('purposes'), 'purposes')
            if item.get('purpose') is not None:
                if isinstance(item['purpose'], dict):
                    candidate['key_usage'] |= _usage_set(
                        item['purpose'].get('key_usage'),
                        'key_usage'
                    )
                    candidate['extended_key_usage'] |= _usage_set(
                        item['purpose'].get('extended_key_usage'),
                        'extended_key_usage'
                    )
                    candidate['extended_key_usage'] |= _usage_set(
                        item['purpose'].get('purposes'),
                        'purposes'
                    )
                else:
                    candidate['extended_key_usage'] |= _usage_set(
                        item['purpose'],
                        'purpose'
                    )
            if 'require_leaf_name' in item:
                candidate['require_leaf_name'] = bool(item['require_leaf_name'])

        elif isinstance(item, tuple):
            if len(item) == 2 and _looks_like_name_type(item[1]):
                candidate['name'] = item[0]
                candidate['name_type'] = item[1]
            elif len(item) == 2:
                candidate['name'] = item[0]
                candidate['extended_key_usage'] |= _usage_set(item[1], 'purpose')
            elif len(item) == 3:
                candidate['name_type'] = item[0]
                candidate['name'] = item[1]
                candidate['extended_key_usage'] |= _usage_set(item[2], 'purpose')
            else:
                raise ValueError(pretty_message(
                    '''
                    candidate tuples must contain (name, name_type),
                    (name, purpose) or (name_type, name, purpose)
                    '''
                ))

        elif isinstance(item, x509.GeneralName):
            candidate['name'] = item.native
            candidate['name_type'] = item.name

        else:
            candidate['name'] = item

        candidate['name_type'] = _normalize_name_type(
            candidate['name_type'] if candidate['name_type'] is not None else global_name_type
        )
        if candidate['name_type'] is None:
            candidate['name_type'] = _infer_name_type(candidate['name'])
        candidate['name'] = _strip_name_prefix(candidate['name'], candidate['name_type'])
        output.append(candidate)

    return output


def _any_candidate_leaf_matches(cert, candidates):
    for candidate in candidates:
        _, matched, _ = _evaluate_leaf_name(
            cert,
            candidate['name'],
            candidate['name_type']
        )
        if matched:
            return True
    return False


def _looks_like_name_type(value):
    try:
        _normalize_name_type(value)
        return True
    except (TypeError, ValueError):
        return False


def _collect_name_constraints(path):
    """
    Extracts every permitted/excluded subtree from the path and records whether
    the subtree is an initialization input or a step 2b narrowing input.
    """

    output = []
    last_index = len(path) - 1
    for index, cert in enumerate(path):
        constraints = cert.name_constraints_value
        if not constraints:
            continue
        role = _cert_role(index, last_index)
        step = '2b'
        source_step = '1b' if index == 0 else '2b'
        phase = 'basic_certificate_processing'

        for section, rule in [
                ('permitted_subtrees', 'permitted_subtree'),
                ('excluded_subtrees', 'excluded_subtree')]:
            subtrees = constraints[section]
            if not subtrees:
                continue
            for subtree in subtrees:
                base = subtree['base']
                minimum = subtree['minimum'].native
                maximum = subtree['maximum'].native
                output.append(NameConstraintRule(
                    rule,
                    base,
                    minimum,
                    maximum,
                    index,
                    role,
                    cert.subject.human_friendly,
                    step,
                    source_step,
                    '2c',
                    phase
                ))
    return output


def _review_candidate(validation_context, path, candidate, constraints,
                      chain_valid, chain_checked, chain_error,
                      extended_optional, require_leaf_name):
    name = candidate['name']
    name_type = candidate['name_type']
    key_usage = candidate['key_usage']
    extended_key_usage = candidate['extended_key_usage']
    if require_leaf_name is None or candidate.get('require_leaf_name') is not None:
        require_leaf_name = bool(candidate.get('require_leaf_name'))

    findings = []
    denial_reasons = []

    constraints_allowed, constraint_findings = _evaluate_name_constraints(
        name,
        name_type,
        constraints
    )
    findings.extend(constraint_findings)
    if not constraints_allowed:
        denial_reasons.append('name is outside the path name constraints')

    leaf_checked, leaf_allowed, leaf_findings = _evaluate_leaf_name(
        path[-1],
        name,
        name_type
    )
    findings.extend(leaf_findings)
    if require_leaf_name and not leaf_allowed:
        denial_reasons.append('name is not present in the end-entity certificate')

    purpose_allowed, purpose_checked, purpose_findings, missing_ku, missing_eku = _evaluate_purpose(
        validation_context,
        path,
        key_usage,
        extended_key_usage,
        extended_optional
    )
    findings.extend(purpose_findings)
    if purpose_checked and not purpose_allowed:
        denial_reasons.append('requested purpose is not authorized by the path')

    name_allowed = constraints_allowed
    if require_leaf_name and not leaf_allowed:
        name_allowed = False

    allowed = name_allowed and purpose_allowed
    if chain_checked and chain_valid is False:
        allowed = False
        denial_reasons.insert(0, 'certificate path is not valid')

    if allowed:
        reason = 'all requested name and purpose checks passed'
    else:
        reason = '; '.join(denial_reasons) if denial_reasons else 'checks did not pass'

    return CandidateReview(
        candidate=candidate['candidate'],
        name=name,
        name_type=name_type,
        key_usage=set(key_usage),
        extended_key_usage=set(extended_key_usage),
        chain_valid=chain_valid,
        chain={
            'valid': chain_valid,
            'checked': chain_checked,
            'error': chain_error,
        },
        path_valid=chain_valid,
        chain_checked=chain_checked,
        chain_error=chain_error,
        constraints_allowed=constraints_allowed,
        name_constraints_allowed=constraints_allowed,
        path_name_allowed=constraints_allowed,
        leaf_name_checked=leaf_checked,
        leaf_name_allowed=leaf_allowed,
        name_allowed=name_allowed,
        purpose_checked=purpose_checked,
        purpose_allowed=purpose_allowed,
        purpose_granted=purpose_allowed,
        usage_allowed=purpose_allowed,
        allowed=allowed,
        status='allowed' if allowed else 'denied',
        conclusion='allowed' if allowed else 'denied',
        decision='allowed' if allowed else 'denied',
        verdict='allowed' if allowed else 'denied',
        reason=reason,
        denial_reasons=denial_reasons,
        missing_key_usage=sorted(missing_ku),
        missing_extended_key_usage=sorted(missing_eku),
        findings=findings
    )


def _apply_final_decision(candidate):
    """
    Recomputes the final decision after a caller overrides chain status, which
    happens in review_certificate()/review_validator() when the path was
    selected before the candidate review.
    """

    denial_reasons = list(candidate.denial_reasons or [])
    if candidate.chain_checked and candidate.chain_valid is False:
        allowed = False
        if 'certificate path is not valid' not in denial_reasons:
            denial_reasons.insert(0, 'certificate path is not valid')
    else:
        allowed = bool(candidate.name_allowed and candidate.purpose_allowed)

    candidate.allowed = allowed
    candidate.status = 'allowed' if allowed else 'denied'
    candidate.conclusion = candidate.status
    candidate.decision = candidate.status
    candidate.verdict = candidate.status
    candidate.path_valid = candidate.chain_valid
    candidate.chain = {
        'valid': candidate.chain_valid,
        'checked': candidate.chain_checked,
        'error': candidate.chain_error,
    }
    candidate.denial_reasons = denial_reasons
    if allowed:
        candidate.reason = 'all requested name and purpose checks passed'
    else:
        candidate.reason = '; '.join(denial_reasons) if denial_reasons else 'checks did not pass'


def _evaluate_name_constraints(name, name_type, constraints):
    """
    Applies all name constraints to one candidate.  Permitted subtrees from the
    same certificate are alternatives (OR); permitted sets from different
    certificates narrow each other (AND).  Excluded subtrees are always fatal
    when matched.
    """

    findings = []
    permitted_groups = {}
    denied = False

    for rule in constraints:
        finding = Finding(
            kind='name_constraint',
            rule=rule.rule,
            step=rule.step,
            phase=rule.phase,
            outcome='not_applicable',
            applied_at_step=rule.applied_at_step,
            source_step=rule.source_step,
            name_type=rule.name_type,
            value=rule.value,
            cert_index=rule.cert_index,
            cert_role=rule.cert_role,
            cert_subject=rule.cert_subject,
            derived_from=rule.source,
            detail='candidate name type does not match this constraint'
        )

        if rule.name_type != name_type:
            findings.append(finding)
            continue

        matched = rule.matches(name)
        if rule.rule == 'excluded_subtree':
            finding.outcome = 'violated' if matched else 'satisfied'
            finding.detail = (
                'candidate is inside an excluded subtree'
                if matched else
                'candidate is outside the excluded subtree'
            )
            if matched:
                denied = True
        else:
            finding.outcome = 'matched' if matched else 'not_matched'
            finding.detail = (
                'candidate is inside the permitted subtree'
                if matched else
                'candidate is outside this permitted subtree'
            )
            group = permitted_groups.setdefault(rule.cert_index, [])
            group.append((rule, matched))
        findings.append(finding)

    for cert_index in sorted(permitted_groups):
        rules = permitted_groups[cert_index]
        matched_any = any(matched for _, matched in rules)
        rule = rules[0][0]
        findings.append(Finding(
            kind='name_constraint_set',
            rule='permitted_subtrees',
            step='2c',
            phase='basic_certificate_processing',
            outcome='satisfied' if matched_any else 'violated',
            applied_at_step='2c',
            source_step=rule.source_step,
            name_type=rule.name_type,
            value=[item.value for item, _ in rules],
            cert_index=cert_index,
            cert_role=rule.cert_role,
            cert_subject=rule.cert_subject,
            derived_from='name_constraints',
            detail=(
                'permitted subtree set is satisfied'
                if matched_any else
                'candidate matched no permitted subtree in this set'
            )
        ))
        if not matched_any:
            denied = True

    return (not denied), findings


def _evaluate_leaf_name(cert, name, name_type):
    """
    Reports whether one candidate is an identity in the end-entity certificate.
    This is informational unless require_leaf_name is True or auto mode chose
    to enforce it.
    """

    matched = False
    detail = 'candidate identity is not compared for this name type'
    value = _display_name(name)

    try:
        if name_type in set(['dns_name', 'ip_address']):
            matched = cert.is_valid_domain_ip(value)
            detail = (
                'candidate is covered by the end-entity certificate'
                if matched else
                'candidate is not covered by the end-entity certificate'
            )
        elif name_type == 'rfc822_name':
            matched = _san_contains(cert, 'rfc822_name', value)
            detail = (
                'candidate email is present in subjectAltName'
                if matched else
                'candidate email is absent from subjectAltName'
            )
        elif name_type == 'uniform_resource_identifier':
            matched = _san_contains(cert, 'uniform_resource_identifier', value)
            detail = (
                'candidate URI is present in subjectAltName'
                if matched else
                'candidate URI is absent from subjectAltName'
            )
        elif name_type == 'directory_name':
            candidate_name = _as_name(name)
            matched = candidate_name is not None and _name_components(candidate_name) == _name_components(cert.subject)
            detail = (
                'candidate directory name equals the subject'
                if matched else
                'candidate directory name differs from the subject'
            )
        elif name_type == 'registered_id':
            matched = _san_contains(cert, 'registered_id', value)
            detail = (
                'candidate registered ID is present in subjectAltName'
                if matched else
                'candidate registered ID is absent from subjectAltName'
            )
    except (UnicodeError, ValueError):
        matched = False
        detail = 'candidate could not be normalized for certificate identity matching'

    return True, matched, [Finding(
        kind='leaf_name',
        rule='certificate_identity',
        step='4f',
        phase='application_usage',
        outcome='satisfied' if matched else 'not_matched',
        applied_at_step='4f',
        source_step='4f',
        name_type=name_type,
        value=value,
        cert_index=-1,
        cert_role='end_entity',
        cert_subject=cert.subject.human_friendly,
        derived_from='subject_alt_name',
        detail=detail
    )]


def _evaluate_purpose(validation_context, path, key_usage, extended_key_usage,
                      extended_optional):
    """
    Evaluates key usage and EKU for the requested purpose.  The result is
    independent of name constraints and path validity.
    """

    findings = []
    missing_key_usage = set()
    missing_extended_key_usage = set()
    last_index = len(path) - 1
    purpose_checked = bool(key_usage or extended_key_usage)

    for index in range(0, len(path)):
        cert = path[index]
        role = _cert_role(index, last_index)
        whitelisted = validation_context is not None and validation_context.is_whitelisted(cert)

        if index < last_index:
            if cert.key_usage_value:
                actual_key_usage = set(cert.key_usage_value.native)
                can_sign = 'key_cert_sign' in actual_key_usage
            else:
                actual_key_usage = None
                can_sign = True
            if not can_sign:
                findings.append(Finding(
                    kind='key_usage',
                    rule='ca_key_cert_sign',
                    step='3n',
                    phase='prepare_for_next_certificate',
                    outcome='violated',
                    applied_at_step='3n',
                    source_step='3n',
                    cert_index=index,
                    cert_role=role,
                    cert_subject=cert.subject.human_friendly,
                    derived_from='key_usage',
                    required=['key_cert_sign'],
                    actual=sorted(actual_key_usage),
                    missing=['key_cert_sign'],
                    detail='CA certificate is not allowed to sign certificates'
                ))
            else:
                findings.append(Finding(
                    kind='key_usage',
                    rule='ca_key_cert_sign',
                    step='3n',
                    phase='prepare_for_next_certificate',
                    outcome='satisfied' if actual_key_usage is not None else 'not_present',
                    applied_at_step='3n',
                    source_step='3n',
                    cert_index=index,
                    cert_role=role,
                    cert_subject=cert.subject.human_friendly,
                    derived_from='key_usage',
                    required=['key_cert_sign'],
                    actual=sorted(actual_key_usage) if actual_key_usage is not None else None,
                    missing=[],
                    detail=(
                        'CA key usage permits certificate signing'
                        if actual_key_usage is not None else
                        'CA key usage extension is absent; signing is not restricted'
                    )
                ))

        if not extended_key_usage:
            continue

        # A CA without an EKU extension does not restrict purposes.  Only
        # record an EKU finding for certificates that actually carry a
        # restriction, or for the end entity where absence itself matters.
        if index < last_index and not cert.extended_key_usage_value:
            continue

        required = _normalize_eku_set(extended_key_usage)
        actual = None
        if cert.extended_key_usage_value:
            actual = set(cert.extended_key_usage_value.native)
            if 'any_extended_key_usage' in actual:
                missing = set()
            else:
                missing = required - _normalize_eku_set(actual)
        elif index == last_index and extended_optional:
            if whitelisted:
                missing = set()
            else:
                missing = set()
        elif index == last_index:
            missing = required
        else:
            missing = set()

        if whitelisted:
            missing = set()

        if index == last_index:
            step = '4f'
            phase = 'application_usage'
        else:
            step = '3g'
            phase = 'prepare_for_next_certificate'

        if cert.extended_key_usage_value:
            detail = 'certificate EKU narrows the permitted purposes'
        elif index == last_index and extended_optional:
            detail = 'end-entity EKU is absent and optional'
        elif index == last_index:
            detail = 'end-entity EKU is absent'
        else:
            detail = 'CA certificate has no EKU restriction'

        findings.append(Finding(
            kind='extended_key_usage',
            rule='certificate_eku',
            step=step,
            phase=phase,
            outcome='satisfied' if not missing else 'violated',
            applied_at_step=step,
            source_step=step,
            cert_index=index,
            cert_role=role,
            cert_subject=cert.subject.human_friendly,
            derived_from='extended_key_usage',
            required=sorted(required),
            actual=sorted(actual) if actual is not None else None,
            missing=sorted(missing),
            detail=detail
        ))

        if missing:
            missing_extended_key_usage |= missing

    if key_usage:
        ee_cert = path[-1]
        whitelisted = validation_context is not None and validation_context.is_whitelisted(ee_cert)
        actual_ku = set()
        if ee_cert.key_usage_value:
            actual_ku = set(ee_cert.key_usage_value.native)
        missing_ku = set(key_usage) - actual_ku
        if whitelisted:
            missing_ku = set()
        if missing_ku:
            missing_key_usage |= missing_ku
        findings.append(Finding(
            kind='key_usage',
            rule='end_entity_key_usage',
            step='4f',
            phase='application_usage',
            outcome='satisfied' if not missing_ku else 'violated',
            applied_at_step='4f',
            source_step='4f',
            cert_index=last_index,
            cert_role='end_entity',
            cert_subject=ee_cert.subject.human_friendly,
            derived_from='key_usage',
            required=sorted(key_usage),
            actual=sorted(actual_ku) if ee_cert.key_usage_value else None,
            missing=sorted(missing_ku),
            detail=(
                'end-entity key usage satisfies the requested purpose'
                if not missing_ku else
                'end-entity key usage is missing requested purposes'
            )
        ))

    purpose_allowed = not missing_key_usage and not missing_extended_key_usage
    return (
        purpose_allowed,
        purpose_checked,
        findings,
        missing_key_usage,
        missing_extended_key_usage
    )


def _normalize_eku_set(values):
    output = set()
    for value in values:
        if isinstance(value, byte_cls):
            value = value.decode('utf-8')
        if value in _EKU_NAME_TO_OID:
            output.add(value)
        elif value in _EKU_OID_TO_NAME:
            output.add(_EKU_OID_TO_NAME[value])
        else:
            output.add(value)
    return output


def _is_eku_value(value):
    if value in _EKU_NAME_TO_OID:
        return True
    if value in _EKU_OID_TO_NAME:
        return True
    return bool(re.match(r'^\d+(?:\.\d+)+$', value))


def _matches_constraint(base, value, minimum, maximum):
    name_type = base.name
    native = base.native

    try:
        if name_type == 'dns_name':
            return _match_dns(value, native)

        if name_type == 'rfc822_name':
            return _match_email(value, native)

        if name_type == 'uniform_resource_identifier':
            return _match_uri(value, native)

        if name_type == 'ip_address':
            return _match_ip(value, native)

        if name_type == 'directory_name':
            candidate_name = _as_name(value)
            if candidate_name is None:
                return False
            return _match_directory_name(candidate_name, base.chosen, minimum, maximum)

        if name_type == 'registered_id':
            return str_cls(value).strip() == str_cls(native).strip()

        if name_type == 'other_name':
            return _display_name(value) == _display_name(native)
    except (UnicodeError, ValueError, TypeError):
        return False

    return False


def _match_dns(value, constraint):
    candidate = _normalize_dns(_display_name(value))
    constrained = _normalize_dns(constraint)
    if not candidate or not constrained:
        return False
    if constrained.startswith('.'):
        base = constrained[1:]
        return bool(base) and candidate != base and candidate.endswith('.' + base)
    return candidate == constrained or candidate.endswith('.' + constrained)


def _match_email(value, constraint):
    candidate = _display_name(value).strip().lower()
    constrained = str_cls(constraint).strip().lower()
    if not candidate or not constrained:
        return False

    if '@' in constrained:
        return candidate == constrained

    if '@' not in candidate:
        return _match_dns(candidate, constrained)

    _, host = candidate.rsplit('@', 1)
    return _match_dns(host, constrained)


def _match_uri(value, constraint):
    candidate_host = _uri_host(_display_name(value))
    constrained = str_cls(constraint).strip()
    if '://' in constrained:
        constrained = _uri_host(constrained)
    if not candidate_host or not constrained:
        return False
    return _match_dns(candidate_host, constrained)


def _match_ip(value, constraint):
    address = _display_name(value).strip().split('/', 1)[0]
    constrained = str_cls(constraint).strip()
    if '/' in constrained:
        network, prefix = constrained.split('/', 1)
        prefix = int(prefix)
    else:
        network = constrained
        prefix = None

    family, address_bytes = _ip_bytes(address)
    network_family, network_bytes = _ip_bytes(network)
    if family is None or network_family != family:
        return False
    if prefix is None:
        prefix = len(network_bytes) * 8

    if prefix < 0 or prefix > len(network_bytes) * 8:
        return False

    full_bytes, remaining_bits = divmod(prefix, 8)
    if address_bytes[:full_bytes] != network_bytes[:full_bytes]:
        return False
    if remaining_bits == 0:
        return True
    mask = (0xff << (8 - remaining_bits)) & 0xff
    return (address_bytes[full_bytes] & mask) == (network_bytes[full_bytes] & mask)


def _match_directory_name(candidate, constraint, minimum, maximum):
    candidate_components = _name_components(candidate)
    constraint_components = _name_components(constraint)
    if not constraint_components:
        return True
    if len(candidate_components) < len(constraint_components):
        return False
    if candidate_components[:len(constraint_components)] != constraint_components:
        return False

    extra = len(candidate_components) - len(constraint_components)
    if minimum is not None and extra < minimum:
        return False
    if maximum is not None and extra > maximum:
        return False
    return True


def _as_name(value):
    if isinstance(value, x509.Name):
        return value
    if isinstance(value, dict):
        try:
            return x509.Name.build(value)
        except (TypeError, ValueError):
            return None
    if isinstance(value, byte_cls):
        value = value.decode('utf-8')
    if isinstance(value, str_cls):
        text = value.strip()
        if text.lower().startswith('dir:'):
            text = text[4:].strip()
        if text.startswith('/'):
            parts = [part for part in text.split('/') if part]
            values = []
            for part in parts:
                if '=' in part:
                    key, val = part.split('=', 1)
                    values.append((key, val))
            try:
                return x509.Name.build(dict(values))
            except (TypeError, ValueError):
                return None
    return None


def _name_components(name):
    output = []
    for rdn in name.chosen:
        for attribute in rdn:
            output.append((
                attribute['type'].native,
                _normalize_text(attribute['value'].native)
            ))
    return output


def _normalize_text(value):
    if isinstance(value, byte_cls):
        value = value.decode('utf-8')
    return str_cls(value).strip().lower()


def _normalize_dns(value):
    value = str_cls(value).strip().lower()
    if value.endswith('.'):
        value = value[:-1]
    try:
        return value.encode('idna').decode('ascii')
    except (UnicodeError, ValueError):
        return value


def _uri_host(value):
    text = str_cls(value).strip()
    if '://' not in text:
        return text.split('/', 1)[0]
    try:
        return urlsplit(text).hostname or ''
    except ValueError:
        return ''


def _is_ip_address(value):
    text = str_cls(value).strip().split('/', 1)[0]
    if _IPV4_RE.match(text):
        return True
    return ':' in text and _ip_bytes(text)[0] is not None


def _ip_bytes(value):
    text = str_cls(value).strip()
    family = socket.AF_INET6 if ':' in text else socket.AF_INET
    try:
        return family, socket.inet_pton(family, text)
    except (socket.error, ValueError):
        return None, None


def _general_name_text(base):
    if base.name == 'directory_name':
        return base.chosen.human_friendly
    return _display_name(base.native)


def _display_name(value):
    if isinstance(value, x509.Name):
        return value.human_friendly
    if isinstance(value, x509.GeneralName):
        return _display_name(value.native)
    if isinstance(value, byte_cls):
        return value.decode('utf-8')
    return str_cls(value)


def _cert_role(index, last_index):
    if index == 0:
        return 'trust_anchor'
    if index == last_index:
        return 'end_entity'
    return 'intermediate %s' % index


def _san_contains(cert, name_type, value):
    if not cert.subject_alt_name_value:
        return False
    expected = _normalize_text(value)
    for general_name in cert.subject_alt_name_value:
        if general_name.name != name_type:
            continue
        if _normalize_text(general_name.native) == expected:
            return True
    return False


def _certificate_names(cert):
    output = []
    if cert.subject_alt_name_value:
        for general_name in cert.subject_alt_name_value:
            if general_name.name in set([
                    'dns_name',
                    'rfc822_name',
                    'uniform_resource_identifier',
                    'ip_address',
                    'directory_name',
                    'registered_id']):
                output.append((general_name.native, general_name.name))
    if not output:
        for rdn in cert.subject.chosen:
            for attribute in rdn:
                if attribute['type'].native == 'common_name':
                    value = attribute['value'].native
                    output.append((value, _infer_name_type(value)))
    return output


def _path_summary(path):
    if path is None:
        return []
    last_index = len(path) - 1
    output = []
    for index, cert in enumerate(path):
        output.append({
            'index': index,
            'role': _cert_role(index, last_index),
            'subject': cert.subject.human_friendly,
            'issuer': cert.issuer.human_friendly,
            'serial_number': cert.serial_number,
            'sha256': cert.sha256.hex() if hasattr(cert.sha256, 'hex') else cert.sha256_fingerprint,
        })
    return output


def _finding_to_dict(finding):
    if isinstance(finding, dict):
        return finding
    return finding.as_dict()


def _rule_to_dict(rule):
    if isinstance(rule, dict):
        return rule
    return rule.as_dict()


audit_path = review_path
audit_certificate = review_certificate
audit_chain = review_chain
audit_names = review_path
review = review_path
review_names = review_path
review_path_names = review_path


__all__ = [
    'CandidateReview',
    'Finding',
    'NameConstraintRule',
    'ReviewReport',
    'audit_certificate',
    'audit_chain',
    'audit_names',
    'audit_path',
    'review',
    'review_certificate',
    'review_chain',
    'review_names',
    'review_path',
    'review_path_names',
    'review_validator',
]
