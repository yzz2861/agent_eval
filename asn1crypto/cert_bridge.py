# coding: utf-8

"""
An explicit bridge between parsed X.509 certificate extensions and local
business-purpose authorization decisions.

Code that consumes asn1crypto certificates often maps extension fields
directly onto business permissions, and silently falls back to a previous
default when an extension is not understood or only partially parsed. This
module replaces that implicit fallback with an explicit three-way
distinction:

 - ExtensionDisposition.UNDERSTOOD_FORBIDDEN - the extension was fully
   parsed and understood, but its semantics forbid the requested business
   purpose
 - ExtensionDisposition.PRESERVED_UNKNOWN - the extension OID is not
   recognized by asn1crypto; the raw value is preserved in the generic
   ASN.1 structures but is never interpreted
 - ExtensionDisposition.PARSE_INCOMPLETE - the extension is recognized,
   but its value could not be fully parsed and validated

A fourth, positive state - ExtensionDisposition.UNDERSTOOD_PERMITTED -
exists so that an allow decision is always the result of an explicit
evaluation, never a silent default.

The original x509.Extension objects are left untouched, so generic data
structures remain available, while CertificateExtensionBridge.authorize()
denies any business purpose whose inputs are uncertain.
"""

from __future__ import unicode_literals, division, absolute_import, print_function

from . import parser, x509

__all__ = [
    'AuthorizationDecision',
    'BridgedExtension',
    'CertificateExtensionBridge',
    'ExtensionDisposition',
    'ExtensionEvaluation',
    'PurposePolicy',
]


class ExtensionDisposition(object):
    """
    The explicit outcomes of bridging one certificate extension into a
    business-purpose decision
    """

    # Fully parsed and evaluated; does not stand in the way of the purpose
    UNDERSTOOD_PERMITTED = 'understood_permitted'
    # Fully parsed, but its semantics forbid the requested purpose
    UNDERSTOOD_FORBIDDEN = 'understood_forbidden'
    # OID not recognized; raw value preserved, never interpreted
    PRESERVED_UNKNOWN = 'preserved_unknown'
    # OID recognized, but the value could not be fully parsed
    PARSE_INCOMPLETE = 'parse_incomplete'

    ALL = frozenset([
        UNDERSTOOD_PERMITTED,
        UNDERSTOOD_FORBIDDEN,
        PRESERVED_UNKNOWN,
        PARSE_INCOMPLETE,
    ])


class BridgedExtension(object):
    """
    One certificate extension carried across the bridge: the generic ASN.1
    structure is preserved as-is, and the understanding of the value is
    made explicit instead of being assumed.
    """

    # The original x509.Extension object, untouched
    extension = None

    # Unicode string of the dotted OID of the extension
    oid = None

    # Unicode string of the asn1crypto name for the extension, or the
    # dotted OID when asn1crypto has no name for it
    name = None

    # Bool - the critical flag of the extension
    critical = None

    # Byte string - the raw DER-encoded extn_value contents, always kept
    raw = None

    # One of ExtensionDisposition.PRESERVED_UNKNOWN,
    # ExtensionDisposition.PARSE_INCOMPLETE or
    # ExtensionDisposition.UNDERSTOOD_PERMITTED (the latter meaning only
    # "understood" at this stage - purpose permission is decided by
    # CertificateExtensionBridge.authorize())
    understanding = None

    # The parsed Asn1Value object when understanding is
    # ExtensionDisposition.UNDERSTOOD_PERMITTED, otherwise None
    parsed = None

    # The native Python value when understood, otherwise None
    native = None

    # Unicode string describing the parse failure when understanding is
    # ExtensionDisposition.PARSE_INCOMPLETE, otherwise None
    error = None

    def __init__(self, extension):
        """
        :param extension:
            An asn1crypto.x509.Extension object
        """

        if not isinstance(extension, x509.Extension):
            raise TypeError('extension must be an asn1crypto.x509.Extension object')

        self.extension = extension
        self.oid = extension['extn_id'].dotted
        self.name = extension['extn_id'].native
        self.critical = bool(extension['critical'].native)

        if self.name not in x509.Extension._oid_specs:
            self.raw = extension['extn_value'].contents
            self.understanding = ExtensionDisposition.PRESERVED_UNKNOWN
            return

        try:
            extn_value = self.extension['extn_value']
            self.raw = extn_value.contents
            self.parsed = extn_value.parsed
            # Force full materialization so that semantic problems (e.g.
            # truncated children) surface here instead of downstream
            self.native = self.parsed.native
        except Exception as e:
            self.parsed = None
            self.native = None
            self.raw = self._recover_raw(extension)
            self.error = '%s: %s' % (type(e).__name__, e)
            self.understanding = ExtensionDisposition.PARSE_INCOMPLETE
            return

        self.understanding = ExtensionDisposition.UNDERSTOOD_PERMITTED

    @staticmethod
    def _recover_raw(extension):
        """
        Recovers the raw extn_value bytes of an extension whose value can
        not be parsed according to its spec, by re-parsing the extension
        generically without any OID-based nested spec.

        :param extension:
            An asn1crypto.x509.Extension object

        :return:
            A byte string of the raw extn_value contents, or None if even
            generic parsing fails
        """

        try:
            # The last child of the Extension sequence is always extn_value
            contents = parser.parse(extension.dump(), strict=True)[4]
            raw = None
            while contents:
                length = parser.peek(contents)
                raw = parser.parse(contents[:length])[4]
                contents = contents[length:]
            return raw
        except Exception:
            return None

    @property
    def is_understood(self):
        """
        :return:
            A bool - if the extension value was fully parsed and validated
        """

        return self.understanding == ExtensionDisposition.UNDERSTOOD_PERMITTED


class PurposePolicy(object):
    """
    An explicit statement of what a business purpose requires from a
    certificate. Anything the policy does not explicitly tolerate causes
    CertificateExtensionBridge.authorize() to deny the purpose.
    """

    # Unicode string naming the business purpose, used in decisions
    name = None

    # Set of unicode strings of key usage bit names that must be present
    required_key_usage = None

    # Set of unicode strings of extended key usage names or dotted OIDs
    # that must be present
    required_extended_key_usage = None

    # None for no constraint, True if the certificate must be a CA,
    # False if it must not be a CA
    require_ca = None

    # Set of unicode strings of extension names or dotted OIDs that must
    # not appear in the certificate for this purpose
    forbidden_extensions = None

    # Bool - set to True to explicitly tolerate non-critical extensions
    # whose OID is not recognized. Critical unrecognized extensions always
    # deny the purpose.
    tolerate_unrecognized = False

    # Bool - set to True to explicitly tolerate non-critical extensions
    # whose value could not be fully parsed. Critical incomplete extensions
    # always deny the purpose.
    tolerate_incomplete = False

    def __init__(self, name, required_key_usage=None, required_extended_key_usage=None,
                 require_ca=None, forbidden_extensions=None, tolerate_unrecognized=False,
                 tolerate_incomplete=False):
        """
        :param name:
            A unicode string naming the business purpose

        :param required_key_usage:
            A set of unicode strings of key usage bit names (e.g.
            "digital_signature") that the certificate key usage extension
            must contain

        :param required_extended_key_usage:
            A set of unicode strings of extended key usage names or dotted
            OIDs that the certificate extended key usage extension must
            contain

        :param require_ca:
            None for no constraint, True if the certificate must be a CA,
            False if it must not be a CA

        :param forbidden_extensions:
            A set of unicode strings of extension names or dotted OIDs
            that must not appear in the certificate for this purpose

        :param tolerate_unrecognized:
            A bool - explicitly tolerate non-critical extensions with an
            unrecognized OID. Defaults to False so that unknown input can
            never silently become a permission.

        :param tolerate_incomplete:
            A bool - explicitly tolerate non-critical extensions whose
            value could not be fully parsed. Defaults to False.
        """

        self.name = name
        self.required_key_usage = set(required_key_usage or [])
        self.required_extended_key_usage = set(required_extended_key_usage or [])
        self.require_ca = require_ca
        self.forbidden_extensions = set(forbidden_extensions or [])
        self.tolerate_unrecognized = bool(tolerate_unrecognized)
        self.tolerate_incomplete = bool(tolerate_incomplete)

    @property
    def _required_extension_names(self):
        """
        :return:
            A set of unicode strings of extension names that must be
            present and understood for this policy
        """

        required = set()
        if self.required_key_usage:
            required.add('key_usage')
        if self.required_extended_key_usage:
            required.add('extended_key_usage')
        if self.require_ca is True:
            required.add('basic_constraints')
        return required


class ExtensionEvaluation(object):
    """
    The outcome of evaluating one bridged extension against a purpose
    policy
    """

    # The BridgedExtension that was evaluated
    extension = None

    # One of the ExtensionDisposition values
    disposition = None

    # Unicode string explaining the disposition
    reason = None

    def __init__(self, extension, disposition, reason):
        self.extension = extension
        self.disposition = disposition
        self.reason = reason


class AuthorizationDecision(object):
    """
    The explicit result of bridging a certificate into a business-purpose
    authorization
    """

    # The PurposePolicy the decision was made for
    policy = None

    # Bool - True only when every evaluation explicitly permits the purpose
    permitted = None

    # Tuple of ExtensionEvaluation objects, one per certificate extension
    evaluations = None

    # Tuple of unicode strings - every reason the purpose was denied;
    # empty when permitted is True
    reasons = None

    def __init__(self, policy, evaluations, reasons):
        self.policy = policy
        self.evaluations = tuple(evaluations)
        self.reasons = tuple(reasons)
        self.permitted = len(self.reasons) == 0


class CertificateExtensionBridge(object):
    """
    Bridges the extensions of a certificate into explicit, per-extension
    understanding records and purpose authorization decisions.
    """

    # Tuple of BridgedExtension objects, in certificate order
    extensions = None

    def __init__(self, source):
        """
        :param source:
            An asn1crypto.x509.Certificate, asn1crypto.x509.TbsCertificate
            or asn1crypto.x509.Extensions object
        """

        if isinstance(source, x509.Certificate):
            extensions = source['tbs_certificate']['extensions']
        elif isinstance(source, x509.TbsCertificate):
            extensions = source['extensions']
        elif isinstance(source, x509.Extensions):
            extensions = source
        else:
            raise TypeError(
                'source must be an asn1crypto.x509.Certificate, '
                'asn1crypto.x509.TbsCertificate or asn1crypto.x509.Extensions '
                'object'
            )

        self.extensions = tuple(BridgedExtension(extension) for extension in extensions)

    def _find(self, name):
        """
        :param name:
            A unicode string of the extension name to look for

        :return:
            The first BridgedExtension with that name, or None
        """

        for extension in self.extensions:
            if extension.name == name:
                return extension
        return None

    def authorize(self, policy):
        """
        Evaluates every bridged extension against a business-purpose
        policy. The purpose is permitted only when every extension is
        explicitly accounted for - unrecognized or incompletely parsed
        input never falls back to a default permission.

        :param policy:
            A PurposePolicy object

        :return:
            An AuthorizationDecision object
        """

        if not isinstance(policy, PurposePolicy):
            raise TypeError('policy must be a PurposePolicy object')

        evaluations = []
        reasons = []

        for extension in self.extensions:
            evaluation = self._evaluate(extension, policy)
            evaluations.append(evaluation)
            if evaluation.disposition != ExtensionDisposition.UNDERSTOOD_PERMITTED:
                if evaluation.disposition == ExtensionDisposition.UNDERSTOOD_FORBIDDEN:
                    reasons.append(evaluation.reason)
                elif not self._is_tolerated(extension, policy):
                    reasons.append(evaluation.reason)

        for name in policy._required_extension_names:
            extension = self._find(name)
            if extension is None:
                reasons.append(
                    'purpose "%s" requires the %s extension, which is absent' % (policy.name, name)
                )
            elif not extension.is_understood:
                reasons.append(
                    'purpose "%s" requires the %s extension, which is %s' % (
                        policy.name,
                        name,
                        extension.understanding.replace('_', ' '),
                    )
                )

        return AuthorizationDecision(policy, evaluations, reasons)

    def _is_tolerated(self, extension, policy):
        """
        Determines if a not-fully-understood extension is explicitly
        tolerated by the policy. Critical extensions are never tolerated.

        :param extension:
            A BridgedExtension object

        :param policy:
            A PurposePolicy object

        :return:
            A bool
        """

        if extension.critical:
            return False
        if extension.understanding == ExtensionDisposition.PRESERVED_UNKNOWN:
            return policy.tolerate_unrecognized
        if extension.understanding == ExtensionDisposition.PARSE_INCOMPLETE:
            return policy.tolerate_incomplete
        return False

    def _evaluate(self, extension, policy):
        """
        :param extension:
            A BridgedExtension object

        :param policy:
            A PurposePolicy object

        :return:
            An ExtensionEvaluation object
        """

        if extension.understanding == ExtensionDisposition.PRESERVED_UNKNOWN:
            return ExtensionEvaluation(
                extension,
                ExtensionDisposition.PRESERVED_UNKNOWN,
                'extension %s is not recognized; raw value preserved but not '
                'interpreted (critical=%s)' % (extension.oid, extension.critical),
            )

        if extension.understanding == ExtensionDisposition.PARSE_INCOMPLETE:
            return ExtensionEvaluation(
                extension,
                ExtensionDisposition.PARSE_INCOMPLETE,
                'extension %s could not be fully parsed: %s' % (extension.name, extension.error),
            )

        if extension.name in policy.forbidden_extensions or extension.oid in policy.forbidden_extensions:
            return ExtensionEvaluation(
                extension,
                ExtensionDisposition.UNDERSTOOD_FORBIDDEN,
                'extension %s is understood but forbidden for purpose "%s"' % (
                    extension.name,
                    policy.name,
                ),
            )

        if extension.name == 'key_usage':
            missing = policy.required_key_usage - set(extension.native)
            if missing:
                return ExtensionEvaluation(
                    extension,
                    ExtensionDisposition.UNDERSTOOD_FORBIDDEN,
                    'key usage is missing %s required for purpose "%s"' % (
                        ', '.join(sorted(missing)),
                        policy.name,
                    ),
                )

        if extension.name == 'extended_key_usage':
            present = set(extension.native)
            missing = set()
            for required in policy.required_extended_key_usage:
                if required not in present and required not in self._eku_oids(extension):
                    missing.add(required)
            if missing:
                return ExtensionEvaluation(
                    extension,
                    ExtensionDisposition.UNDERSTOOD_FORBIDDEN,
                    'extended key usage is missing %s required for purpose "%s"' % (
                        ', '.join(sorted(missing)),
                        policy.name,
                    ),
                )

        if extension.name == 'basic_constraints' and policy.require_ca is not None:
            is_ca = bool(extension.native['ca'])
            if policy.require_ca and not is_ca:
                return ExtensionEvaluation(
                    extension,
                    ExtensionDisposition.UNDERSTOOD_FORBIDDEN,
                    'purpose "%s" requires a CA certificate' % policy.name,
                )
            if policy.require_ca is False and is_ca:
                return ExtensionEvaluation(
                    extension,
                    ExtensionDisposition.UNDERSTOOD_FORBIDDEN,
                    'purpose "%s" forbids a CA certificate' % policy.name,
                )

        return ExtensionEvaluation(
            extension,
            ExtensionDisposition.UNDERSTOOD_PERMITTED,
            'extension %s is understood and permitted for purpose "%s"' % (
                extension.name,
                policy.name,
            ),
        )

    @staticmethod
    def _eku_oids(extension):
        """
        :param extension:
            A BridgedExtension object for an extended key usage extension

        :return:
            A set of unicode strings of the dotted OIDs of each key purpose
        """

        return set(
            purpose.dotted for purpose in extension.extension['extn_value'].parsed
        )
