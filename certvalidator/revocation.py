# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

from datetime import timedelta

from asn1crypto import crl, ocsp


EVIDENCE_TYPE_OCSP = 'ocsp'
EVIDENCE_TYPE_CRL = 'crl'

STATUS_GOOD = 'good'
STATUS_REVOKED = 'revoked'
STATUS_UNKNOWN = 'unknown'

OVERALL_GOOD = 'good'
OVERALL_REVOKED = 'revoked'
OVERALL_CONFLICTING = 'conflicting'
OVERALL_UNKNOWN = 'unknown'


class RevocationEvidence(object):

    def __init__(self, evidence_type, identifier, target_identifier,
                 status, this_update, next_update, produced_at=None,
                 revocation_time=None, signature_valid=None,
                 signer_authorized=None, target_matches=None):
        self.evidence_type = evidence_type
        self.identifier = identifier
        self.target_identifier = target_identifier
        self.status = status
        self.this_update = this_update
        self.next_update = next_update
        self.produced_at = produced_at
        self.revocation_time = revocation_time
        self.signature_valid = signature_valid
        self.signer_authorized = signer_authorized
        self.target_matches = target_matches


class RevocationEvidenceResult(object):

    def __init__(self, evidence, adopted, reasons=None, supported_from=None,
                 supported_until=None):
        self.evidence = evidence
        self.adopted = adopted
        self.reasons = reasons or []
        self.supported_from = supported_from
        self.supported_until = supported_until


class RevocationEvaluation(object):

    def __init__(self, status, results):
        self.status = status
        self.results = results

    @property
    def adopted_results(self):
        return [result for result in self.results if result.adopted]


def evaluate_revocation_evidence(evidence_list, moment,
                                 allowed_time_difference=None):
    """
    Evaluates offline revocation evidence at a fixed point in time.

    Each item is assessed independently. A missing thisUpdate or nextUpdate is
    an explicit validity defect; it never extends the evidence indefinitely.

    :param evidence_list:
        A list of RevocationEvidence objects

    :param moment:
        The aware datetime at which the revocation state must be proved

    :param allowed_time_difference:
        None or a datetime.timedelta of clock difference accepted around the
        evidence validity interval and producedAt checks

    :return:
        A RevocationEvaluation object
    """

    if not isinstance(evidence_list, (list, tuple)):
        raise TypeError('evidence_list must be a list or tuple of RevocationEvidence objects')

    _require_datetime('moment', moment)
    tolerance = _validate_tolerance(allowed_time_difference)

    results = []
    adopted_statuses = {}

    for evidence in evidence_list:
        if not isinstance(evidence, RevocationEvidence):
            raise TypeError('evidence_list must contain only RevocationEvidence objects')

        reasons = []
        supported_from = None
        supported_until = None

        # Layer 1: cryptographic authorization and response target.
        _require_fact(
            evidence.signature_valid,
            'signature is invalid',
            'signature has not been verified',
            'signature has not been verified',
            reasons
        )
        _require_fact(
            evidence.signer_authorized,
            'signer is not authorized',
            'signer authorization has not been verified',
            'signer authorization has not been verified',
            reasons
        )
        _require_fact(
            evidence.target_matches,
            'evidence target does not match the certificate',
            'evidence target match has not been verified',
            'evidence target match has not been verified',
            reasons
        )

        if evidence.evidence_type not in set([EVIDENCE_TYPE_OCSP, EVIDENCE_TYPE_CRL]):
            reasons.append('unsupported evidence type')
        if evidence.status not in set([STATUS_GOOD, STATUS_REVOKED, STATUS_UNKNOWN]):
            reasons.append('unsupported revocation status')

        # Layer 2: thisUpdate/nextUpdate and the resulting support interval.
        this_update = _optional_datetime('this_update', evidence.this_update, reasons, required=True)
        next_update = _optional_datetime('next_update', evidence.next_update, reasons, required=True)
        produced_at = _optional_datetime('produced_at', evidence.produced_at, reasons,
                                          required=evidence.evidence_type == EVIDENCE_TYPE_OCSP)
        revocation_time = _optional_datetime('revocation_time', evidence.revocation_time, reasons)

        if this_update is not None and next_update is not None:
            if this_update > next_update:
                reasons.append('thisUpdate is later than nextUpdate')
            else:
                supported_from = this_update
                supported_until = next_update
                if (evidence.status == STATUS_REVOKED and revocation_time is not None
                        and revocation_time > supported_from):
                    supported_from = revocation_time

        # Layer 3: OCSP producedAt freshness relative to the fixed clock.
        if evidence.evidence_type == EVIDENCE_TYPE_OCSP and produced_at is not None:
            if produced_at > moment + tolerance:
                reasons.append('OCSP response was produced after the validation time')
            if this_update is not None and produced_at < this_update:
                reasons.append('OCSP producedAt is earlier than thisUpdate')
            if next_update is not None and produced_at > next_update:
                reasons.append('OCSP producedAt is later than nextUpdate')

        # Layer 4: caller-provided tolerance widens the support boundaries.
        if supported_from is not None and moment + tolerance < supported_from:
            reasons.append('evidence becomes valid after the validation time')
        if supported_until is not None and moment - tolerance > supported_until:
            reasons.append('evidence expired before the validation time')

        if evidence.status == STATUS_REVOKED and revocation_time is None:
            reasons.append('revoked evidence does not state a revocation time')
        elif evidence.status == STATUS_REVOKED and revocation_time is not None and revocation_time > moment:
            reasons.append('revocation time is after the validation time')

        adopted = not reasons and evidence.status != STATUS_UNKNOWN
        if evidence.status == STATUS_UNKNOWN and not reasons:
            reasons.append('evidence reports an unknown certificate status')

        result = RevocationEvidenceResult(
            evidence,
            adopted,
            reasons=list(reasons),
            supported_from=supported_from,
            supported_until=supported_until
        )
        results.append(result)

        if adopted:
            adopted_statuses.setdefault(evidence.status, []).append(result)

    if STATUS_REVOKED in adopted_statuses and STATUS_GOOD in adopted_statuses:
        status = OVERALL_CONFLICTING
    elif STATUS_REVOKED in adopted_statuses:
        status = OVERALL_REVOKED
    elif STATUS_GOOD in adopted_statuses:
        status = OVERALL_GOOD
    else:
        status = OVERALL_UNKNOWN

    return RevocationEvaluation(status, results)


def revocation_evidence_from_ocsp(ocsp_response, target_identifier,
                                  signature_valid, signer_authorized,
                                  target_matches, identifier=None):
    """
    Builds the common revocation evidence representation from an OCSP response.
    """

    if not isinstance(ocsp_response, ocsp.OCSPResponse):
        raise TypeError('ocsp_response must be an asn1crypto.ocsp.OCSPResponse object')

    if ocsp_response['response_status'].native != 'successful':
        raise ValueError('only successful OCSP responses can be converted into revocation evidence')
    response_bytes = ocsp_response['response_bytes']
    if response_bytes['response_type'].native != 'basic_ocsp_response':
        raise ValueError('only basic OCSP responses can be converted into revocation evidence')

    response = ocsp_response.basic_ocsp_response
    tbs_response = response['tbs_response_data']
    cert_response = tbs_response['responses'][0]
    cert_status = cert_response['cert_status']
    status_name = cert_status.name

    if status_name == 'good':
        status = STATUS_GOOD
        revocation_time = None
    elif status_name == 'revoked':
        status = STATUS_REVOKED
        revocation_time = cert_status.chosen['revocation_time'].native
    else:
        status = STATUS_UNKNOWN
        revocation_time = None

    return RevocationEvidence(
        EVIDENCE_TYPE_OCSP,
        identifier,
        target_identifier,
        status,
        cert_response['this_update'].native,
        cert_response['next_update'].native,
        produced_at=tbs_response['produced_at'].native,
        revocation_time=revocation_time,
        signature_valid=signature_valid,
        signer_authorized=signer_authorized,
        target_matches=target_matches
    )


def revocation_evidence_from_crl(certificate_list, target_identifier,
                                 signature_valid, signer_authorized,
                                 target_matches, identifier=None):
    """
    Builds the common revocation evidence representation from a CRL.
    """

    if not isinstance(certificate_list, crl.CertificateList):
        raise TypeError('certificate_list must be an asn1crypto.crl.CertificateList object')

    tbs_cert_list = certificate_list['tbs_cert_list']
    serial_number = target_identifier
    if hasattr(target_identifier, 'serial_number'):
        serial_number = target_identifier.serial_number

    status = STATUS_GOOD
    revocation_time = None
    for revoked_certificate in tbs_cert_list['revoked_certificates']:
        if revoked_certificate['user_certificate'].native == serial_number:
            status = STATUS_REVOKED
            revocation_time = revoked_certificate['revocation_date'].native
            break

    return RevocationEvidence(
        EVIDENCE_TYPE_CRL,
        identifier,
        target_identifier,
        status,
        tbs_cert_list['this_update'].native,
        tbs_cert_list['next_update'].native,
        produced_at=None,
        revocation_time=revocation_time,
        signature_valid=signature_valid,
        signer_authorized=signer_authorized,
        target_matches=target_matches
    )


def _require_fact(value, false_reason, none_reason, invalid_reason, reasons):
    if value is None:
        reasons.append(none_reason)
    elif not isinstance(value, bool):
        reasons.append(invalid_reason)
    elif value is False:
        reasons.append(false_reason)


def _validate_tolerance(value):
    if value is None:
        return timedelta(0)
    if not isinstance(value, timedelta):
        raise TypeError('allowed_time_difference must be a datetime.timedelta object')
    if value < timedelta(0):
        raise ValueError('allowed_time_difference can not be negative')
    return value


def _require_datetime(name, value):
    if not hasattr(value, 'utcoffset'):
        raise TypeError('%s must be a datetime.datetime object' % name)
    if value.utcoffset() is None:
        raise ValueError('%s must include timezone information' % name)


def _optional_datetime(name, value, reasons, required=False):
    if value is None:
        if required:
            reasons.append('%s is missing' % _camel_case(name))
        return None
    if not hasattr(value, 'utcoffset'):
        reasons.append('%s is not a datetime' % _camel_case(name))
        return None
    if value.utcoffset() is None:
        reasons.append('%s is missing timezone information' % _camel_case(name))
        return None
    return value


def _camel_case(value):
    parts = value.split('_')
    return parts[0] + ''.join([part.title() for part in parts[1:]])
