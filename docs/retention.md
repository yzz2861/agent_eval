# Offline Retention Planning

`certvalidator.retention` answers a question that comes after validation:

> Given the validation results and revocation evidence that are available
> offline, how long can each archived case still be re-validated, and what
> happens if one piece of evidence is not retained?

This is useful when a long-term archive has only a small amount of storage and
cannot keep a private copy of every CRL and OCSP response for every case.

## Concepts

### Material

A `RetentionMaterial` is one certificate, CRL or OCSP response. It is
content-addressed with a `sha256:` key and stored once, no matter how many
cases use it. Materials that are present in the supplied evidence pool but are
not needed by any re-verification route are not included in the plan.

### Route

A `RetentionRoute` is one complete way to re-verify a case offline. For each
non-anchor certificate in the path, the planner chooses one applicable
revocation proof:

 - a CRL for the certificate issuer (optionally with a matching delta CRL), or
 - an OCSP response that matches the certificate serial number and issuer, or
 - no revocation proof when the certificate advertises no revocation source and
   the context is not in `require` mode.

When a certificate has both a useful CRL and a useful OCSP response, the case
has two known routes. `RetentionCaseResult.routes` exposes them.

### Deadline

The deadline of a route is the earliest end time of any certificate or
revocation material on the route:

 - certificate `notAfter`
 - CRL `nextUpdate`
 - OCSP response `nextUpdate`

For an unbounded material the end time is `None` and does not shorten the
route. The plan reports the route with the latest deadline as the case's
`deadline`. A case with no complete route is `incomplete` and has no deadline.

The deadline is the last moment at which the stored material can still prove
the archived validation result offline. It is not a legal records-retention
policy; it is the technical horizon of the stored proof.

## Usage

The easiest entry point is `ValidationContext.retention_plan()`:

```python
from certvalidator import CertificateValidator, ValidationContext

context = ValidationContext(
    moment=validation_time,
    crls=crls,
    ocsps=ocsps,
    revocation_mode='require'
)

path_a = CertificateValidator(cert_a, intermediates_a, context).validate_usage(
    set(['digital_signature'])
)
path_b = CertificateValidator(cert_b, intermediates_b, context).validate_usage(
    set(['digital_signature'])
)

plan = context.retention_plan([
    ('case-a', path_a),
    ('case-b', path_b),
])
```

The lower-level API is available when the validation results are already stored:

```python
from certvalidator import RetentionPlanner

planner = RetentionPlanner(
    crls=crls,
    ocsps=ocsps,
    other_certs=ocsp_responder_certs,
    moment=validation_time,
    revocation_mode='require'
)
planner.add_case('case-a', path_a)
planner.add_case('case-b', path_b)
plan = planner.plan()
```

`plan_retention()` is a convenience wrapper for the same workflow.

## Reading the Plan

```python
case = plan.cases['case-a']

# revalidatable or incomplete
case.status

# datetime or None
case.deadline

# every known complete route, best first
case.routes

# why the case is incomplete
case.missing
```

The three practical distinctions are:

 - **Known re-verification routes**: `case.routes` for cases whose status is
   `revalidatable`.
 - **Still missing material**: `case.missing`, and the aggregate
   `plan.missing_cases`.
 - **Unverifiable if one material is lost**:
   `plan.loss_impact(material_key).unverifiable_case_ids`, or
   `plan.single_points_of_failure(case_id)` for one case.

```python
for key, loss in plan.loss_impacts(kinds={'crl', 'ocsp'}).items():
    print(key, loss.unverifiable_case_ids, loss.degraded)
```

`loss.degraded` lists cases that remain re-verifiable but lose retention time,
because another route exists with an earlier deadline.

## Shared Material and Per-Case Proofs

`plan.select()` chooses the best route for each case and returns the unique set
of materials needed to retain all of those proofs together:

```python
selection = plan.select(['case-a', 'case-b'])

selection.total_size      # unique bytes
selection.naive_size      # bytes if every case kept its own copy
selection.saved_bytes
selection.shared_materials
selection.cases['case-a']['route']
selection.cases['case-b']['route']
```

Even when two cases share the same CRL, each case keeps its own route and its
own deadline. `plan.proof(case_id)` returns a self-contained proof containing
the material keys and per-material end times, and `plan.assert_provable()`
recomputes the deadline from the deduplicated registry.

`plan.manifest()` and `selection.manifest()` return JSON-serializable summaries
that include the storage accounting, shared materials, per-case proofs and loss
impact.

## Matching Rules

The planner does not verify signatures and does not fetch anything. It assumes
the supplied paths were already validated at their `moment`. It matches:

 - CRLs by issuer name, including indirect CRL issuer names where available
 - delta CRLs to their base CRL number
 - OCSP responses by issuer name hash, issuer key hash and serial number
 - OCSP responder certificates embedded in the response, when present

If a matching CRL or OCSP response does not cover the validation moment, the
case is reported as `not_covering` rather than being silently treated as valid.
If matching evidence says the certificate was revoked, the case is reported as
`revoked` unless another route provides a usable good response.

Trust anchors and whitelisted certificates do not bound a route by their own
validity dates, matching the validation behavior of `certvalidator`.
