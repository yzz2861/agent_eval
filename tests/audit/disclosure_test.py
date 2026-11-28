from detect_secrets.audit.disclosure import AuditDisclosurePolicy
from detect_secrets.audit.disclosure import DisclosureLevel
from detect_secrets.audit.disclosure import DisclosurePolicy


def build_report():
    return {
        'generated_at': '2026-11-29T00:00:00Z',
        'objects': [
            {
                'id': 'case-alpha',
                'project': 'alpha',
                'summary': 'private investigation notes',
                'secrets': ['AKIA...'],
                'public_fields': ['project'],
            },
            {
                'id': 'dependency-beta',
                'project': 'beta',
                'owner': 'security-team',
                'context_fields': {'owner': 'case-alpha'},
                'public_fields': ['project', 'owner'],
            },
        ],
        'dependencies': [
            {'object_id': 'dependency-beta', 'depends_on': 'case-alpha'},
        ],
    }


def test_full_report_remains_unchanged_under_full_authorization():
    policy = DisclosurePolicy()
    policy.grant('case-alpha', DisclosureLevel.FULL)
    policy.grant('dependency-beta', DisclosureLevel.FULL)

    projection = policy.project(build_report())

    assert projection['objects'][0]['summary'] == 'private investigation notes'
    assert projection['objects'][0]['secrets'] == ['AKIA...']
    assert projection['dependencies'] == [
        {'object_id': 'dependency-beta', 'depends_on': 'case-alpha'},
    ]


def test_successive_projections_only_contain_currently_allowed_information():
    report = build_report()
    policy = DisclosurePolicy()
    policy.grant('case-alpha', DisclosureLevel.METADATA)
    policy.grant('dependency-beta', DisclosureLevel.METADATA)
    first = policy.project(report)

    assert first['objects'][0] == {
        'id': 'case-alpha',
        'hit': True,
        'disclosure_level': 'METADATA',
        'project': 'alpha',
    }
    assert 'summary' not in first['objects'][0]
    assert 'secrets' not in first['objects'][0]

    policy.tighten('case-alpha', DisclosureLevel.HIT)
    second = policy.project(report)

    assert second['objects'][0] == {
        'id': 'case-alpha',
        'hit': True,
        'disclosure_level': 'HIT',
    }
    assert second['objects'][1]['disclosure_level'] == 'HIT'
    assert 'owner' not in second['objects'][1]
    assert second['dependencies'] == []

    policy.revoke('dependency-beta')
    third = policy.project(report)

    assert [item['id'] for item in third['objects']] == ['case-alpha']
    assert third['dependencies'] == []


def test_revocation_removes_previously_approved_context():
    report = build_report()
    policy = DisclosurePolicy()
    policy.grant('case-alpha', DisclosureLevel.METADATA)
    policy.grant('dependency-beta', DisclosureLevel.METADATA)
    authorized = policy.project(report)

    assert authorized['objects'][1]['project'] == 'beta'

    policy.revoke('dependency-beta')
    revoked = policy.project(report)

    assert all(item['id'] != 'dependency-beta' for item in revoked['objects'])


def test_report_metadata_is_not_disclosed_without_full_authorization():
    report = {
        'generated_at': '2026-11-29T00:00:00Z',
        'internal_case_notes': 'private',
        'public_fields': ['generated_at'],
        'objects': [{'id': 'case'}],
    }
    policy = DisclosurePolicy()
    policy.grant('case', DisclosureLevel.METADATA)

    projection = policy.project(report)

    assert projection['generated_at'] == '2026-11-29T00:00:00Z'
    assert 'internal_case_notes' not in projection


def test_shared_dependency_level_is_evaluated_once():
    report = {
        'objects': [
            {'id': 'first'}, {'id': 'second'}, {'id': 'shared-dependency'},
        ],
        'dependencies': [
            {'object_id': 'first', 'depends_on': 'shared-dependency'},
            {'object_id': 'second', 'depends_on': 'shared-dependency'},
        ],
    }
    policy = DisclosurePolicy()
    for object_id in ('first', 'second', 'shared-dependency'):
        policy.grant(object_id, DisclosureLevel.METADATA)

    projection = policy.project(report)

    assert projection['disclosure']['levels'] == {
        'first': 'METADATA',
        'second': 'METADATA',
        'shared-dependency': 'METADATA',
    }


def test_cyclic_dependency_uses_lowest_effective_level():
    report = {
        'objects': [{'id': 'first'}, {'id': 'second'}],
        'dependencies': [
            {'object_id': 'first', 'depends_on': 'second'},
            {'object_id': 'second', 'depends_on': 'first'},
        ],
    }
    policy = DisclosurePolicy()
    policy.grant('first', DisclosureLevel.FULL)
    policy.grant('second', DisclosureLevel.HIT)

    projection = policy.project(report)

    assert projection['disclosure']['levels'] == {
        'first': 'HIT',
        'second': 'HIT',
    }


def test_unknown_dependency_is_treated_as_unauthorized():
    report = {
        'objects': [{'id': 'known'}],
        'dependencies': [{'object_id': 'known', 'depends_on': 'missing'}],
    }
    policy = DisclosurePolicy()
    policy.grant('known', DisclosureLevel.FULL)

    projection = policy.project(report)

    assert projection['disclosure']['levels'] == {}
    assert projection['objects'] == []
    assert projection['dependencies'] == []


def test_context_field_is_removed_when_linked_object_only_has_hit_access():
    report = {
        'objects': [
            {'id': 'case'},
            {
                'id': 'supplier-finding',
                'case_owner': 'security-team',
                'public_fields': ['case_owner'],
                'context_fields': {'case_owner': 'case'},
            },
        ],
    }
    policy = DisclosurePolicy()
    policy.grant('case', DisclosureLevel.HIT)
    policy.grant('supplier-finding', DisclosureLevel.METADATA)

    projection = policy.project(report)

    assert projection['objects'][1] == {
        'id': 'supplier-finding',
        'hit': True,
        'disclosure_level': 'METADATA',
    }


def test_historical_projection_uses_approval_at_that_revision():
    report = build_report()
    policy = DisclosurePolicy()
    policy.grant('case-alpha', DisclosureLevel.METADATA)
    first_revision = policy.revision
    policy.tighten('case-alpha', DisclosureLevel.HIT)

    historical = policy.project_at(first_revision, report)
    current = policy.project(report)

    assert historical['objects'][0]['disclosure_level'] == 'METADATA'
    assert 'project' in historical['objects'][0]
    assert current['objects'][0]['disclosure_level'] == 'HIT'
    assert 'project' not in current['objects'][0]


def test_revision_projections_keep_each_external_view_isolated():
    report = build_report()
    policy = DisclosurePolicy()
    policy.grant('case-alpha', DisclosureLevel.FULL)
    policy.grant('dependency-beta', DisclosureLevel.FULL)
    policy.tighten('case-alpha', DisclosureLevel.METADATA)
    policy.tighten('case-alpha', DisclosureLevel.HIT)

    projections = policy.project_revisions(report)[-3:]

    assert len(projections) == 3
    assert 'secrets' in projections[0]['objects'][0]
    assert 'secrets' not in projections[1]['objects'][0]
    assert projections[1]['objects'][0]['project'] == 'alpha'
    assert projections[2]['objects'][0] == {
        'id': 'case-alpha',
        'hit': True,
        'disclosure_level': 'HIT',
    }


def test_audit_report_adapter_exposes_only_hit_then_metadata():
    report = {
        'generated_at': '2026-11-29T00:00:00Z',
        'case_notes': 'private',
        'public_fields': ['generated_at'],
        'results': [
            {
                'secrets': 'AKIA...',
                'filename': 'private/config.ini',
                'lines': {3: 'aws_access_key = AKIA...'},
                'types': ['AWS Access Key'],
                'category': 'VERIFIED_TRUE',
            },
        ],
    }
    policy = AuditDisclosurePolicy()
    policy.grant('finding-0', DisclosureLevel.HIT)
    hit_projection = policy.project_audit_report(report)

    assert hit_projection['generated_at'] == '2026-11-29T00:00:00Z'
    assert 'case_notes' not in hit_projection
    assert hit_projection['results'] == [
        {'id': 'finding-0', 'hit': True, 'disclosure_level': 'HIT'},
    ]

    policy.grant('finding-0', DisclosureLevel.METADATA)
    metadata_projection = policy.project_audit_report(report)

    assert metadata_projection['results'] == [
        {
            'id': 'finding-0',
            'hit': True,
            'disclosure_level': 'METADATA',
            'category': 'VERIFIED_TRUE',
            'types': ['AWS Access Key'],
        },
    ]
    assert 'secrets' not in metadata_projection['results'][0]
    assert 'filename' not in metadata_projection['results'][0]
    assert 'lines' not in metadata_projection['results'][0]


def test_baseline_results_adapter_removes_revoked_findings():
    report = {
        'results': {
            'private/config.ini': [
                {
                    'type': 'AWS Access Key',
                    'hashed_secret': 'private-hash',
                    'line_number': 3,
                    'is_verified': True,
                },
            ],
        },
    }
    policy = AuditDisclosurePolicy()
    policy.grant('finding-0', DisclosureLevel.METADATA)
    authorized = policy.project_audit_report(report)

    assert authorized['results'] == {
        'findings': [{'type': 'AWS Access Key', 'is_verified': True}],
    }

    policy.revoke('finding-0')
    revoked = policy.project_audit_report(report)

    assert revoked['results'] == {}
    assert 'private/config.ini' not in str(revoked)


def test_audit_projection_supports_historical_revisions():
    report = {
        'results': [
            {
                'category': 'VERIFIED_TRUE',
                'types': ['AWS Access Key'],
                'filename': 'private/config.ini',
            },
        ],
    }
    policy = AuditDisclosurePolicy()
    policy.grant('finding-0', DisclosureLevel.METADATA)
    metadata_revision = policy.revision
    policy.tighten('finding-0', DisclosureLevel.HIT)

    historical = policy.project_audit_report_at(metadata_revision, report)
    current = policy.project_audit_report(report)

    assert historical['results'][0]['types'] == ['AWS Access Key']
    assert 'types' not in current['results'][0]
