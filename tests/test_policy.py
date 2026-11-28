# -*- coding: utf-8 -*-

from __future__ import absolute_import

import os
import unittest

import filetype
from filetype.policy import (
    ALLOW,
    DENY,
    RETAIN,
    TRANSIT,
    ProcessingRule,
    RuleMerger,
    Sample,
)


FIXTURES = os.path.dirname(os.path.abspath(__file__)) + '/fixtures'


class TestRuleMerger(unittest.TestCase):
    def test_merges_department_rules_and_preserves_accountability(self):
        rules = [
            ProcessingRule(
                media_types=('image/jpeg',),
                actions=(RETAIN, TRANSIT),
                effect=ALLOW,
                purpose='evidence handling',
                owner='evidence-owner',
                department='investigations',
                legal_basis='evidence policy',
                rule_id='evidence-rule',
            ),
            ProcessingRule(
                media_types=('jpg',),
                actions=TRANSIT,
                effect=DENY,
                purpose='legal restriction',
                owner='legal-owner',
                department='compliance',
                legal_basis='legal duty',
                rule_id='legal-rule',
            ),
        ]
        sample = Sample(
            source=FIXTURES + '/sample.jpg',
            complete=True,
            sample_id='case-jpeg',
        )
        merger = RuleMerger(rules=rules, samples=(sample,))

        result = merger.review(
            obj=sample,
            actions=(RETAIN, TRANSIT),
        )

        self.assertEqual(result.media_type, 'image/jpeg')
        self.assertEqual(result.extension, 'jpg')
        self.assertEqual(len(result.approvals), 1)
        approval = result.approvals[0]
        self.assertEqual(approval.action, RETAIN)
        self.assertEqual(approval.purposes, ('evidence handling',))
        self.assertEqual(approval.owners, ('evidence-owner',))
        self.assertEqual(approval.departments, ('investigations',))
        self.assertEqual(approval.legal_bases, ('evidence policy',))
        self.assertEqual(len(result.unauthorized_transits), 1)
        transit = result.unauthorized_transits[0]
        self.assertEqual(transit.action, TRANSIT)
        self.assertEqual(
            transit.reasons, ('transit explicitly prohibited',)
        )
        self.assertEqual(
            transit.purposes,
            ('evidence handling', 'legal restriction'),
        )
        self.assertEqual(transit.owners, ('evidence-owner', 'legal-owner'))
        self.assertEqual(
            transit.departments, ('investigations', 'compliance')
        )
        merged = result.merged_rule
        self.assertEqual(
            merged.purposes,
            ('evidence handling', 'legal restriction'),
        )
        self.assertEqual(merged.owners, ('evidence-owner', 'legal-owner'))
        self.assertEqual(
            merged.legal_bases, ('evidence policy', 'legal duty')
        )
        self.assertEqual(merged.samples[0].reference, 'case-jpeg')
        self.assertEqual(
            [event['event'] for event in result.audit_trail],
            ['rule_merged', 'review'],
        )

    def test_withdraw_rule_and_reaudit_with_existing_complete_sample(self):
        kind = filetype.get_type(mime='image/jpeg')
        rules = [
            ProcessingRule(
                media_types='image/jpeg',
                actions=RETAIN,
                purpose='evidence handling',
                owner='evidence-owner',
                department='investigations',
                rule_id='evidence-rule',
            ),
            ProcessingRule(
                media_types='image/jpeg',
                actions=RETAIN,
                purpose='legal restriction',
                owner='legal-owner',
                department='compliance',
                rule_id='legal-rule',
            ),
        ]
        sample = Sample(
            source=FIXTURES + '/sample.jpg',
            complete=True,
            expected_mime='image/jpeg',
        )
        merger = RuleMerger(rules=rules, samples=(sample,))
        initial = merger.review(kind=kind, actions=RETAIN)
        self.assertEqual(len(initial.approvals), 1)
        self.assertEqual(
            initial.approvals[0].departments,
            ('investigations', 'compliance'),
        )

        remaining = merger.withdraw_rule(department='investigations')
        result = remaining.review(kind=kind, actions=RETAIN)

        self.assertEqual(len(result.approvals), 1)
        self.assertEqual(
            result.approvals[0].departments, ('compliance',)
        )
        self.assertEqual(
            result.merged_rule.purposes, ('legal restriction',)
        )
        self.assertEqual(result.merged_rule.owners, ('legal-owner',))
        self.assertEqual(
            result.merged_rule.samples[0].reference,
            FIXTURES + '/sample.jpg',
        )
        events = [event['event'] for event in result.audit_trail]
        self.assertEqual(
            events,
            [
                'rule_merged',
                'review',
                'rule_withdrawn',
                'rule_merged',
                'review',
            ],
        )

    def test_reports_transit_without_authorization(self):
        result = RuleMerger(rules=()).review(
            obj=FIXTURES + '/sample.jpg', actions=TRANSIT
        )

        self.assertEqual(result.media_type, 'image/jpeg')
        self.assertEqual(result.approvals, [])
        self.assertEqual(len(result.unauthorized_transits), 1)
        self.assertEqual(
            result.unauthorized_transits[0].reasons,
            ('no rule authorizes transit',),
        )

    def test_complete_sample_is_reused_without_new_object(self):
        kind = filetype.get_type(mime='image/jpeg')
        with open(FIXTURES + '/sample.jpg', 'rb') as fp:
            content = fp.read()
        sample = Sample(
            content=content,
            complete=True,
            sample_id='in-memory-jpeg',
        )
        rule = ProcessingRule(
            media_types='image/jpeg',
            actions=RETAIN,
            purpose='evidence handling',
            owner='evidence-owner',
            department='investigations',
        )
        merger = RuleMerger(rules=(rule,), samples=(sample,))

        result = merger.review(kind=kind, actions=RETAIN)

        self.assertEqual(result.media_type, 'image/jpeg')
        self.assertEqual(result.approvals[0].action, RETAIN)
        self.assertEqual(result.audit_trail[-1]['sample_ref'], 'in-memory-jpeg')

        reaudit = merger.review(kind=result.merged_rule, actions=RETAIN)
        self.assertEqual(reaudit.media_type, 'image/jpeg')
        self.assertEqual(reaudit.approvals[0].action, RETAIN)

    def test_merge_ignores_sample_whose_expected_type_does_not_match(self):
        kind = filetype.get_type(mime='image/png')
        sample = Sample(
            source=FIXTURES + '/sample.jpg',
            complete=True,
            expected_mime='image/png',
        )
        merger = RuleMerger(samples=(sample,))

        merged = merger.merge(kind=kind)

        self.assertEqual(merged.media_type, 'image/png')
        self.assertEqual(merged.samples, ())

    def test_each_processing_method_is_independently_approvable(self):
        rules = [
            ProcessingRule(
                media_types='image/jpeg',
                actions=RETAIN,
                purpose='evidence handling',
                owner='evidence-owner',
                department='investigations',
                rule_id='evidence-rule',
            ),
            ProcessingRule(
                media_types='image/jpeg',
                actions=RETAIN,
                purpose='legal restriction',
                owner='legal-owner',
                department='compliance',
                rule_id='legal-rule',
            ),
        ]

        result = RuleMerger(rules=rules).review(
            obj=FIXTURES + '/sample.jpg', actions=RETAIN
        )

        self.assertEqual(len(result.approvals), 1)
        self.assertEqual(
            result.approvals[0].departments,
            ('investigations', 'compliance'),
        )

    def test_each_processing_action_has_separate_approval(self):
        from filetype.policy import DELETE

        rules = [
            ProcessingRule(
                media_types='image/jpeg',
                actions=(RETAIN, TRANSIT, DELETE),
                purpose='evidence handling',
                owner='evidence-owner',
                department='investigations',
                rule_id='evidence-rule',
            ),
        ]

        result = RuleMerger(rules=rules).review(
            obj=FIXTURES + '/sample.jpg',
            actions=(RETAIN, TRANSIT, DELETE),
        )

        self.assertEqual(
            [approval.action for approval in result.approvals],
            [RETAIN, TRANSIT, DELETE],
        )
        self.assertIs(result.decisions, result.approvals)
        self.assertIs(
            result.unauthorized_transfers,
            result.unauthorized_transits,
        )

    def test_accepts_dictionary_rules(self):
        merger = RuleMerger(rules=[{
            'media_type': 'image/jpeg',
            'action': RETAIN,
            'purpose': 'evidence handling',
            'owner': 'evidence-owner',
            'department': 'investigations',
            'legal_basis': 'evidence policy',
        }])

        result = merger.review(obj=FIXTURES + '/sample.jpg', actions=RETAIN)

        self.assertEqual(result.approvals[0].purposes, ('evidence handling',))
        self.assertEqual(result.approvals[0].owners, ('evidence-owner',))
        self.assertEqual(
            result.approvals[0].legal_bases, ('evidence policy',)
        )

    def test_accepts_path_samples_and_returns_merged_rule(self):
        rule = ProcessingRule(
            media_type='image/jpeg',
            action=RETAIN,
            purpose='evidence handling',
            owner='evidence-owner',
        )
        kind = filetype.get_type(mime='image/jpeg')
        merger = RuleMerger(rules=(rule,), samples=(FIXTURES + '/sample.jpg',))

        merged = merger.merge(kind=kind)

        self.assertEqual(merged.media_type, 'image/jpeg')
        self.assertEqual(merged.purposes, ('evidence handling',))
        self.assertEqual(merged.owners, ('evidence-owner',))
        self.assertEqual(merged.samples[0].source, FIXTURES + '/sample.jpg')
        self.assertEqual(merged.audit_trail[-1]['event'], 'rule_merged')
