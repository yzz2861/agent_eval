# -*- coding: utf-8 -*-

from __future__ import absolute_import

from collections import namedtuple

from .filetype import get_type
from .match import match
from .utils import get_bytes


ALLOW = 'allow'
DENY = 'deny'
RETAIN = 'retain'
TRANSIT = 'transit'
DELETE = 'delete'

_ACTION_ALIASES = {
    'transfer': TRANSIT,
    'transit': TRANSIT,
    'store': RETAIN,
    'retain': RETAIN,
    'delete': DELETE,
    'remove': DELETE,
}

_EFFECT_ALIASES = {
    'allow': ALLOW,
    'permit': ALLOW,
    'deny': DENY,
    'prohibit': DENY,
    'block': DENY,
}


RuleUse = namedtuple('RuleUse', [
    'rule_id', 'department', 'owner', 'purpose', 'action',
    'effect', 'legal_basis'
])


ProcessingApproval = namedtuple('ProcessingApproval', [
    'media_type', 'extension', 'action', 'purposes', 'owners',
    'departments', 'rule_ids', 'legal_bases', 'uses'
])


UnauthorizedTransit = namedtuple('UnauthorizedTransit', [
    'media_type', 'extension', 'action', 'reasons', 'purposes',
    'owners', 'departments', 'rule_ids', 'uses'
])


ReviewResult = namedtuple('ReviewResult', [
    'media_type', 'extension', 'matched', 'approvals',
    'unauthorized_transits', 'merged_rule', 'audit_trail'
])


class Review(ReviewResult):
    @property
    def processing_decisions(self):
        return self.approvals

    @property
    def decisions(self):
        return self.approvals

    @property
    def unauthorized_transfers(self):
        return self.unauthorized_transits

    @property
    def transfers(self):
        return self.unauthorized_transits


def _dedupe(values):
    result = []
    seen = set()
    for value in values:
        if value is None or value in seen:
            continue
        seen.add(value)
        result.append(value)
    return tuple(result)


def _as_tuple(value):
    if value is None:
        return ()
    if isinstance(value, (list, tuple, set)):
        return tuple(value)
    return (value,)


def _normalize_action(action):
    normalized = _ACTION_ALIASES.get(action, action)
    if normalized not in (RETAIN, TRANSIT, DELETE):
        raise ValueError('unsupported processing action: %s' % action)
    return normalized


def _normalize_effect(effect):
    normalized = _EFFECT_ALIASES.get(effect, effect)
    if normalized not in (ALLOW, DENY):
        raise ValueError('unsupported rule effect: %s' % effect)
    return normalized


def _kind_mime(kind):
    return getattr(kind, 'mime', None)


def _kind_extension(kind):
    return getattr(kind, 'extension', None)


class Sample(object):
    def __init__(self, source=None, content=None, path=None, complete=False,
                 expected_mime=None, expected_extension=None, sample_id=None):
        if source is None and path is not None:
            source = path
        if source is None and content is None:
            raise ValueError('sample requires source or content')
        self.source = source
        self.content = content
        self.complete = bool(complete)
        self.expected_mime = expected_mime
        self.expected_extension = expected_extension
        self.sample_id = sample_id

    @property
    def reference(self):
        if self.sample_id is not None:
            return self.sample_id
        if self.source is not None:
            return self.source
        return 'memory-sample'

    def signature(self):
        if self.source is not None:
            return get_bytes(self.source)
        return get_bytes(self.content)

    def matches(self, kind):
        if kind is None:
            return False
        if self.expected_mime is not None and \
                self.expected_mime != _kind_mime(kind):
            return False
        if self.expected_extension is not None and \
                self.expected_extension != _kind_extension(kind):
            return False
        return True


class ProcessingRule(object):
    def __init__(self, media_types=None, actions=None, effect=ALLOW,
                 purpose=None, owner=None, department=None,
                 legal_basis=None, rule_id=None, media_type=None,
                 action=None):
        if isinstance(media_types, dict):
            media_type = media_types.get('media_type') or \
                media_types.get('mime') or media_types.get('extension')
            self.__init__(
                media_type,
                media_types.get('actions') or media_types.get('action'),
                effect=media_types.get('effect', effect),
                purpose=media_types.get('purpose', purpose),
                owner=media_types.get('owner', owner),
                department=media_types.get('department', department),
                legal_basis=media_types.get('legal_basis', legal_basis),
                rule_id=media_types.get('rule_id', rule_id),
            )
            return
        if media_types is None:
            media_types = media_type
        if actions is None:
            actions = action
        if hasattr(media_types, 'mime'):
            media_types = media_types.mime
        self.media_types = tuple(_as_tuple(media_types))
        self.actions = tuple(
            _normalize_action(action) for action in _as_tuple(actions)
        )
        self.effect = _normalize_effect(effect)
        self.purpose = purpose
        self.owner = owner
        self.department = department
        self.legal_basis = legal_basis
        self.rule_id = rule_id

    def matches_kind(self, kind):
        if kind is None:
            return False
        return _kind_mime(kind) in self.media_types or \
            _kind_extension(kind) in self.media_types

    def allows(self, action):
        return self.effect == ALLOW and \
            _normalize_action(action) in self.actions

    def prohibits(self, action):
        return self.effect == DENY and \
            _normalize_action(action) in self.actions


class MergedRule(object):
    def __init__(self, kind, rules, samples, audit_trail=None):
        self.media_type = _kind_mime(kind)
        self.extension = _kind_extension(kind)
        self.rules = tuple(rules)
        self.samples = tuple(samples)
        self.audit_trail = tuple(audit_trail or ())
        self.uses = tuple(
            RuleUse(
                rule_id=rule.rule_id,
                department=rule.department,
                owner=rule.owner,
                purpose=rule.purpose,
                action=action,
                effect=rule.effect,
                legal_basis=rule.legal_basis,
            )
            for rule in self.rules
            for action in rule.actions
        )
        self.allowed_actions = _dedupe(
            use.action for use in self.uses if use.effect == ALLOW
        )
        self.prohibited_actions = _dedupe(
            use.action for use in self.uses if use.effect == DENY
        )
        self.legal_bases = _dedupe(use.legal_basis for use in self.uses)

    @property
    def purposes(self):
        return _dedupe(use.purpose for use in self.uses)

    @property
    def owners(self):
        return _dedupe(use.owner for use in self.uses)

    @property
    def departments(self):
        return _dedupe(use.department for use in self.uses)

    def rules_for_action(self, action):
        normalized = _normalize_action(action)
        return tuple(use for use in self.uses if use.action == normalized)


class RuleMerger(object):
    def __init__(self, rules=None, samples=None, audit_trail=None):
        self.rules = tuple(
            rule if isinstance(rule, ProcessingRule) else ProcessingRule(rule)
            for rule in (rules or ())
        )
        self.samples = tuple(
            item if isinstance(item, Sample) else self._coerce_sample(item)
            for item in (samples or ())
        )
        self.audit_trail = tuple(audit_trail or ())
        for sample in self.samples:
            if not isinstance(sample, Sample):
                raise TypeError('samples must contain Sample instances')

    @staticmethod
    def _coerce_sample(item):
        if isinstance(item, dict):
            return Sample(**item)
        if isinstance(item, (bytes, bytearray, memoryview)):
            return Sample(content=item)
        return Sample(source=item)

    def with_rule(self, rule):
        if not isinstance(rule, ProcessingRule):
            raise TypeError('rule must be a ProcessingRule instance')
        return RuleMerger(self.rules + (rule,), self.samples, self.audit_trail)

    def with_sample(self, sample):
        if not isinstance(sample, Sample):
            sample = self._coerce_sample(sample)
        return RuleMerger(self.rules, self.samples + (sample,),
                          self.audit_trail)

    def _sample_matches_kind(self, sample, kind):
        if not sample.matches(kind):
            return False
        recognized = match(sample.signature())
        return recognized is not None and \
            recognized.mime == _kind_mime(kind) and \
            recognized.extension == _kind_extension(kind)

    def _recognized_kind(self, kind):
        if isinstance(kind, MergedRule):
            return get_type(mime=kind.media_type,
                            ext=kind.extension)
        return kind

    def merge(self, kind=None, obj=None):
        kind = self._recognized_kind(kind)
        if kind is None and obj is not None:
            kind = match(get_bytes(obj))
        if kind is None:
            merged = MergedRule(None, (), (), self.audit_trail)
        else:
            rules = tuple(rule for rule in self.rules
                          if rule.matches_kind(kind))
            samples = tuple(sample for sample in self.samples
                            if self._sample_matches_kind(sample, kind))
            merged = MergedRule(kind, rules, samples, self.audit_trail)
        event = {
            'event': 'rule_merged',
            'media_type': merged.media_type,
            'extension': merged.extension,
            'rule_ids': _dedupe(use.rule_id for use in merged.uses),
            'sample_refs': _dedupe(sample.reference for sample
                                   in merged.samples),
        }
        self.audit_trail = self.audit_trail + (event,)
        merged.audit_trail = self.audit_trail
        return merged

    def review(self, obj=None, kind=None, actions=None):
        requested_actions = tuple(
            _normalize_action(action)
            for action in _as_tuple(actions or (TRANSIT,))
        )
        sample = None
        if obj is not None:
            if isinstance(obj, Sample):
                sample = obj
                recognized = match(sample.signature())
            else:
                recognized = match(get_bytes(obj))
        elif kind is not None:
            requested_kind = kind
            recognized = self._recognized_kind(kind)
            matching_samples = [item for item in self.samples
                                if item.complete and
                                self._sample_matches_kind(item, recognized)]
            if matching_samples:
                sample = matching_samples[0]
                recognized = match(sample.signature()) or recognized
            elif isinstance(requested_kind, MergedRule):
                recognized = requested_kind
        else:
            complete_samples = [item for item in self.samples if item.complete]
            if not complete_samples:
                raise ValueError('obj, kind, or a complete sample is required')
            return tuple(
                RuleMerger(self.rules, self.samples, self.audit_trail).review(
                    obj=item,
                    actions=requested_actions,
                )
                for item in complete_samples
            )

        merged = self.merge(recognized)
        audit = merged.audit_trail
        approvals = []
        unauthorized_transits = []

        for action in requested_actions:
            uses = merged.rules_for_action(action)
            allow_uses = tuple(use for use in uses if use.effect == ALLOW)
            deny_uses = tuple(use for use in uses if use.effect == DENY)
            if allow_uses and action not in merged.prohibited_actions:
                approvals.append(ProcessingApproval(
                    media_type=merged.media_type,
                    extension=merged.extension,
                    action=action,
                    purposes=_dedupe(use.purpose for use in allow_uses),
                    owners=_dedupe(use.owner for use in allow_uses),
                    departments=_dedupe(use.department for use in allow_uses),
                    rule_ids=_dedupe(use.rule_id for use in allow_uses),
                    legal_bases=_dedupe(use.legal_basis for use in allow_uses),
                    uses=allow_uses,
                ))
            if action == TRANSIT and (
                    not allow_uses or TRANSIT in merged.prohibited_actions):
                reasons = []
                if deny_uses:
                    reasons.append('transit explicitly prohibited')
                if not allow_uses:
                    reasons.append('no rule authorizes transit')
                unauthorized_transits.append(UnauthorizedTransit(
                    media_type=merged.media_type,
                    extension=merged.extension,
                    action=TRANSIT,
                    reasons=tuple(_dedupe(reasons)),
                    purposes=_dedupe(use.purpose for use in uses),
                    owners=_dedupe(use.owner for use in uses),
                    departments=_dedupe(use.department for use in uses),
                    rule_ids=_dedupe(use.rule_id for use in uses),
                    uses=uses,
                ))

        event = {
            'event': 'review',
            'media_type': merged.media_type,
            'extension': merged.extension,
            'matched': recognized is not None,
            'actions': requested_actions,
            'sample_ref': sample.reference if sample is not None else None,
            'approval_count': len(approvals),
            'unauthorized_transit_count': len(unauthorized_transits),
        }
        result = Review(
            media_type=merged.media_type,
            extension=merged.extension,
            matched=recognized is not None,
            approvals=approvals,
            unauthorized_transits=unauthorized_transits,
            merged_rule=merged,
            audit_trail=audit + (event,),
        )
        self.audit_trail = result.audit_trail
        return result

    def review_samples(self, actions=None):
        return self.review(actions=actions)

    def withdraw_rule(self, rule_id=None, department=None, owner=None,
                      purpose=None):
        def matches(rule):
            if rule_id is not None and rule.rule_id != rule_id:
                return False
            if department is not None and rule.department != department:
                return False
            if owner is not None and rule.owner != owner:
                return False
            if purpose is not None and rule.purpose != purpose:
                return False
            return True

        withdrawn = tuple(rule for rule in self.rules if matches(rule))
        remaining = tuple(rule for rule in self.rules if not matches(rule))
        event = {
            'event': 'rule_withdrawn',
            'withdrawn_rule_ids': _dedupe(rule.rule_id for rule in withdrawn),
            'departments': _dedupe(rule.department for rule in withdrawn),
            'owners': _dedupe(rule.owner for rule in withdrawn),
            'purposes': _dedupe(rule.purpose for rule in withdrawn),
        }
        return RuleMerger(remaining, self.samples,
                          self.audit_trail + (event,))


ProcessingDecision = ProcessingApproval
UnauthorizedTransfer = UnauthorizedTransit
RuleCombiner = RuleMerger


def merge_rules(rules, kind=None, obj=None, samples=None):
    merger = RuleMerger(rules=rules, samples=samples)
    return merger.merge(kind=kind, obj=obj)


def review_processing(obj=None, kind=None, rules=None, samples=None,
                      actions=None):
    return RuleMerger(rules=rules, samples=samples).review(
        obj=obj, kind=kind, actions=actions
    )
