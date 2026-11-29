# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import copy
import pickle
import unittest

from asn1crypto import core

from ._unittest_compat import patch

patch()


class AlphaPayload(core.Sequence):
    _fields = [
        ('a', core.Integer),
        ('b', core.Integer),
    ]


class BetaPayload(core.Sequence):
    _fields = [
        ('x', core.Integer),
        ('y', core.Integer),
    ]


class OpenThing(core.Sequence):
    _fields = [
        ('oid', core.ObjectIdentifier),
        ('value', core.Any),
    ]
    _oid_pair = ('oid', 'value')
    _oid_specs = {}


class LegacyThing(core.Sequence):
    _fields = [
        ('oid', core.ObjectIdentifier),
        ('value', core.Any),
    ]
    _oid_pair = ('oid', 'value')
    _oid_specs = {
        '1.2.3.4': AlphaPayload,
    }


ALPHA_CTX = core.InterpretationContext({'1.2.3.4': AlphaPayload}, name='alpha')
BETA_CTX = core.InterpretationContext({'1.2.3.4': BetaPayload}, name='beta')
EMPTY_CTX = core.InterpretationContext({'2.3.4.5': AlphaPayload}, name='empty')


def _encoded():
    return OpenThing({
        'oid': '1.2.3.4',
        'value': AlphaPayload({'a': 1, 'b': 2}),
    }).dump()


class ContextTests(unittest.TestCase):

    def test_interleaved_reads(self):
        encoded = _encoded()
        obj_a = OpenThing.load(encoded, context=ALPHA_CTX)
        obj_b = OpenThing.load(encoded, context=BETA_CTX)

        # Interleave reads between the two interpretations of the same encoding
        self.assertEqual({'a': 1, 'b': 2}, dict(obj_a['value'].native))
        self.assertEqual({'x': 1, 'y': 2}, dict(obj_b['value'].native))
        self.assertIsInstance(obj_a['value'], AlphaPayload)
        self.assertIsInstance(obj_b['value'], BetaPayload)

        # Re-reading after interleaving is stable - no schema leaks between
        # the two object caches
        self.assertEqual({'a': 1, 'b': 2}, dict(obj_a['value'].native))
        self.assertEqual({'x': 1, 'y': 2}, dict(obj_b['value'].native))

    def test_interpretation_notes_mapping(self):
        encoded = _encoded()
        obj_a = OpenThing.load(encoded, context=ALPHA_CTX)
        obj_b = OpenThing.load(encoded, context=BETA_CTX)

        self.assertIs(obj_a.context, ALPHA_CTX)
        self.assertIs(obj_b.context, BETA_CTX)
        self.assertEqual('alpha', obj_a.context.name)
        self.assertEqual('beta', obj_b.context.name)
        self.assertEqual(ALPHA_CTX.identity, obj_a.context.identity)

        # Lazily-built child objects carry the same identity
        self.assertIs(obj_a['value'].context, ALPHA_CTX)
        self.assertIs(obj_a['value']['a'].context, ALPHA_CTX)
        self.assertIs(obj_b['value'].context, BETA_CTX)

        # No context applied - no mapping noted
        self.assertIsNone(OpenThing.load(encoded).context)

    def test_lazy_children_of_nested_sequences(self):
        encoded = _encoded()
        obj_a = OpenThing.load(encoded, context=ALPHA_CTX)

        # Force the nested sequence to be parsed via .native (recurse path)
        self.assertEqual({'a': 1, 'b': 2}, dict(obj_a['value'].native))
        self.assertIs(obj_a['value']['b'].context, ALPHA_CTX)

    def test_uninterpreted_original_preserved(self):
        encoded = _encoded()

        raw = OpenThing.load(encoded)
        self.assertIsInstance(raw['value'], core.Any)
        self.assertEqual(AlphaPayload({'a': 1, 'b': 2}).dump(), raw['value'].dump())

        # Interpreting under a context does not alter the original encoding
        obj_a = OpenThing.load(encoded, context=ALPHA_CTX)
        obj_a['value']
        self.assertEqual(encoded, obj_a.dump())
        self.assertEqual(encoded, raw.dump())

    def test_reserialization(self):
        encoded = _encoded()

        for context in (ALPHA_CTX, BETA_CTX, None):
            obj = OpenThing.load(encoded, context=context)
            obj['value']
            self.assertEqual(encoded, obj.dump())

        # Re-serialization of a copied view is also unchanged
        self.assertEqual(encoded, OpenThing.load(encoded, context=ALPHA_CTX).copy().dump())

    def test_unknown_oid_does_not_fall_back(self):
        encoded = _encoded()
        obj = OpenThing.load(encoded, context=EMPTY_CTX)

        with self.assertRaises(core.UnknownOidError) as cm:
            obj['value']

        # The error notes the mapping that was in effect
        message = str(cm.exception)
        self.assertIn('1.2.3.4', message)
        self.assertIn('empty', message)

        # The original encoding survives the failed interpretation
        self.assertEqual(encoded, obj.dump())

    def test_failure_is_cached(self):
        encoded = _encoded()
        obj = OpenThing.load(encoded, context=EMPTY_CTX)

        messages = []
        for _ in range(2):
            try:
                obj['value']
                self.fail('UnknownOidError was not raised')
            except core.UnknownOidError as e:
                messages.append(str(e))

        # The failure is cached and raised consistently
        self.assertEqual(messages[0], messages[1])
        self.assertEqual(1, len(obj._spec_failures))

        # A failure under one context does not affect other interpretations
        # of the same encoding
        obj_a = OpenThing.load(encoded, context=ALPHA_CTX)
        self.assertEqual({'a': 1, 'b': 2}, dict(obj_a['value'].native))

    def test_copy_view_carries_context(self):
        encoded = _encoded()
        obj = OpenThing.load(encoded, context=ALPHA_CTX)

        for view in (obj.copy(), copy.deepcopy(obj), copy.copy(obj)):
            self.assertIs(view.context, ALPHA_CTX)
            self.assertEqual({'a': 1, 'b': 2}, dict(view['value'].native))
            self.assertIs(view['value'].context, ALPHA_CTX)
            self.assertEqual(encoded, view.dump())

    def test_copy_view_carries_failure_cache(self):
        encoded = _encoded()
        obj = OpenThing.load(encoded, context=EMPTY_CTX)

        with self.assertRaises(core.UnknownOidError):
            obj['value']

        view = obj.copy()
        self.assertIs(view.context, EMPTY_CTX)
        with self.assertRaises(core.UnknownOidError):
            view['value']

    def test_pickle_roundtrip_keeps_context(self):
        encoded = _encoded()
        obj = OpenThing.load(encoded, context=ALPHA_CTX)

        restored = pickle.loads(pickle.dumps(obj))
        self.assertEqual(ALPHA_CTX, restored.context)
        self.assertEqual({'a': 1, 'b': 2}, dict(restored['value'].native))
        self.assertEqual(encoded, restored.dump())

    def test_context_is_read_only(self):
        ctx = core.InterpretationContext({'1.2.3.4': AlphaPayload}, name='frozen')

        with self.assertRaises(AttributeError):
            ctx.name = 'other'
        with self.assertRaises(AttributeError):
            ctx.oid_specs = {}
        with self.assertRaises(AttributeError):
            del ctx.name

        # The mapping view handed out can not mutate the context
        specs = ctx.oid_specs
        specs['9.9.9'] = BetaPayload
        self.assertNotIn('9.9.9', ctx)
        self.assertEqual({'1.2.3.4': AlphaPayload}, ctx.oid_specs)

        # Mutating the source dict after construction has no effect
        source = {'1.2.3.4': AlphaPayload}
        ctx2 = core.InterpretationContext(source)
        source['9.9.9'] = BetaPayload
        self.assertNotIn('9.9.9', ctx2)

    def test_context_validation(self):
        with self.assertRaises(TypeError):
            core.InterpretationContext(['not-a-dict'])
        with self.assertRaises(TypeError):
            core.InterpretationContext({'1.2.3.4': 'not-a-spec'})
        with self.assertRaises(TypeError):
            core.InterpretationContext({'1.2.3.4': AlphaPayload()}, name='x')
        with self.assertRaises(ValueError):
            core.InterpretationContext({'not-an-oid': AlphaPayload})
        with self.assertRaises(TypeError):
            core.InterpretationContext({'1.2.3.4': AlphaPayload}, name=123)
        with self.assertRaises(TypeError):
            OpenThing.load(_encoded(), context='not-a-context')

    def test_context_identity(self):
        same = core.InterpretationContext({'1.2.3.4': AlphaPayload}, name='alpha')
        self.assertEqual(ALPHA_CTX, same)
        self.assertEqual(ALPHA_CTX.identity, same.identity)
        self.assertEqual(hash(ALPHA_CTX), hash(same))

        different_spec = core.InterpretationContext({'1.2.3.4': BetaPayload}, name='alpha')
        self.assertNotEqual(ALPHA_CTX, different_spec)

        different_name = core.InterpretationContext({'1.2.3.4': AlphaPayload}, name='other')
        self.assertNotEqual(ALPHA_CTX, different_name)

    def test_context_overrides_class_oid_specs(self):
        encoded = _encoded()

        # Legacy behavior without a context is unchanged
        legacy = LegacyThing.load(encoded)
        self.assertIsInstance(legacy['value'], AlphaPayload)

        # An explicit context replaces the class-level mapping
        overridden = LegacyThing.load(encoded, context=BETA_CTX)
        self.assertIsInstance(overridden['value'], BetaPayload)
        self.assertEqual({'x': 1, 'y': 2}, dict(overridden['value'].native))
        self.assertEqual(encoded, overridden.dump())

    def test_module_level_load(self):
        encoded = _encoded()
        obj = core.load(encoded, context=ALPHA_CTX)
        self.assertIs(obj.context, ALPHA_CTX)
        self.assertIsNone(core.load(encoded).context)
