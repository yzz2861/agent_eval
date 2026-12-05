import unittest
from collections.abc import Hashable

import cachetools.keys


class CacheKeysTest(unittest.TestCase):
    def test_hashkey(self, key=cachetools.keys.hashkey):
        self.assertEqual(key(), key())
        self.assertEqual(hash(key()), hash(key()))
        self.assertEqual(key(1, 2, 3), key(1, 2, 3))
        self.assertEqual(hash(key(1, 2, 3)), hash(key(1, 2, 3)))
        self.assertEqual(key(1, 2, 3, x=0), key(1, 2, 3, x=0))
        self.assertEqual(hash(key(1, 2, 3, x=0)), hash(key(1, 2, 3, x=0)))
        self.assertNotEqual(key(1, 2, 3), key(3, 2, 1))
        self.assertNotEqual(key(1, 2, 3), key(1, 2, 3, x=None))
        self.assertNotEqual(key(1, 2, 3, x=0), key(1, 2, 3, x=None))
        self.assertNotEqual(key(1, 2, 3, x=0), key(1, 2, 3, y=0))
        with self.assertRaises(TypeError):
            hash(key({}))
        # untyped keys compare equal
        self.assertEqual(key(1, 2, 3), key(1.0, 2.0, 3.0))
        self.assertEqual(hash(key(1, 2, 3)), hash(key(1.0, 2.0, 3.0)))

    def test_methodkey(self, key=cachetools.keys.methodkey):
        # similar to hashkey(), but ignores its first positional argument
        self.assertEqual(key("x"), key("y"))
        self.assertEqual(hash(key("x")), hash(key("y")))
        self.assertEqual(key("x", 1, 2, 3), key("y", 1, 2, 3))
        self.assertEqual(hash(key("x", 1, 2, 3)), hash(key("y", 1, 2, 3)))
        self.assertEqual(key("x", 1, 2, 3, x=0), key("y", 1, 2, 3, x=0))
        self.assertEqual(hash(key("x", 1, 2, 3, x=0)), hash(key("y", 1, 2, 3, x=0)))
        self.assertNotEqual(key("x", 1, 2, 3), key("x", 3, 2, 1))
        self.assertNotEqual(key("x", 1, 2, 3), key("x", 1, 2, 3, x=None))
        self.assertNotEqual(key("x", 1, 2, 3, x=0), key("x", 1, 2, 3, x=None))
        self.assertNotEqual(key("x", 1, 2, 3, x=0), key("x", 1, 2, 3, y=0))
        with self.assertRaises(TypeError):
            hash(key("x", {}))
        # untyped keys compare equal
        self.assertEqual(key("x", 1, 2, 3), key("y", 1.0, 2.0, 3.0))
        self.assertEqual(hash(key("x", 1, 2, 3)), hash(key("y", 1.0, 2.0, 3.0)))
        # "self" is positional-only, so it may also be a keyword argument
        self.assertEqual(key("x", self=1), key("y", self=1))
        self.assertNotEqual(key("x", self=1), key("x"))

    def test_typedkey(self, key=cachetools.keys.typedkey):
        self.assertEqual(key(), key())
        self.assertEqual(hash(key()), hash(key()))
        self.assertEqual(key(1, 2, 3), key(1, 2, 3))
        self.assertEqual(hash(key(1, 2, 3)), hash(key(1, 2, 3)))
        self.assertEqual(key(1, 2, 3, x=0), key(1, 2, 3, x=0))
        self.assertEqual(hash(key(1, 2, 3, x=0)), hash(key(1, 2, 3, x=0)))
        self.assertNotEqual(key(1, 2, 3), key(3, 2, 1))
        self.assertNotEqual(key(1, 2, 3), key(1, 2, 3, x=None))
        self.assertNotEqual(key(1, 2, 3, x=0), key(1, 2, 3, x=None))
        self.assertNotEqual(key(1, 2, 3, x=0), key(1, 2, 3, y=0))
        with self.assertRaises(TypeError):
            hash(key({}))
        # typed keys compare unequal
        self.assertNotEqual(key(1, 2, 3), key(1.0, 2.0, 3.0))
        self.assertNotEqual(key(1, 2, 3, x=0), key(1, 2, 3, x=0.0))
        self.assertNotEqual(key(1, 2, 3, x=0), key(1, 2, 3, x=False))

    def test_typedmethodkey(self, key=cachetools.keys.typedmethodkey):
        # similar to typedkey(), but ignores its first positional argument
        self.assertEqual(key("x"), key("y"))
        self.assertEqual(hash(key("x")), hash(key("y")))
        self.assertEqual(key("x", 1, 2, 3), key("y", 1, 2, 3))
        self.assertEqual(hash(key("x", 1, 2, 3)), hash(key("y", 1, 2, 3)))
        self.assertEqual(key("x", 1, 2, 3, x=0), key("y", 1, 2, 3, x=0))
        self.assertEqual(hash(key("x", 1, 2, 3, x=0)), hash(key("y", 1, 2, 3, x=0)))
        self.assertNotEqual(key("x", 1, 2, 3), key("x", 3, 2, 1))
        self.assertNotEqual(key("x", 1, 2, 3), key("x", 1, 2, 3, x=None))
        self.assertNotEqual(key("x", 1, 2, 3, x=0), key("x", 1, 2, 3, x=None))
        self.assertNotEqual(key("x", 1, 2, 3, x=0), key("x", 1, 2, 3, y=0))
        with self.assertRaises(TypeError):
            hash(key("x", {}))
        # typed keys compare unequal
        self.assertNotEqual(key("x", 1, 2, 3), key("x", 1.0, 2.0, 3.0))
        self.assertNotEqual(key("x", 1, 2, 3, x=0), key("x", 1, 2, 3, x=0.0))
        self.assertNotEqual(key("x", 1, 2, 3, x=0), key("x", 1, 2, 3, x=False))
        # "self" is positional-only, so it may also be a keyword argument
        self.assertEqual(key("x", self=1), key("y", self=1))
        self.assertNotEqual(key("x", self=1), key("x", self=1.0))

    def test_signaturekey(self):
        def func(a, b=2, *args, c=3, **kwargs):
            raise AssertionError

        key = cachetools.keys.signaturekey(func)

        self.assertEqual(key(1), key(1, 2))
        self.assertEqual(key(1), key(1, b=2))
        self.assertEqual(key(1, b=2), key(a=1))
        self.assertEqual(
            key(1, 2, 3, 4, c=5, d=6),
            key(1, *(2, 3, 4), c=5, d=6),
        )
        self.assertNotEqual(key(1), key(2))
        self.assertNotEqual(key(1, 2, 3), key(1, 2))
        self.assertNotEqual(key(1, c=3, x=1), key(1, c=3, y=1))
        self.assertEqual(key(1), key(1, *(()), c=3, **{}))
        with self.assertRaisesRegex(TypeError, "missing a required argument: 'a'"):
            key()
        with self.assertRaisesRegex(TypeError, "too many positional arguments"):
            cachetools.keys.signaturekey(lambda a, b: None)(1, 2, 3)
        with self.assertRaisesRegex(
            TypeError, "got an unexpected keyword argument 'd'"
        ):
            cachetools.keys.signaturekey(lambda a: None)(1, d=2)

    def test_signaturekey_namespace(self):
        def func(a):
            raise AssertionError

        first = cachetools.keys.signaturekey(func)
        second = cachetools.keys.signaturekey(func)
        namespaced = cachetools.keys.signaturekey(func, namespace="custom")

        self.assertEqual(first(1), second(1))
        self.assertNotEqual(first(1), namespaced(1))

        with self.assertRaises(TypeError):
            cachetools.keys.signaturekey(func, namespace={})

    def test_signaturekey_stubs(self):
        def func(a: int, b: str = "x") -> tuple[int, str]:
            return a, b

        key: object = cachetools.keys.signaturekey(func)
        method_key: object = cachetools.keys.signaturemethodkey(func)
        typed_key = cachetools.keys.typedsignaturekey(func, namespace=42)
        typed_method_key = cachetools.keys.typedsignaturemethodkey(func)
        cache_key: tuple[Hashable, ...] = typed_key(1)

        self.assertIsInstance(key, type(typed_key))
        self.assertIsInstance(method_key, type(typed_method_key))
        self.assertIn(42, cache_key)

    def test_typedsignaturekey(self):
        def func(a, *args, **kwargs):
            raise AssertionError

        key = cachetools.keys.typedsignaturekey(func)

        self.assertEqual(key(1), key(a=1))
        self.assertEqual(key(1, 2, x=3), key(1, *(2,), x=3))
        self.assertEqual(hash(key(1)), hash(key(a=1)))
        self.assertNotEqual(key(1), key(1.0))
        self.assertNotEqual(key(1, 2), key(1, 2.0))
        self.assertNotEqual(key(1, x=2), key(1, x=2.0))

    def test_signaturemethodkey(self):
        class Cached:
            def method(self, a, b=2, *args, c=3, **kwargs):
                raise AssertionError

        key = cachetools.keys.signaturemethodkey(Cached.method)
        first = object()
        second = object()

        self.assertEqual(key(first, 1), key(second, 1, 2))
        self.assertEqual(
            key(first, 1, 2, 3, c=4, d=5),
            key(second, 1, *(2, 3), c=4, d=5),
        )
        self.assertNotEqual(key(first, 1), key(first, 2))
        self.assertEqual(key(first, 1), key(second, 1, *(()), c=3, **{}))
        with self.assertRaisesRegex(TypeError, "missing a required argument: 'self'"):
            cachetools.keys.signaturemethodkey(Cached.method)()
        with self.assertRaisesRegex(TypeError, "missing a required argument: 'a'"):
            key(first)

    def test_signaturemethodkey_without_receiver(self):
        def func(a):
            raise AssertionError

        key = cachetools.keys.signaturemethodkey(func)

        self.assertEqual(key(object()), key(None))
        with self.assertRaisesRegex(TypeError, "too many positional arguments"):
            key(object(), 1)

    def test_typedsignaturemethodkey(self):
        class Cached:
            def method(self, a, *args, **kwargs):
                raise AssertionError

        key = cachetools.keys.typedsignaturemethodkey(Cached.method)

        self.assertEqual(key(object(), 1), key(object(), a=1))
        self.assertNotEqual(key(object(), 1), key(object(), 1.0))
        self.assertNotEqual(key(object(), 1, 2), key(object(), 1, 2.0))

    def test_signaturemethodkey_receiver(self):
        def keyword(this, *, self):
            raise AssertionError

        keyword_key = cachetools.keys.signaturemethodkey(keyword)
        self.assertEqual(keyword_key(object(), self=1), keyword_key(None, self=1))

        def positional_only(self, /, value):
            raise AssertionError

        positional_key = cachetools.keys.signaturemethodkey(positional_only)
        self.assertEqual(positional_key(object(), 1), positional_key(None, value=1))

    def test_addkeys(self, key=cachetools.keys.hashkey):
        self.assertIsInstance(key(), tuple)
        self.assertIsInstance(key(1, 2, 3) + key(4, 5, 6), type(key()))
        self.assertIsInstance(key(1, 2, 3) + (4, 5, 6), type(key()))
        self.assertIsInstance((1, 2, 3) + key(4, 5, 6), type(key()))

    def test_pickle(self, key=cachetools.keys.hashkey):
        import pickle

        for k in [key(), key("abc"), key("abc", 123), key("abc", q="abc")]:
            h = hash(k)
            self.assertEqual(h, hash(tuple(k)))
            pickled = pickle.loads(pickle.dumps(k))
            self.assertEqual(k, pickled)
            self.assertEqual(h, hash(pickled))
