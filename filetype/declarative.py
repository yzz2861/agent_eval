# -*- coding: utf-8 -*-

"""Declarative, analysable subset of the built-in file matchers.

The security checks in front of format sniffing need to reason about rules
before real uploads arrive.  A :class:`Rule` is a finite disjunction of
:class:`Branch` objects.  Every branch is a conjunction of byte assertions at
fixed offsets plus a length interval.  That is deliberately a small subset:
there is no substring search, no runtime length field and no arbitrary Python
code in a rule.

A byte assertion has the form ``(buf[offset] & mask) == value`` or, when
``negate`` is true, ``(buf[offset] & mask) != value``.  Because every
constraint is local to a byte offset, satisfiability and implication can be
decided exactly by enumerating the 256 possible byte values.

Matchers that cannot be expressed this way must stay unprovable.  They must
not be approximated by a smaller rule: an under-approximation can hide an
overlap and an over-approximation can invent one.
"""

from __future__ import absolute_import

from collections import namedtuple


_ALL_BYTES = 0xFF
_BYTE_VALUES = tuple(range(256))


class ByteConstraint(namedtuple('ByteConstraint',
                                'offset value mask negate')):
    """A single fixed-offset byte assertion."""

    __slots__ = ()

    def __new__(cls, offset, value, mask=_ALL_BYTES, negate=False):
        if not isinstance(offset, int) or offset < 0:
            raise ValueError('offset must be a non-negative integer')
        if not isinstance(mask, int) or mask < 0 or mask > _ALL_BYTES:
            raise ValueError('mask must be an integer in [0, 255]')
        if not isinstance(value, int) or value < 0 or value > _ALL_BYTES:
            raise ValueError('value must be an integer in [0, 255]')
        return super(ByteConstraint, cls).__new__(
            cls, offset, value & mask, mask, bool(negate))

    def matches(self, value):
        """Return whether a byte value satisfies this assertion."""
        equal = (value & self.mask) == self.value
        return not equal if self.negate else equal

    def allowed_values(self):
        """Return every byte value accepted by this assertion."""
        return tuple(value for value in _BYTE_VALUES
                     if self.matches(value))

    def describe(self):
        operator = '!=' if self.negate else '=='
        return 'buf[{0}] & 0x{1:02x} {2} 0x{3:02x}'.format(
            self.offset, self.mask, operator, self.value)


class Branch(namedtuple('Branch', 'constraints min_length max_length')):
    """A conjunction of byte constraints and a length interval."""

    __slots__ = ()

    def __new__(cls, constraints=(), min_length=0, max_length=None):
        constraints = tuple(constraints)
        if not isinstance(min_length, int) or min_length < 0:
            raise ValueError('min_length must be a non-negative integer')
        if max_length is not None:
            if not isinstance(max_length, int) or max_length < 0:
                raise ValueError('max_length must be None or a non-negative '
                                 'integer')
        for constraint in constraints:
            if not isinstance(constraint, ByteConstraint):
                raise TypeError('branch constraints must be ByteConstraint '
                                'instances')
        return super(Branch, cls).__new__(
            cls, constraints, min_length, max_length)

    @property
    def required_length(self):
        """Smallest length that can still contain all fixed-offset bytes."""
        if not self.constraints:
            return self.min_length
        highest = max(constraint.offset for constraint in self.constraints)
        return max(self.min_length, highest + 1)

    @property
    def offsets(self):
        return tuple(sorted(set(
            constraint.offset for constraint in self.constraints)))

    def constraints_at(self, offset):
        return tuple(constraint for constraint in self.constraints
                     if constraint.offset == offset)

    def matches(self, buf):
        if len(buf) < self.required_length:
            return False
        if self.max_length is not None and len(buf) > self.max_length:
            return False
        return all(constraint.matches(buf[constraint.offset])
                   for constraint in self.constraints)

    def describe(self):
        length = '[{0}, {1}]'.format(
            self.required_length,
            'inf' if self.max_length is None else self.max_length)
        body = ', '.join(constraint.describe()
                         for constraint in self.constraints)
        return 'length {0} and ({1})'.format(length, body or 'true')


class Rule(namedtuple('Rule',
                      'name mime extension alternatives note matcher')):
    """A declarative matcher rule: a finite union of branches."""

    __slots__ = ()

    def __new__(cls, name, alternatives=(), mime=None, extension=None,
                note=None, matcher=None):
        alternatives = tuple(alternatives)
        for alternative in alternatives:
            if not isinstance(alternative, Branch):
                raise TypeError('rule alternatives must be Branch instances')
        return super(Rule, cls).__new__(
            cls, name, mime, extension, alternatives, note, matcher)

    def matches(self, buf):
        """Evaluate the declarative rule against bytes."""
        return any(alternative.matches(buf)
                   for alternative in self.alternatives)

    @property
    def is_empty(self):
        return not self.alternatives

    def to_dict(self):
        return {
            'name': self.name,
            'mime': self.mime,
            'extension': self.extension,
            'note': self.note,
            'alternatives': [branch.describe()
                             for branch in self.alternatives],
        }


def byte(offset, value, mask=_ALL_BYTES, negate=False):
    """Create a fixed-offset byte constraint."""
    return ByteConstraint(offset, value, mask=mask, negate=negate)


def not_byte(offset, value, mask=_ALL_BYTES):
    """Create the negation of a fixed-offset byte constraint."""
    return ByteConstraint(offset, value, mask=mask, negate=True)


def literal(offset, data):
    """Expand a literal byte string into constraints at consecutive offsets."""
    if isinstance(data, str):
        data = data.encode('latin-1')
    return tuple(ByteConstraint(offset + index, value)
                 for index, value in enumerate(bytearray(data)))


def branch(*constraints, **options):
    """Create a branch from positional constraints and length options."""
    min_length = options.pop('min_length', 0)
    max_length = options.pop('max_length', None)
    if options:
        raise TypeError('unexpected branch options: %s' %
                        ', '.join(sorted(options)))
    if (len(constraints) == 1 and
            isinstance(constraints[0], (list, tuple)) and
            not isinstance(constraints[0], ByteConstraint)):
        constraints = tuple(constraints[0])
    return Branch(constraints, min_length=min_length, max_length=max_length)


def rule(name, alternatives=(), mime=None, extension=None, note=None,
         matcher=None):
    """Create a declarative rule."""
    return Rule(name, alternatives=alternatives, mime=mime,
                extension=extension, note=note, matcher=matcher)


__all__ = [
    'ByteConstraint', 'Branch', 'Rule',
    'byte', 'not_byte', 'literal', 'branch', 'rule',
]
