#!/usr/bin/env python

"""Limited, non-executing value analysis for a single Python module.

The analysis in this module deliberately works on a small, explainable subset
of Python syntax.  When a value cannot be recovered from literals, module
constants, and local helper functions the caller receives an ``Unresolved``
value instead of a guess.  Registry contract checks use that distinction to
decide between an independently provable result and one that needs review.
"""

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import ast
import collections
import sys


try:  # pragma: no cover - Python 2 compatibility
    string_types = (basestring,)  # noqa: F821
except NameError:  # pragma: no cover - Python 3
    string_types = (str,)


Source = collections.namedtuple(
    'Source',
    ['kind', 'label', 'lineno', 'col_offset']
)

Unresolved = collections.namedtuple(
    'Unresolved',
    ['reason', 'source']
)

STARRED_TYPE = getattr(ast, 'Starred', None)


def is_starred(node):
    return STARRED_TYPE is not None and isinstance(node, STARRED_TYPE)


def argument_name(argument):
    """Return a parameter name for both Python 2 and Python 3 AST nodes."""

    return getattr(argument, 'arg', None) or getattr(argument, 'id', None)


def _append_source(chain, source):
    if source is None or source in chain:
        return chain
    return chain + (source,)


class Resolution(object):
    """Concrete values found for an expression, plus unresolved branches."""

    __slots__ = ('_entries', '_unknowns', 'conditional')

    def __init__(self, entries=None, unknowns=(), conditional=False):
        self._entries = collections.OrderedDict()
        for value, chain in entries or ():
            self._entries[value] = tuple(chain)

        self._unknowns = []
        seen = set()
        for unknown in unknowns:
            if unknown not in seen:
                seen.add(unknown)
                self._unknowns.append(unknown)

        self.conditional = conditional

    @classmethod
    def value(cls, value, chain=()):
        return cls(entries=[(value, chain)])

    @classmethod
    def unresolved(cls, reason, source=None):
        return cls(unknowns=[Unresolved(reason, source)])

    @property
    def entries(self):
        return tuple(self._entries.items())

    @property
    def values(self):
        return tuple(self._entries.keys())

    @property
    def unknowns(self):
        return tuple(self._unknowns)

    @property
    def is_proven(self):
        return not self._unknowns

    def sources_for(self, value):
        return self._entries.get(value, ())

    def with_source(self, source):
        return Resolution(
            entries=[
                (value, _append_source(chain, source))
                for value, chain in self.entries
            ],
            unknowns=self.unknowns,
            conditional=self.conditional,
        )

    def with_unknown(self, reason, source=None):
        return Resolution(
            entries=self.entries,
            unknowns=self.unknowns + (Unresolved(reason, source),),
            conditional=True,
        )

    def merge(self, other, conditional=False):
        merged = collections.OrderedDict()

        for resolution in (self, other):
            for value, chain in resolution.entries:
                existing = merged.get(value, ())
                for source in chain:
                    existing = _append_source(existing, source)
                merged[value] = existing

        return Resolution(
            entries=list(merged.items()),
            unknowns=self.unknowns + other.unknowns,
            conditional=(conditional or self.conditional or other.conditional),
        )

    def __eq__(self, other):
        if not isinstance(other, Resolution):
            return NotImplemented
        return (
            self.entries == other.entries
            and self.unknowns == other.unknowns
            and self.conditional == other.conditional
        )

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __repr__(self):
        return 'Resolution(values={!r}, unknowns={!r}, conditional={!r})'.format(
            self.values,
            self.unknowns,
            self.conditional,
        )


def _constant_literal(node):
    """Return ``(True, value)`` for scalar literals, else ``(False, None)``."""

    constant_type = getattr(ast, 'Constant', None)
    if constant_type is not None:
        if isinstance(node, constant_type):
            value = node.value
            if (value is None
                    or isinstance(value, (bool, int, float) + string_types)):
                return True, value
        if sys.version_info >= (3, 8):
            return False, None

    # Python 2 and Python versions whose parser still emits legacy nodes
    if isinstance(node, ast.Str):
        return True, node.s
    if isinstance(node, ast.Num):
        return True, node.n
    name_constant_type = getattr(ast, 'NameConstant', None)
    if name_constant_type is not None and isinstance(node, name_constant_type):
        return True, node.value
    return False, None


def literal_value(node):
    """Public wrapper around literal detection for sibling analyses."""

    return _constant_literal(node)


def _is_iterable_container(value):
    return isinstance(value, (tuple, list, frozenset, set))


def is_iterable_container(value):
    """Public alias used by the registry layer."""

    return _is_iterable_container(value)


def expand_resolution(resolution):
    """Flatten tuple/list/set results into their registered elements.

    A registry call such as ``register(PACKAGES)`` is treated the same as
    registering each element of ``PACKAGES``.  Strings are values, not
    iterables, so package names are never split into characters.
    """

    entries = []
    unknowns = list(resolution.unknowns)

    def expand(value, chain):
        if isinstance(value, string_types):
            entries.append((value, chain))
        elif _is_iterable_container(value):
            for item in value:
                expand(item, chain)
        elif isinstance(value, dict):
            for item in value.values():
                expand(item, chain)
        else:
            entries.append((value, chain))

    for value, chain in resolution.entries:
        expand(value, chain)

    return Resolution(
        entries=entries,
        unknowns=unknowns,
        conditional=resolution.conditional,
    )


def _function_types():
    types = [ast.FunctionDef]
    async_function = getattr(ast, 'AsyncFunctionDef', None)
    if async_function is not None:
        types.append(async_function)
    return tuple(types)


FUNCTION_TYPES = _function_types()


class ModuleScope(object):
    """Symbols and limited value evaluation for one module."""

    def __init__(self, module_node, max_depth=6):
        if not isinstance(module_node, ast.Module):
            raise TypeError(
                'expected type ast.Module, received {}'.format(
                    type(module_node)
                )
            )

        self.module_node = module_node
        self.max_depth = max_depth
        self.assignments = collections.OrderedDict()
        self.last_assignment = {}
        self.functions = {}
        self.classes = {}
        self.imports = {}
        self.star_imports = []

        self._collect(module_node.body)

    @classmethod
    def from_module_node(cls, module_node):
        return cls(module_node)

    def _collect(self, body):
        for statement in body:
            self._collect_statement(statement)

    def _collect_statement(self, statement):
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                self._collect_target(target, statement.value, statement)
        elif self._is_ann_assign(statement):
            self._collect_target(
                statement.target,
                statement.value,
                statement,
            )
        elif isinstance(statement, ast.AugAssign):
            if isinstance(statement.target, ast.Name):
                name = statement.target.id
                previous = self.last_assignment.get(name)
                if previous is not None and previous[0] is not None:
                    synthetic = ast.BinOp(
                        left=previous[0],
                        op=statement.op,
                        right=statement.value,
                    )
                    synthetic.lineno = statement.lineno
                    synthetic.col_offset = statement.col_offset
                    self._bind(name, synthetic, statement)
                else:
                    self._bind(name, None, statement)
        elif isinstance(statement, FUNCTION_TYPES):
            self.functions[statement.name] = statement
        elif isinstance(statement, ast.ClassDef):
            self.classes[statement.name] = statement
        elif isinstance(statement, ast.Import):
            for alias in statement.names:
                bound_name = alias.asname or alias.name.split('.')[0]
                self.imports[bound_name] = alias.name
        elif isinstance(statement, ast.ImportFrom):
            module = statement.module or ''
            for alias in statement.names:
                if alias.name == '*':
                    self.star_imports.append(module)
                    continue
                bound_name = alias.asname or alias.name
                self.imports[bound_name] = '.'.join(
                    part for part in (module, alias.name) if part
                )

    @staticmethod
    def _is_ann_assign(statement):
        ann_assign = getattr(ast, 'AnnAssign', None)
        return ann_assign is not None and isinstance(statement, ann_assign)

    def _collect_target(self, target, value_node, statement):
        if isinstance(target, ast.Name):
            self._bind(target.id, value_node, statement)
        elif isinstance(target, (ast.Tuple, ast.List)):
            value_elts = None
            if isinstance(value_node, (ast.Tuple, ast.List)):
                value_elts = value_node.elts

            if (value_elts is not None
                    and len(value_elts) == len(target.elts)
                    and not any(is_starred(e) for e in target.elts)):
                for inner_target, inner_value in zip(target.elts, value_elts):
                    self._collect_target(inner_target, inner_value, statement)
            else:
                for inner_target in target.elts:
                    if is_starred(inner_target):
                        inner_target = inner_target.value
                    self._collect_target(inner_target, None, statement)
        elif is_starred(target):
            self._collect_target(target.value, None, statement)

    def _bind(self, name, value_node, statement):
        self.assignments.setdefault(name, []).append((value_node, statement))
        self.last_assignment[name] = (value_node, statement)

    def resolve_name(self, name):
        return self._evaluate_name(name, env=None, depth=0, stack=())

    def resolve_reference(self, name):
        """Resolve a constant, or call a zero-argument local helper."""

        function = self.functions.get(name)
        if function is None:
            return self.resolve_name(name)

        arguments = function.args
        positional = list(getattr(arguments, 'posonlyargs', [])) + list(
            arguments.args
        )
        if len(positional) > len(arguments.defaults):
            return Resolution.unresolved(
                'contract helper {!r} requires arguments'.format(name),
                Source('function', name, function.lineno,
                       function.col_offset),
            )

        call = ast.Call(
            func=ast.Name(id=name, ctx=ast.Load()),
            args=[],
            keywords=[],
        )
        call.lineno = function.lineno
        call.col_offset = function.col_offset
        return self.evaluate(call)

    def _evaluate_name(self, name, env, depth, stack, node=None):
        if env is not None and name in env:
            return env[name]

        if name in ('True', 'False', 'None'):
            return Resolution.value(
                {'True': True, 'False': False, 'None': None}[name],
                (Source('builtin', name, getattr(node, 'lineno', None),
                        getattr(node, 'col_offset', None)),),
            )

        if name in stack:
            return Resolution.unresolved(
                'cyclic name reference: {}'.format(' -> '.join(stack + (name,))),
                Source('name', name, getattr(node, 'lineno', None),
                       getattr(node, 'col_offset', None)),
            )

        if name in self.last_assignment:
            value_node, statement = self.last_assignment[name]
            if value_node is None:
                return Resolution.unresolved(
                    'name {!r} is bound by a statement this analysis does not model'
                    .format(name),
                    Source('assignment', name, statement.lineno,
                           statement.col_offset),
                )

            result = self.evaluate(
                value_node,
                env=None,
                depth=depth + 1,
                stack=stack + (name,),
            )
            return result.with_source(
                Source('assignment', name, statement.lineno,
                       statement.col_offset)
            )

        if name in self.imports:
            return Resolution.unresolved(
                'name {!r} comes from import {!r}; imported values are opaque'
                .format(name, self.imports[name]),
                Source('import', self.imports[name],
                       getattr(node, 'lineno', None),
                       getattr(node, 'col_offset', None)),
            )

        if name in self.star_imports:
            return Resolution.unresolved(
                'name {!r} may come from a star import'.format(name),
                Source('import', '*', getattr(node, 'lineno', None),
                       getattr(node, 'col_offset', None)),
            )

        if name in self.functions:
            return Resolution.unresolved(
                'name {!r} refers to a function, not a concrete value'.format(name),
                Source('function', name, self.functions[name].lineno,
                       self.functions[name].col_offset),
            )

        if name in self.classes:
            return Resolution.unresolved(
                'name {!r} refers to a class, not a concrete value'.format(name),
                Source('class', name, self.classes[name].lineno,
                       self.classes[name].col_offset),
            )

        return Resolution.unresolved(
            'name {!r} has no statically visible assignment'.format(name),
            Source('name', name, getattr(node, 'lineno', None),
                   getattr(node, 'col_offset', None)),
        )

    def evaluate(self, node, env=None, depth=0, stack=()):
        if node is None:
            return Resolution.value(None)

        if depth > self.max_depth:
            return Resolution.unresolved(
                'value analysis exceeded the configured depth limit',
                Source('expression', type(node).__name__,
                       getattr(node, 'lineno', None),
                       getattr(node, 'col_offset', None)),
            )

        is_literal, literal = _constant_literal(node)
        if is_literal:
            return Resolution.value(
                literal,
                (Source('literal', repr(literal), node.lineno,
                        node.col_offset),),
            )

        if isinstance(node, ast.Name):
            return self._evaluate_name(
                node.id,
                env=env,
                depth=depth,
                stack=stack,
                node=node,
            )

        if isinstance(node, (ast.Tuple, ast.List)):
            return self._evaluate_sequence(node, 'tuple', env, depth, stack)
        if isinstance(node, ast.Set):
            return self._evaluate_sequence(node, 'set', env, depth, stack)

        if isinstance(node, ast.BinOp):
            return self._evaluate_binop(node, env, depth, stack)

        if isinstance(node, ast.UnaryOp):
            return self._evaluate_unaryop(node, env, depth, stack)

        if isinstance(node, ast.Call):
            return self._evaluate_call(node, env, depth, stack)

        if isinstance(node, ast.Subscript):
            return self._evaluate_subscript(node, env, depth, stack)

        if isinstance(node, ast.IfExp):
            return self._evaluate_ifexp(node, env, depth, stack)

        return Resolution.unresolved(
            'expression type {!r} is outside the inferable subset'.format(
                type(node).__name__
            ),
            Source('expression', type(node).__name__,
                   getattr(node, 'lineno', None),
                   getattr(node, 'col_offset', None)),
        )

    def _evaluate_sequence(self, node, kind, env, depth, stack):
        products = [((), ())]
        unknowns = []

        for element in node.elts:
            starred = is_starred(element)
            if starred:
                resolution = self.evaluate(
                    element.value, env, depth + 1, stack
                )
            else:
                resolution = self.evaluate(element, env, depth + 1, stack)

            unknowns.extend(resolution.unknowns)
            element_entries = list(resolution.entries)
            if not element_entries:
                products = []
                continue

            next_products = []
            for prefix, chain in products:
                for value, value_chain in element_entries:
                    if starred:
                        if _is_iterable_container(value):
                            for item in value:
                                next_products.append(
                                    (prefix + (item,), chain + value_chain)
                                )
                        elif isinstance(value, string_types):
                            unknowns.append(Unresolved(
                                'starred string is not treated as an iterable',
                                Source('expression', 'Starred',
                                       element.lineno, element.col_offset),
                            ))
                        else:
                            unknowns.append(Unresolved(
                                'starred value is not a literal iterable',
                                Source('expression', 'Starred',
                                       element.lineno, element.col_offset),
                            ))
                    else:
                        next_products.append(
                            (prefix + (value,), chain + value_chain)
                        )
            products = next_products

        source = Source('literal', kind, node.lineno, node.col_offset)
        entries = []
        for values, chain in products:
            if kind == 'set':
                value = frozenset(values)
            else:
                value = tuple(values)
            entries.append((value, _append_source(chain, source)))

        return Resolution(entries=entries, unknowns=unknowns)

    def _evaluate_binop(self, node, env, depth, stack):
        left = self.evaluate(node.left, env, depth + 1, stack)
        right = self.evaluate(node.right, env, depth + 1, stack)
        unknowns = list(left.unknowns) + list(right.unknowns)
        entries = []

        for left_value, left_chain in left.entries:
            for right_value, right_chain in right.entries:
                chain = left_chain + right_chain
                combined = self._apply_binop(
                    node.op, left_value, right_value
                )
                if combined is not None:
                    entries.append((combined, chain))

        if not entries and not unknowns:
            unknowns.append(Unresolved(
                'operator {!r} cannot be evaluated for the operand values'
                .format(type(node.op).__name__),
                Source('expression', type(node.op).__name__,
                       node.lineno, node.col_offset),
            ))

        return Resolution(entries=entries, unknowns=unknowns)

    @staticmethod
    def _apply_binop(operator, left, right):
        is_add = isinstance(operator, ast.Add)
        is_mult = isinstance(operator, ast.Mult)
        is_sub = isinstance(operator, ast.Sub)

        if is_add:
            if isinstance(left, string_types) and isinstance(right, string_types):
                return left + right
            if isinstance(left, tuple) and isinstance(right, tuple):
                return left + right
            if isinstance(left, frozenset) and isinstance(right, frozenset):
                return left | right
            if (isinstance(left, (int, float)) and not isinstance(left, bool)
                    and isinstance(right, (int, float)) and not isinstance(right, bool)):
                return left + right
        if is_sub:
            if (isinstance(left, (int, float)) and not isinstance(left, bool)
                    and isinstance(right, (int, float)) and not isinstance(right, bool)):
                return left - right
        if is_mult:
            if isinstance(left, string_types) and isinstance(right, int):
                return left * right
            if isinstance(right, string_types) and isinstance(left, int):
                return right * left
            if isinstance(left, tuple) and isinstance(right, int):
                return left * right
            if isinstance(right, tuple) and isinstance(left, int):
                return right * left
        return None

    def _evaluate_unaryop(self, node, env, depth, stack):
        operand = self.evaluate(node.operand, env, depth + 1, stack)
        entries = []
        unknowns = list(operand.unknowns)

        for value, chain in operand.entries:
            if isinstance(node.op, ast.USub) and isinstance(value, (int, float)):
                entries.append((-value, chain))
            elif isinstance(node.op, ast.UAdd) and isinstance(value, (int, float)):
                entries.append((value, chain))
            elif isinstance(node.op, ast.Not) and isinstance(value, bool):
                entries.append((not value, chain))
            else:
                unknowns.append(Unresolved(
                    'unary operator {!r} cannot be evaluated for {!r}'
                    .format(type(node.op).__name__, value),
                    Source('expression', type(node.op).__name__,
                           node.lineno, node.col_offset),
                ))

        return Resolution(entries=entries, unknowns=unknowns)

    def _evaluate_subscript(self, node, env, depth, stack):
        value = self.evaluate(node.value, env, depth + 1, stack)
        index_node = node.slice
        index_type = getattr(ast, 'Index', None)
        if index_type is not None and isinstance(index_node, index_type):
            index_node = index_node.value
        index = self.evaluate(index_node, env, depth + 1, stack)
        unknowns = list(value.unknowns) + list(index.unknowns)
        entries = []

        for container, container_chain in value.entries:
            for index_value, index_chain in index.entries:
                try:
                    entries.append((container[index_value],
                                    container_chain + index_chain))
                except (KeyError, IndexError, TypeError):
                    unknowns.append(Unresolved(
                        'subscript is not statically valid for {!r}'.format(
                            container
                        ),
                        Source('expression', 'Subscript', node.lineno,
                               node.col_offset),
                    ))

        if not entries and not unknowns:
            unknowns.append(Unresolved(
                'subscript operands cannot be evaluated statically',
                Source('expression', 'Subscript', node.lineno,
                       node.col_offset),
            ))

        return Resolution(entries=entries, unknowns=unknowns)

    def _evaluate_ifexp(self, node, env, depth, stack):
        test = self.evaluate(node.test, env, depth + 1, stack)
        if test.is_proven and len(test.values) == 1:
            tested = test.values[0]
            if isinstance(tested, bool):
                return self.evaluate(
                    node.body if tested else node.orelse,
                    env,
                    depth + 1,
                    stack,
                )

        body = self.evaluate(node.body, env, depth + 1, stack)
        orelse = self.evaluate(node.orelse, env, depth + 1, stack)
        merged = body.merge(orelse, conditional=True)
        for unknown in test.unknowns:
            merged = merged.with_unknown(unknown.reason, unknown.source)
        return merged

    def _evaluate_call(self, node, env, depth, stack):
        func_path = _call_path(node.func)

        if isinstance(node.func, ast.Name):
            builtin_result = self._evaluate_builtin_call(node, env, depth, stack)
            if builtin_result is not None:
                return builtin_result

            function = self.functions.get(node.func.id)
            if function is not None:
                return self._evaluate_function(
                    function, node, env, depth + 1, stack
                )

        return Resolution.unresolved(
            'call to {!r} is outside the analyzable module scope'.format(
                func_path or '<dynamic>'
            ),
            Source('call', func_path or '<dynamic>', node.lineno,
                   node.col_offset),
        )

    def _evaluate_builtin_call(self, node, env, depth, stack):
        name = node.func.id
        if name not in ('tuple', 'list', 'set', 'frozenset', 'str'):
            return None

        if not node.args or is_starred(node.args[0]):
            return Resolution.unresolved(
                'builtin {!r} call has no single inferable argument'.format(name),
                Source('call', name, node.lineno, node.col_offset),
            )

        argument = self.evaluate(node.args[0], env, depth + 1, stack)
        entries = []
        unknowns = list(argument.unknowns)

        for value, chain in argument.entries:
            if name == 'str':
                if isinstance(value, (bool, int, float) + string_types):
                    entries.append((str(value), chain))
                else:
                    unknowns.append(Unresolved(
                        'str() argument is not a scalar value',
                        Source('call', name, node.lineno, node.col_offset),
                    ))
            elif _is_iterable_container(value):
                if name == 'tuple':
                    result = tuple(value)
                elif name == 'list':
                    result = tuple(value)
                elif name == 'set':
                    result = frozenset(value)
                else:
                    result = frozenset(value)
                entries.append((result, chain))
            else:
                unknowns.append(Unresolved(
                    '{}() argument is not a literal container'.format(name),
                    Source('call', name, node.lineno, node.col_offset),
                ))

        return Resolution(entries=entries, unknowns=unknowns)

    def bind_call_arguments(self, function, call, outer_env, depth=0):
        """Bind a call's arguments to ``function``'s parameters."""

        arguments = function.args
        positional = list(getattr(arguments, 'posonlyargs', [])) + list(
            arguments.args
        )
        defaults = list(arguments.defaults)
        first_default = len(positional) - len(defaults)
        bound = collections.OrderedDict()
        call_args = list(call.args)
        call_keywords = list(call.keywords)
        unknowns = []

        if getattr(call, 'starargs', None) is not None:
            unknowns.append(Unresolved(
                'positional expansion (*args) is not modeled',
                Source('call', getattr(call.func, 'id', '<dynamic>'),
                       call.lineno, call.col_offset),
            ))
            call_args = []

        has_keyword_expansion = any(
            keyword.arg is None for keyword in call_keywords
        )
        if (has_keyword_expansion
                or getattr(call, 'kwargs', None) is not None):
            unknowns.append(Unresolved(
                'keyword expansion (**kwargs) is not modeled',
                Source('call', getattr(call.func, 'id', '<dynamic>'),
                       call.lineno, call.col_offset),
            ))
            call_keywords = [k for k in call_keywords if k.arg is not None]

        star_index = None
        for index, argument in enumerate(call_args):
            if is_starred(argument):
                star_index = index
                break

        positional_call_args = call_args[:star_index] if star_index is not None else call_args
        if star_index is not None:
            unknowns.append(Unresolved(
                'starred call argument is not modeled as a parameter binding',
                Source('expression', 'Starred', call.lineno, call.col_offset),
            ))

        keyword_values = {
            keyword.arg: keyword.value
            for keyword in call_keywords
            if keyword.arg is not None
        }

        for index, parameter in enumerate(positional):
            parameter_name = argument_name(parameter)
            if index < len(positional_call_args):
                value_node = positional_call_args[index]
                resolution = self.evaluate(
                    value_node, outer_env, depth + 1, ()
                )
                resolution = resolution.with_source(Source(
                    'parameter', parameter_name, function.lineno,
                    function.col_offset,
                ))
            elif parameter_name in keyword_values:
                resolution = self.evaluate(
                    keyword_values[parameter_name], outer_env, depth + 1, ()
                ).with_source(Source(
                    'parameter', parameter_name, function.lineno,
                    function.col_offset,
                ))
            elif index >= first_default:
                resolution = self.evaluate(
                    defaults[index - first_default], None, depth + 1, ()
                ).with_source(Source(
                    'parameter', parameter_name, function.lineno,
                    function.col_offset,
                ))
            else:
                resolution = Resolution.unresolved(
                    'parameter {!r} has no bound value'.format(parameter_name),
                    Source('parameter', parameter_name, function.lineno,
                           function.col_offset),
                )

            if unknowns:
                for unknown in unknowns:
                    resolution = resolution.with_unknown(
                        unknown.reason, unknown.source
                    )
            bound[parameter_name] = resolution

        return bound

    def _evaluate_function(self, function, call, outer_env, depth, stack):
        if function.decorator_list:
            return Resolution.unresolved(
                'function {!r} is decorated; its return semantics are opaque'
                .format(function.name),
                Source('function', function.name, function.lineno,
                       function.col_offset),
            )

        if function.name in stack:
            return Resolution.unresolved(
                'recursive call to {!r}'.format(function.name),
                Source('call', function.name, call.lineno, call.col_offset),
            )

        env = self.bind_call_arguments(
            function, call, outer_env, depth
        )
        result = self._execute_for_value(
            function.body, env, depth + 1, stack + (function.name,)
        )
        return result.with_source(Source(
            'call', function.name, call.lineno, call.col_offset
        ))

    def _execute_for_value(self, statements, env, depth, stack):
        if depth > self.max_depth:
            return Resolution.unresolved(
                'function value analysis exceeded the configured depth limit',
            )

        for statement in statements:
            if isinstance(statement, ast.Expr):
                continue
            if isinstance(statement, ast.Pass):
                continue
            if isinstance(statement, FUNCTION_TYPES):
                continue
            if isinstance(statement, ast.ClassDef):
                continue
            if isinstance(statement, ast.Assign):
                if (len(statement.targets) == 1
                        and isinstance(statement.targets[0], ast.Name)):
                    target = statement.targets[0].id
                    env[target] = self.evaluate(
                        statement.value, env, depth + 1, stack
                    ).with_source(Source(
                        'assignment', target, statement.lineno,
                        statement.col_offset,
                    ))
                    continue
                return Resolution.unresolved(
                    'function has an assignment shape outside the inferable subset',
                    Source('assignment', '<compound>', statement.lineno,
                           statement.col_offset),
                )
            if self._is_ann_assign(statement):
                if (isinstance(statement.target, ast.Name)
                        and statement.value is not None):
                    target = statement.target.id
                    env[target] = self.evaluate(
                        statement.value, env, depth + 1, stack
                    ).with_source(Source(
                        'assignment', target, statement.lineno,
                        statement.col_offset,
                    ))
                    continue
                return Resolution.unresolved(
                    'annotated assignment is outside the inferable subset',
                    Source('assignment', '<annotated>', statement.lineno,
                           statement.col_offset),
                )
            if isinstance(statement, ast.Return):
                if statement.value is None:
                    return Resolution.value(None)
                return self.evaluate(statement.value, env, depth + 1, stack)
            if isinstance(statement, ast.If):
                test = self.evaluate(statement.test, env, depth + 1, stack)
                if test.is_proven and len(test.values) == 1:
                    tested = test.values[0]
                    if isinstance(tested, bool):
                        branch = statement.body if tested else statement.orelse
                        return self._execute_for_value(
                            branch, env, depth + 1, stack
                        )

                body = self._execute_for_value(
                    statement.body, dict(env), depth + 1, stack
                )
                orelse = self._execute_for_value(
                    statement.orelse, dict(env), depth + 1, stack
                )
                return body.merge(orelse, conditional=True)

            return Resolution.unresolved(
                'function contains a {!r} statement outside the inferable subset'
                .format(type(statement).__name__),
                Source('statement', type(statement).__name__,
                       statement.lineno, statement.col_offset),
            )

        return Resolution.unresolved(
            'function has no statically visible return value',
        )


def _call_path(func):
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        base = _call_path(func.value)
        if base:
            return base + '.' + func.attr
        return func.attr
    return ''
