#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import ast

from . import subprocess_contracts


LITERAL = 'literal'
UNKNOWN = 'unknown'
SPREAD = 'spread'

_AMBIGUOUS = object()
_MISSING = object()
_NON_OPTION_PREFIX = 'non-option-value'

_ASYNC_FOR = getattr(ast, 'AsyncFor', None)
_ASYNC_WITH = getattr(ast, 'AsyncWith', None)
_CONSTANT = getattr(ast, 'Constant', None)

_LOOP_STATEMENTS = (ast.For, ast.With)
if _ASYNC_FOR is not None:
    _LOOP_STATEMENTS += (getattr(ast, 'AsyncFor'),)
if _ASYNC_WITH is not None:
    _LOOP_STATEMENTS += (getattr(ast, 'AsyncWith'),)


class _AugmentedValue(object):
    def __init__(self, left, right):
        self.left = left
        self.right = right


class _ListMutation(object):
    def __init__(self, sequence, value, method):
        self.sequence = sequence
        self.value = value
        self.method = method


class Argument(object):
    def __init__(self, kind, node=None, text=None, prefix=''):
        self.kind = kind
        self.node = node
        self.text = text
        self.prefix = prefix

    @property
    def provably_non_option(self):
        return (
            self.kind == UNKNOWN
            and bool(self.prefix)
            and not self.prefix.startswith('-')
        )


class Finding(object):
    def __init__(self, argument, index, program, condition,
                 terminator_index=None):
        self.argument = argument
        self.index = index
        self.program = program
        self.condition = condition
        self.terminator_index = terminator_index


def _literal(value, node):
    if isinstance(value, bytes):
        value = value.decode('utf-8', 'replace')
    return Argument(LITERAL, node=node, text=value)


def _unknown(node, prefix=''):
    return Argument(UNKNOWN, node=node, prefix=prefix)


def _spread(node):
    return Argument(SPREAD, node=node)


def coerce_arguments(arguments):
    """Accept lightweight string/AST sequences in addition to Arguments."""
    resolver = Resolver()
    result = []
    for argument in arguments:
        if isinstance(argument, Argument):
            result.append(argument)
        elif isinstance(argument, (str, bytes)):
            result.append(_literal(argument, None))
        elif isinstance(argument, ast.AST):
            result.append(resolver.resolve_argument(argument))
        else:
            result.append(_unknown(None))
    return result


def _string_value(node):
    if isinstance(node, ast.Str):
        return node.s
    constant = getattr(ast, 'Constant', None)
    if constant is not None and isinstance(node, constant):
        if isinstance(node.value, (str, bytes)):
            return node.value
    return _MISSING


def _is_starred(node):
    starred = getattr(ast, 'Starred', None)
    return starred is not None and isinstance(node, starred)


def _is_joined_str(node):
    joined = getattr(ast, 'JoinedStr', None)
    return joined is not None and isinstance(node, joined)


def _dotted_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        if prefix:
            return prefix + '.' + node.attr
    return ''


def _constant_slice(node):
    slice_node = node.slice
    slice_type = getattr(ast, 'Index', None)
    if slice_type is not None and isinstance(slice_node, slice_type):
        slice_node = slice_node.value
    return slice_node


def _literal_prefix_from_joined_str(node):
    prefix = ''
    has_formatted_value = False
    for value in node.values:
        text = _string_value(value)
        if text is not _MISSING:
            if not has_formatted_value:
                prefix += text
            continue
        has_formatted_value = True
    return prefix, has_formatted_value


def _literal_prefix_from_percent_format(node):
    text = _string_value(node.left)
    if text is _MISSING:
        return ''
    index = text.find('%')
    if index < 0:
        return text
    return text[:index]


class Resolver(object):
    """Resolve simple assignments so that constant argv elements stay known.

    This is intentionally a small, sound subset: anything assigned more than
    once, assigned in a branch, or derived from a parameter is unknown. Unknown
    values remain candidates for option injection.
    """

    def __init__(self):
        self.scopes = []

    def push_scope(self, node):
        assignments = {}

        if isinstance(node, (ast.FunctionDef, getattr(ast, 'AsyncFunctionDef', ast.FunctionDef))):
            arguments = node.args
            for argument in (
                list(arguments.args)
                + list(getattr(arguments, 'posonlyargs', []))
                + list(getattr(arguments, 'kwonlyargs', []))
            ):
                assignments[argument.arg] = _AMBIGUOUS
            if arguments.vararg is not None:
                assignments[arguments.vararg.arg] = _AMBIGUOUS
            if arguments.kwarg is not None:
                assignments[arguments.kwarg.arg] = _AMBIGUOUS

        self._collect_assignments(node.body, assignments)
        self.scopes.append(assignments)

    def pop_scope(self):
        self.scopes.pop()

    def _record(self, assignments, name, value):
        if name in assignments:
            assignments[name] = _AMBIGUOUS
        else:
            assignments[name] = value

    def _record_assignment(self, assignments, name, value):
        previous = assignments.get(name, _MISSING)
        if (previous is not _MISSING and previous is not _AMBIGUOUS
                and isinstance(value, ast.BinOp)
                and isinstance(value.op, ast.Add)):
            if isinstance(value.left, ast.Name) and value.left.id == name:
                assignments[name] = _AugmentedValue(previous, value.right)
                return
            if isinstance(value.right, ast.Name) and value.right.id == name:
                assignments[name] = _AugmentedValue(value.left, previous)
                return
        self._record(assignments, name, value)

    def _record_ambiguous_targets(self, node, assignments):
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                assignments[child.id] = _AMBIGUOUS

    def _collect_assignments(self, body, assignments):
        for statement in body:
            if isinstance(statement, (ast.FunctionDef, ast.ClassDef)):
                continue
            async_function = getattr(ast, 'AsyncFunctionDef', None)
            if async_function is not None and isinstance(statement, async_function):
                continue

            if isinstance(statement, ast.Assign):
                for target in statement.targets:
                    if isinstance(target, ast.Name):
                        self._record_assignment(
                            assignments, target.id, statement.value
                        )
                    else:
                        self._record_ambiguous_targets(target, assignments)
            elif isinstance(statement, ast.AnnAssign):
                if isinstance(statement.target, ast.Name) and statement.value is not None:
                    self._record_assignment(
                        assignments, statement.target.id, statement.value
                    )
            elif isinstance(statement, ast.AugAssign):
                if (isinstance(statement.target, ast.Name)
                        and isinstance(statement.op, ast.Add)
                        and statement.target.id in assignments
                        and assignments[statement.target.id] is not _AMBIGUOUS):
                    assignments[statement.target.id] = _AugmentedValue(
                        assignments[statement.target.id], statement.value
                    )
                else:
                    self._record_ambiguous_targets(statement.target, assignments)
            elif (isinstance(statement, ast.Expr)
                    and isinstance(statement.value, ast.Call)
                    and isinstance(statement.value.func, ast.Attribute)
                    and statement.value.func.attr in ('append', 'extend')
                    and isinstance(statement.value.func.value, ast.Name)
                    and len(statement.value.args) == 1):
                name = statement.value.func.value.id
                if (name in assignments
                        and assignments[name] is not _AMBIGUOUS):
                    assignments[name] = _ListMutation(
                        assignments[name],
                        statement.value.args[0],
                        statement.value.func.attr
                    )
                else:
                    assignments[name] = _AMBIGUOUS
            elif isinstance(statement, _LOOP_STATEMENTS):
                for child in ast.walk(statement):
                    if child is statement:
                        continue
                    if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                        assignments[child.id] = _AMBIGUOUS
            elif isinstance(statement, (ast.If, ast.Try, ast.While)):
                self._record_ambiguous_targets(statement, assignments)
            elif isinstance(statement, ast.Import):
                for alias in statement.names:
                    assignments[alias.asname or alias.name.split('.')[0]] = _AMBIGUOUS
            elif isinstance(statement, ast.ImportFrom):
                for alias in statement.names:
                    if alias.name != '*':
                        assignments[alias.asname or alias.name] = _AMBIGUOUS

    def _lookup(self, name):
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return _MISSING

    def resolve_sequence(self, node, seen=None):
        if seen is None:
            seen = set()

        if isinstance(node, _AugmentedValue):
            left = self.resolve_sequence(node.left, seen)
            right = self.resolve_sequence(node.right, seen)
            if left is None:
                left = [_spread(node.left)]
            if right is None:
                right = [_spread(node.right)]
            return left + right

        if isinstance(node, _ListMutation):
            sequence = self.resolve_sequence(node.sequence, seen)
            if sequence is None:
                sequence = [_spread(node.sequence)]
            if node.method == 'append':
                return sequence + [self.resolve_argument(node.value, seen)]
            extension = self.resolve_sequence(node.value, seen)
            if extension is None:
                extension = [_spread(node.value)]
            return sequence + extension

        if isinstance(node, ast.Name):
            if node.id in seen:
                return None
            value = self._lookup(node.id)
            if value is _MISSING or value is _AMBIGUOUS:
                return None
            return self.resolve_sequence(value, seen | {node.id})

        if isinstance(node, (ast.List, ast.Tuple)):
            result = []
            for element in node.elts:
                if _is_starred(element):
                    sequence = self.resolve_sequence(element.value, seen)
                    if sequence is None:
                        result.append(_spread(element.value))
                    else:
                        result.extend(sequence)
                else:
                    result.append(self.resolve_argument(element, seen))
            return result

        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self.resolve_sequence(node.left, seen)
            right = self.resolve_sequence(node.right, seen)
            if left is None and not isinstance(node.left, (ast.Str, ast.List, ast.Tuple)):
                left = [_spread(node.left)]
            if right is None and not isinstance(node.right, (ast.Str, ast.List, ast.Tuple)):
                right = [_spread(node.right)]
            if left is None or right is None:
                return None
            return left + right

        if isinstance(node, ast.Call):
            if (isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'copy'
                    and not node.args):
                return self.resolve_sequence(node.func.value, seen)
            if (isinstance(node.func, ast.Name)
                    and node.func.id in ('list', 'tuple')
                    and len(node.args) == 1):
                return self.resolve_sequence(node.args[0], seen)

        if isinstance(node, ast.Subscript):
            slice_node = _constant_slice(node)
            if isinstance(slice_node, ast.Slice):
                return self.resolve_sequence(node.value, seen)

            mapped = self._dict_value(node, seen)
            if mapped is not None:
                extra_seen = seen
                if isinstance(node.value, ast.Name):
                    extra_seen = seen | {node.value.id}
                return self.resolve_sequence(mapped, extra_seen)

        return None

    def resolve_argument(self, node, seen=None):
        if seen is None:
            seen = set()

        if isinstance(node, _AugmentedValue):
            left = self.resolve_argument(node.left, seen)
            right = self.resolve_argument(node.right, seen)
            if left.kind == LITERAL and right.kind == LITERAL:
                return _literal(left.text + right.text, node)
            if left.kind == LITERAL and left.text:
                return _unknown(node, prefix=left.text)
            return _unknown(node)

        text = _string_value(node)
        if text is not _MISSING:
            return _literal(text, node)

        if isinstance(node, ast.Name):
            if node.id in seen:
                return _unknown(node)
            value = self._lookup(node.id)
            if value is _MISSING or value is _AMBIGUOUS:
                return _unknown(node)
            argument = self.resolve_argument(value, seen | {node.id})
            if argument.kind == UNKNOWN:
                return _unknown(node, prefix=argument.prefix)
            return argument

        if _is_joined_str(node):
            prefix, has_formatted_value = _literal_prefix_from_joined_str(node)
            if not has_formatted_value:
                return _literal(prefix, node)
            return _unknown(node, prefix=prefix)

        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = _string_value(node.left)
            right = _string_value(node.right)
            if left is not _MISSING and right is not _MISSING:
                return _literal(left + right, node)
            if left is not _MISSING and left:
                return _unknown(node, prefix=left)
            return _unknown(node)

        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            prefix = _literal_prefix_from_percent_format(node)
            return _unknown(node, prefix=prefix)

        if isinstance(node, ast.Call):
            if (isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'format'
                    and not node.args):
                template = _string_value(node.func.value)
                if template is not _MISSING:
                    index = template.find('{')
                    if index < 0:
                        return _literal(template, node)
                    return _unknown(node, prefix=template[:index])
            if isinstance(node.func, ast.Name) and node.func.id == 'str' and len(node.args) == 1:
                argument = self.resolve_argument(node.args[0], seen)
                if argument.kind == LITERAL:
                    return _literal(str(argument.text), node)

            if (isinstance(node.func, ast.Attribute)
                    and _dotted_name(node.func) in ('shlex.quote', 'pipes.quote')
                    and len(node.args) == 1):
                return _unknown(node, prefix=_NON_OPTION_PREFIX)

            if (isinstance(node.func, ast.Attribute)
                    and node.func.attr in ('lstrip', 'strip', 'removeprefix')
                    and node.args
                    and _string_value(node.args[0]) == '-'):
                return _unknown(node, prefix=_NON_OPTION_PREFIX)

            if (isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'replace'
                    and len(node.args) == 2
                    and _string_value(node.args[0]) == '-'
                    and _string_value(node.args[1]) == ''):
                return _unknown(node, prefix=_NON_OPTION_PREFIX)

            if (isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'join'
                    and node.args):
                first = self.resolve_argument(node.args[0], seen)
                if first.kind == LITERAL:
                    prefix = first.text
                    if prefix and not prefix.endswith('/'):
                        prefix += '/'
                    if all(
                        self.resolve_argument(argument, seen).kind == LITERAL
                        for argument in node.args[1:]
                    ):
                        parts = [first.text] + [
                            self.resolve_argument(argument, seen).text
                            for argument in node.args[1:]
                        ]
                        return _literal('/'.join(parts), node)
                    return _unknown(node, prefix=prefix)

        if isinstance(node, ast.Subscript):
            sequence = self.resolve_sequence(node.value, seen)
            slice_node = _constant_slice(node)
            if (sequence is not None
                    and _CONSTANT is not None
                    and isinstance(slice_node, _CONSTANT)):
                if isinstance(slice_node.value, int):
                    try:
                        return sequence[slice_node.value]
                    except IndexError:
                        pass

            mapped = self._dict_value(node, seen)
            if mapped is not None:
                extra_seen = seen
                if isinstance(node.value, ast.Name):
                    extra_seen = seen | {node.value.id}
                return self.resolve_argument(mapped, extra_seen)

        if isinstance(node, ast.IfExp):
            left = self.resolve_argument(node.body, seen)
            right = self.resolve_argument(node.orelse, seen)
            if (left.kind == LITERAL and right.kind == LITERAL
                    and left.text == right.text):
                return left
            if left.kind == LITERAL and right.kind == LITERAL:
                return _unknown(node, prefix=_NON_OPTION_PREFIX)

        return _unknown(node)

    def _dict_value(self, node, seen):
        slice_node = _constant_slice(node)
        key = _string_value(slice_node)
        if key is _MISSING:
            return None

        container = node.value
        if isinstance(container, ast.Name):
            if container.id in seen:
                return None
            value = self._lookup(container.id)
            if value is _MISSING or value is _AMBIGUOUS:
                return None
            container = value

        if not isinstance(container, ast.Dict):
            return None
        for dict_key, dict_value in zip(container.keys, container.values):
            if dict_key is not None and _string_value(dict_key) == key:
                return dict_value
        return None


def resolve_sequence(node, resolver):
    return resolver.resolve_sequence(node)


def _option_from_attached_prefix(contract, prefix):
    if not prefix or not prefix.startswith('-') or prefix == '-':
        return None
    if prefix.startswith('--'):
        name = prefix.split('=', 1)[0]
        option = contract.lookup_option(name)
        if option is not None and option.takes_value:
            return option
        return None
    option = contract.lookup_option(prefix[:2])
    if option is not None and option.takes_value:
        return option
    return None


class _State(object):
    def __init__(self, contract, program=None, base_index=1):
        self.contract = contract
        self.program = program or contract.name
        self.base_index = base_index
        self.terminated = False
        self.options_active = True
        self.positionals = 0
        self.subcommand = None
        self.expect_value = None
        self.pending_optional = None
        self.pending_unknown = None

    def argv_index(self, index):
        return self.base_index + index - 1


def _later_terminator(arguments, start, contract):
    if contract.terminator is None:
        return None
    for index in range(start, len(arguments)):
        argument = arguments[index]
        if argument.kind == LITERAL and argument.text == contract.terminator:
            return index + 1
    return None


def _conditional_message(program, index, argument, state, terminator_index):
    if argument.kind == SPREAD:
        condition = (
            'the expanded argument list at argv[{}] can inject options into '
            '"{}": if any expanded element starts with \'-\' before \'--\', '
            'it is parsed as an option'
        ).format(index, program)
    elif state.pending_optional is not None:
        condition = (
            'the external value at argv[{}] follows an optional-value option; '
            'if it starts with \'-\' the option does not consume it and "{}" '
            'parses it as an option'
        ).format(index, program)
    elif state.pending_unknown is not None:
        condition = (
            'the external value at argv[{}] follows an unrecognized option; '
            'if that option is a flag and this value starts with \'-\', "{}" '
            'parses it as an option'
        ).format(index, program)
    else:
        condition = (
            'the external value at argv[{}] can change argument roles for '
            '"{}": if it starts with \'-\' (for example \'-h\') it is parsed '
            'as an option'
        ).format(index, program)

    if terminator_index is not None:
        condition += (
            '; the \'--\' at argv[{}] appears too late: it is after this '
            'argument and cannot protect it'
        ).format(terminator_index)

    return condition


def _handle_literal(argument, index, state, arguments):
    text = argument.text

    if state.terminated or not state.options_active:
        state.positionals += 1
        return None

    if state.expect_value is not None:
        option = state.expect_value
        state.expect_value = None
        if option.ends_options:
            state.options_active = False
        if not option.value_allows_dash and text.startswith('-') and text != '-':
            return None
        return None

    if state.pending_optional is not None:
        option = state.pending_optional
        state.pending_optional = None
        if option.value_allows_dash and not text.startswith('-'):
            if option.ends_options:
                state.options_active = False
            return None
        if text == '-':
            return None

    if state.pending_unknown is not None:
        state.pending_unknown = None
        return None

    if state.contract.supports_terminator(text):
        state.terminated = True
        return None

    if text.startswith('--') and text != '--':
        name, separator, attached = text.partition('=')
        option = state.contract.lookup_option(name)
        if option is None:
            if not separator:
                state.pending_unknown = text
            return None
        if separator:
            if option.ends_options:
                state.options_active = False
            return None
        if option.takes_value:
            if option.value_attached_only:
                return None
            if option.value_optional:
                state.pending_optional = option
            else:
                state.expect_value = option
        return None

    if text.startswith('-') and text != '-':
        option_name, separator, attached = text.partition('=')
        exact_option = state.contract.lookup_option(option_name)
        if exact_option is not None and len(option_name) > 2:
            if exact_option.takes_value:
                if separator or attached:
                    if exact_option.ends_options:
                        state.options_active = False
                    return None
                if exact_option.value_attached_only:
                    return None
                if exact_option.value_optional:
                    state.pending_optional = exact_option
                else:
                    state.expect_value = exact_option
            elif exact_option.ends_options:
                state.options_active = False
            return None

        offset = 1
        while offset < len(text):
            name = '-' + text[offset]
            option = state.contract.lookup_option(name)
            if option is None:
                state.pending_unknown = name
                return None
            if option.takes_value:
                attached = text[offset + 1:]
                if attached:
                    if option.ends_options:
                        state.options_active = False
                    return None
                if option.value_attached_only:
                    return None
                if option.value_optional:
                    state.pending_optional = option
                else:
                    state.expect_value = option
                return None
            offset += 1
        return None

    if (state.contract.old_style_options
            and state.subcommand is None
            and state.positionals == 0
            and text):
        options = []
        for character in text:
            option = state.contract.lookup_option('-' + character)
            if option is None:
                options = None
                break
            options.append(option)
        if options:
            for option in options:
                if option.takes_value:
                    state.expect_value = option
                    break
            return None

    if state.contract.subcommands and state.subcommand is None:
        subcommand = state.contract.subcommands.get(text)
        if subcommand is None:
            subcommand = state.contract.subcommands.get('custom')
        if subcommand is not None:
            state.subcommand = text
            state.contract = subcommand
            state.positionals = 1
            return None

    state.positionals += 1
    if state.contract.stop_options_at_first_positional:
        state.options_active = False
    return None


def _handle_unknown(argument, index, state, arguments):
    if state.terminated or not state.options_active:
        state.positionals += 1
        return None

    if state.expect_value is not None:
        option = state.expect_value
        state.expect_value = None
        if option.ends_options:
            state.options_active = False
        if argument.kind == SPREAD:
            terminator_index = _later_terminator(arguments, index, state.contract)
            condition = (
                'the expanded value at argv[{}] is not provably a single '
                'option value for "{}": only its first element can be '
                'consumed by the option, and any later element that starts '
                'with \'-\' is parsed as an option'
            ).format(state.argv_index(index), state.program)
            if terminator_index is not None:
                condition += (
                    '; the \'--\' at argv[{}] appears too late: it is after '
                    'this expansion and cannot protect it'
                ).format(state.argv_index(terminator_index))
            return Finding(argument, state.argv_index(index), state.program, condition)
        if option.value_allows_dash:
            return None
        terminator_index = _later_terminator(arguments, index, state.contract)
        return Finding(
            argument, state.argv_index(index), state.program,
            _conditional_message(
                state.program, state.argv_index(index), argument,
                _State(state.contract, state.program, state.base_index),
                state.argv_index(terminator_index)
                if terminator_index is not None else None
            )
        )

    if argument.provably_non_option:
        if (state.pending_optional is not None
                and state.pending_optional.ends_options):
            state.options_active = False
        state.pending_optional = None
        state.pending_unknown = None
        state.positionals += 1
        if state.contract.stop_options_at_first_positional:
            state.options_active = False
        return None

    attached_option = _option_from_attached_prefix(
        state.contract, argument.prefix
    )
    if attached_option is not None:
        state.pending_optional = None
        state.pending_unknown = None
        return None

    if argument.kind == SPREAD:
        terminator_index = _later_terminator(arguments, index, state.contract)
        return Finding(
            argument, state.argv_index(index), state.program,
            _conditional_message(
                state.program, state.argv_index(index), argument, state,
                state.argv_index(terminator_index) if terminator_index is not None else None
            )
        )

    if state.pending_optional is not None or state.pending_unknown is not None:
        finding_state = _State(state.contract, state.program, state.base_index)
        finding_state.pending_optional = state.pending_optional
        finding_state.pending_unknown = state.pending_unknown
        terminator_index = _later_terminator(arguments, index, state.contract)
        state.pending_optional = None
        state.pending_unknown = None
        return Finding(
            argument, state.argv_index(index), state.program,
            _conditional_message(
                state.program, state.argv_index(index), argument, finding_state,
                state.argv_index(terminator_index) if terminator_index is not None else None
            )
        )

    terminator_index = _later_terminator(arguments, index, state.contract)
    return Finding(
        argument, state.argv_index(index), state.program,
        _conditional_message(
            state.program, state.argv_index(index), argument, state,
            state.argv_index(terminator_index) if terminator_index is not None else None
        )
    )


def inspect_arguments(arguments, contract, program, base_index=1):
    """Return the first option-injection finding for ``arguments``.

    ``arguments`` excludes the executable name. Registered contracts determine
    whether a dash-leading value would be an option or a value at each point.
    """
    arguments = coerce_arguments(arguments)
    state = _State(contract, program, base_index)
    for index, argument in enumerate(arguments, 1):
        if argument.kind == LITERAL:
            finding = _handle_literal(argument, index, state, arguments)
        else:
            finding = _handle_unknown(argument, index, state, arguments)
        if finding is not None:
            finding.program = program
            return finding
    return None


def _option_scan(arguments, contract, start=1):
    """Skip a wrapper's options and return the next argument index.

    Only literal options are relevant here. An external value in the wrapper
    prefix cannot be attributed to a target program contract, so the caller
    declines to analyze the wrapped command.
    """
    expect_value = None
    pending_optional = None
    pending_unknown = None
    terminated = False
    index = start

    while index < len(arguments):
        argument = arguments[index]
        if expect_value is not None:
            expect_value = None
            index += 1
            continue

        if argument.kind != LITERAL:
            return None, index

        text = argument.text
        if terminated:
            return text, index

        if pending_optional is not None:
            pending_optional = None
            if not text.startswith('-'):
                index += 1
                continue

        if pending_unknown is not None:
            pending_unknown = None

        if contract.supports_terminator(text):
            terminated = True
            index += 1
            continue

        if text.startswith('--') and text != '--':
            name, separator, _ = text.partition('=')
            option = contract.lookup_option(name)
            if option is not None and option.takes_value and not separator:
                if option.value_attached_only:
                    pass
                elif option.value_optional:
                    pending_optional = option
                else:
                    expect_value = option
            elif option is None and not separator:
                pending_unknown = text
            index += 1
            continue

        if text.startswith('-') and text != '-':
            option_name, separator, _ = text.partition('=')
            exact_option = contract.lookup_option(option_name)
            if exact_option is not None and len(option_name) > 2:
                if exact_option.takes_value and not separator:
                    if exact_option.value_attached_only:
                        pass
                    elif exact_option.value_optional:
                        pending_optional = exact_option
                    else:
                        expect_value = exact_option
                index += 1
                continue

            offset = 1
            while offset < len(text):
                name = '-' + text[offset]
                option = contract.lookup_option(name)
                if option is None:
                    pending_unknown = name
                    break
                if option.takes_value:
                    attached = text[offset + 1:]
                    if not attached:
                        if option.value_attached_only:
                            pass
                        elif option.value_optional:
                            pending_optional = option
                        else:
                            expect_value = option
                    break
                offset += 1
            index += 1
            continue

        return text, index

    return None, index


def _env_command_index(arguments):
    contract = subprocess_contracts.get_contract('env')
    text, index = _option_scan(arguments, contract, start=1)
    if text is None:
        return None
    while index < len(arguments):
        argument = arguments[index]
        if argument.kind != LITERAL:
            return None
        name, separator, _ = argument.text.partition('=')
        if separator and name:
            index += 1
            continue
        if contract.supports_terminator(argument.text):
            index += 1
            continue
        return index
    return None


def locate_program(arguments):
    """Resolve wrapper programs to the actual target and its remaining argv."""
    if not arguments or arguments[0].kind != LITERAL:
        return None, None, None, None

    program_index = 0
    while True:
        program = subprocess_contracts.program_name(arguments[program_index].text)
        contract = subprocess_contracts.get_contract(program)
        if contract is None:
            return None, None, None, None

        wrappers = (
            'env', 'sudo', 'doas', 'nice', 'timeout', 'xargs',
            'nohup', 'stdbuf',
        )
        if program not in wrappers:
            return (
                program,
                arguments[program_index + 1:],
                None,
                program_index + 1,
            )

        relative = arguments[program_index:]
        if program == 'env':
            command_index = _env_command_index(relative)
            if command_index is None:
                finding = inspect_arguments(
                    relative[1:], contract, program,
                    base_index=program_index + 1
                )
                return None, None, finding, None
        elif program == 'timeout':
            text, index = _option_scan(relative, contract, start=1)
            if text is None:
                finding = inspect_arguments(
                    relative[1:index + 1], contract, program,
                    base_index=program_index + 1
                )
                return None, None, finding, None
            text, command_index = _option_scan(relative, contract, start=index + 1)
            if text is None:
                finding = inspect_arguments(
                    relative[1:command_index + 1], contract, program,
                    base_index=program_index + 1
                )
                return None, None, finding, None
        else:
            text, command_index = _option_scan(relative, contract, start=1)
            if text is None:
                finding = inspect_arguments(
                    relative[1:command_index + 1], contract, program,
                    base_index=program_index + 1
                )
                return None, None, finding, None

        if command_index is None or command_index >= len(relative):
            return None, None, None, None
        command = relative[command_index]
        if command.kind != LITERAL:
            finding = inspect_arguments(
                relative[1:command_index + 1], contract, program,
                base_index=program_index + 1
            )
            return None, None, finding, None
        program_index += command_index


def analyze_argv(arguments):
    """Analyze an argv sequence starting with the executable name."""
    arguments = coerce_arguments(arguments)
    if not arguments:
        return None
    program, command_arguments, wrapper_finding, base_index = locate_program(arguments)
    if wrapper_finding is not None:
        return wrapper_finding
    if program is None or command_arguments is None:
        return None
    contract = subprocess_contracts.get_contract(program)
    if contract is None:
        return None
    return inspect_arguments(
        command_arguments, contract, program, base_index=base_index
    )


analyze_arguments = analyze_argv
