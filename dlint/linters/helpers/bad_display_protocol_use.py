#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import ast
import fnmatch

from .. import base
from ... import namespace
from ... import tree


DISPLAY_PROTOCOLS = ('str', 'repr', 'format')

_PROTOCOL_ALIASES = {
    'str': 'str',
    '__str__': 'str',
    'string': 'str',
    's': 'str',
    'unicode': 'str',
    'repr': 'repr',
    '__repr__': 'repr',
    'r': 'repr',
    'ascii': 'ascii',
    '__ascii__': 'ascii',
    'a': 'ascii',
    'format': 'format',
    '__format__': 'format',
    'fmt': 'format',
    'format_spec': 'format',
    'fstring': 'format',
    'f-string': 'format',
    'all': 'all',
    '*': 'all',
}

_SAFE_WORDS = frozenset([
    '1',
    'allow',
    'allowed',
    'approved',
    'hidden',
    'mask',
    'masked',
    'obfuscated',
    'ok',
    'redact',
    'redacted',
    'safe',
    'sanitize',
    'sanitized',
    'scrubbed',
    'secret',
    'true',
    'yes',
])

_UNSAFE_WORDS = frozenset([
    '0',
    'deny',
    'denied',
    'exposed',
    'exposes',
    'false',
    'leaked',
    'leak',
    'leaks',
    'no',
    'raw',
    'reveals',
    'unsafe',
])

_MODEL_NAMES = frozenset([
    'DISPLAY_PROTOCOLS',
    'DISPLAY_PROTOCOL_MODEL',
    'DISPLAY_MODEL',
    'DISPLAY_PROTOCOL_OBJECTS',
    'DISPLAY_RULES',
    'DLINT_DISPLAY_MODEL',
    'DLINT_DISPLAY_PROTOCOLS',
    'DLINT_MODEL',
    'OBJECT_DISPLAY_PROTOCOLS',
    'OBJECT_MODEL',
    'OBJECT_PROTOCOLS',
    'PROTOCOL_MODEL',
    'PROTECTED_PROTOCOLS',
    'REDACTION_MODEL',
    'SANITIZATION_MODEL',
    'SECRET_DISPLAY_PROTOCOLS',
    'PROTECTED_DISPLAY_OBJECTS',
    'PROTECTED_OBJECTS',
    'PROTECTED_TYPES',
    'SECRET_OBJECTS',
    'SECRET_PROTOCOLS',
    'SENSITIVE_ATTRIBUTES',
    'SENSITIVE_PROTOCOLS',
    'SECRET_TYPES',
    'SENSITIVE_DISPLAY_PROTOCOLS',
    'SENSITIVE_NAMES',
    'SENSITIVE_VARIABLES',
    'SECRET_NAMES',
    'SENSITIVE_OBJECTS',
    'SENSITIVE_TYPES',
    '__display_protocols__',
    '__display_model__',
    '__dlint_display_protocols__',
    '__dlint_model__',
    '__dlint_protocols__',
    '__secret_protocols__',
    'display_model',
    'display_protocol_model',
    'display_protocols',
    'disclosure_model',
    'disclosure_protocols',
    'object_display_protocols',
    'protocol_model',
    'protected_display_protocols',
    'sensitive_display_protocols',
    'sensitive_names',
    'sensitive_objects',
    'sensitive_types',
    'sensitive_variables',
    'secret_names',
    'secret_objects',
    'secret_types',
])

_ADAPTER_NAMES = frozenset([
    'ADAPTERS',
    'APPROVED_ADAPTERS',
    'APPROVED_DISPLAY_ADAPTERS',
    'DISPLAY_ADAPTER',
    'DISPLAY_ADAPTERS',
    'REDACTORS',
    'SAFE_DISPLAY_ADAPTERS',
    'SAFE_ADAPTERS',
    'SANITIZING_ADAPTERS',
    'TRUSTED_ADAPTERS',
    '__dlint_adapters__',
    'adapters',
    'approved_adapters',
    'approved_display_adapters',
    'display_adapters',
    'redactors',
    'safe_adapters',
    'sanitizers',
    'sanitizing_adapters',
])

_MODEL_OPTION_KEYS = frozenset([
    'adapter',
    'adapters',
    'allowed',
    'allowed_protocols',
    'approved',
    'approved_adapters',
    'approved_protocols',
    'default',
    'denied_protocols',
    'display_adapters',
    'display_protocols',
    'leaking_protocols',
    'models',
    'names',
    'objects',
    'protocols',
    'redactors',
    'redacted_protocols',
    'sanitizers',
    'sanitized_protocols',
    'safe',
    'safe_adapters',
    'safe_protocols',
    'sensitive',
    'sensitive_objects',
    'unredacted_protocols',
    'unapproved_protocols',
    'unmasked_protocols',
    'unsafe_protocols',
    'types',
    'variables',
])

_LOG_METHODS = frozenset([
    'critical',
    'debug',
    'error',
    'exception',
    'info',
    'log',
    'warn',
    'warning',
])


def _protocol_name(name):
    if not isinstance(name, str):
        return None

    return _PROTOCOL_ALIASES.get(name.strip().lower())


def _status(value):
    if isinstance(value, bool):
        return 'safe' if value else 'unsafe'
    if isinstance(value, int):
        return 'safe' if value else 'unsafe'
    if value is None:
        return 'unknown'
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in _SAFE_WORDS:
            return 'safe'
        if lowered in _UNSAFE_WORDS:
            return 'unsafe'
        if lowered in ('unknown', 'unreviewed', 'undefined'):
            return 'unknown'
    if isinstance(value, (list, tuple, set, frozenset)):
        states = [_status(item) for item in value]
        if 'unsafe' in states:
            return 'unsafe'
        if states and all(state == 'safe' for state in states):
            return 'safe'
        return 'unknown'
    if isinstance(value, dict):
        nested = value.get('safe', value.get('approved'))
        if nested is not None:
            return _status(nested)
    return 'unknown'


class DisplayProfile(object):
    def __init__(self, approved=None, denied=None, default_safe=False):
        self.approved = set(approved or ())
        self.denied = set(denied or ())
        self.default_safe = bool(default_safe)

    def is_safe(self, protocol):
        protocol = _protocol_name(protocol) or protocol

        if protocol in self.approved:
            return True
        if protocol in self.denied:
            return False
        if protocol == 'ascii':
            if 'repr' in self.approved:
                return True
            if 'repr' in self.denied:
                return False
        if 'all' in self.approved:
            return True
        if 'all' in self.denied:
            return False
        return self.default_safe


def _protocols_from_sequence(values):
    approved = set()
    for value in values:
        protocol = _protocol_name(value)
        if protocol == 'all':
            approved.update(DISPLAY_PROTOCOLS)
            approved.add('ascii')
        elif protocol:
            approved.add(protocol)
    return approved


def _profile_from_value(value):
    if value is None:
        return DisplayProfile(approved=('str',))

    if isinstance(value, bool):
        return DisplayProfile(
            approved=DISPLAY_PROTOCOLS if value else (),
            default_safe=bool(value),
        )

    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in _SAFE_WORDS:
            return DisplayProfile(
                approved=DISPLAY_PROTOCOLS + ('ascii',),
                default_safe=True,
            )
        if lowered in _UNSAFE_WORDS:
            return DisplayProfile()

        protocols = [
            item for item in value.replace('|', ',').replace(' ', ',').split(',')
            if item
        ]
        return DisplayProfile(approved=_protocols_from_sequence(protocols))

    if isinstance(value, (list, tuple, set, frozenset)):
        return DisplayProfile(approved=_protocols_from_sequence(value))

    if not isinstance(value, dict):
        return DisplayProfile()

    approved = set()
    denied = set()
    default_safe = False

    for option in (
        'protocols',
        'display_protocols',
        'safe_protocols',
        'approved_protocols',
        'allowed_protocols',
        'sanitized_protocols',
        'redacted_protocols',
    ):
        if option in value:
            nested = _profile_from_value(value[option])
            approved.update(nested.approved)
            denied.update(nested.denied)
            default_safe = default_safe or nested.default_safe

    for option in ('safe', 'approved', 'allowed', 'sanitized', 'redacted'):
        if option in value:
            nested = _profile_from_value(value[option])
            approved.update(nested.approved)
            approved.update(nested.denied)

    for option in (
        'unsafe',
        'denied',
        'leaks',
        'raw',
        'unsafe_protocols',
        'unapproved_protocols',
        'denied_protocols',
        'leaking_protocols',
        'unredacted_protocols',
        'unmasked_protocols',
    ):
        if option in value:
            nested = _profile_from_value(value[option])
            denied.update(nested.approved)
            denied.update(nested.denied)

    if 'default' in value:
        default_safe = _status(value['default']) == 'safe'

    for key, status in value.items():
        normalized = _protocol_name(key)
        if not normalized or key in _MODEL_OPTION_KEYS:
            continue

        protocol_targets = (
            DISPLAY_PROTOCOLS + ('ascii',)
            if normalized == 'all'
            else (normalized,)
        )
        state = _status(status)
        if state == 'safe':
            approved.update(protocol_targets)
        else:
            denied.update(protocol_targets)

    return DisplayProfile(
        approved=approved,
        denied=denied,
        default_safe=default_safe,
    )


class AdapterSpec(object):
    def __init__(self, always_safe=True, protocol=None):
        self.always_safe = bool(always_safe)
        self.protocol = _protocol_name(protocol) if protocol else None


class DisplayModel(object):
    def __init__(self):
        self.objects = []
        self.adapters = []
        self.universal_profile = None

    def add(self, value, kind='objects', pattern=None):
        if value is None:
            return

        if isinstance(value, str):
            value = [value]

        if isinstance(value, (list, tuple, set, frozenset)):
            self._add_sequence(value, kind, pattern)
            return

        if not isinstance(value, dict):
            return

        option_keys = set(value) & _MODEL_OPTION_KEYS
        object_options = value.get('objects', value.get('models'))
        if object_options is None and 'names' in value:
            object_options = value['names']
        if object_options is None and 'variables' in value:
            object_options = value['variables']
        if object_options is None and 'sensitive_objects' in value:
            object_options = value['sensitive_objects']
        if object_options is None and 'sensitive' in value:
            object_options = value['sensitive']
        if object_options is None and 'types' in value:
            object_options = value['types']

        adapter_options = value.get('adapters')
        if adapter_options is None and 'adapter' in value:
            adapter_options = value['adapter']
        if adapter_options is None and 'approved_adapters' in value:
            adapter_options = value['approved_adapters']
        if adapter_options is None and 'display_adapters' in value:
            adapter_options = value['display_adapters']
        if adapter_options is None and 'safe_adapters' in value:
            adapter_options = value['safe_adapters']
        if adapter_options is None and 'redactors' in value:
            adapter_options = value['redactors']
        if adapter_options is None and 'sanitizers' in value:
            adapter_options = value['sanitizers']

        if object_options is not None:
            self.add(object_options, 'objects', pattern)
        if adapter_options is not None:
            self.add(adapter_options, 'adapters', pattern)

        non_options = {
            key: inner_value
            for key, inner_value in value.items()
            if key not in _MODEL_OPTION_KEYS
        }

        if not non_options:
            if pattern and kind == 'objects' and option_keys:
                self.objects.append((pattern, _profile_from_value(value)))
            return

        if all(_protocol_name(key) for key in non_options):
            if kind == 'adapters':
                for inner_value in non_options.values():
                    names = inner_value
                    if not isinstance(names, (list, tuple, set, frozenset)):
                        names = [names]
                    self.adapters.extend(
                        (name, AdapterSpec())
                        for name in names
                        if isinstance(name, str)
                    )
                return
            profile = _profile_from_value(non_options)
            if pattern:
                self.objects.append((pattern, profile))
            else:
                self._merge_universal(profile)
            return

        for object_pattern, entry in non_options.items():
            if kind == 'adapters':
                self._add_adapter_entry(object_pattern, entry)
            else:
                self._add_object_entry(object_pattern, entry)

    def _add_sequence(self, values, kind, pattern):
        for value in values:
            if isinstance(value, str):
                if kind == 'adapters':
                    self.adapters.append((value, AdapterSpec()))
                else:
                    self.objects.append((value, _profile_from_value(None)))
                continue

            if isinstance(value, dict):
                name = (
                    value.get('name')
                    or value.get('path')
                    or value.get('object')
                    or value.get('type')
                    or value.get('module_path')
                    or pattern
                )
                if kind == 'adapters':
                    self._add_adapter_entry(name, value)
                else:
                    self._add_object_entry(name, value)

    def _add_object_entry(self, pattern, entry):
        pattern = self._pattern_name(pattern)
        if not pattern:
            return
        self.objects.append((pattern, _profile_from_value(entry)))

        if not isinstance(entry, dict):
            return

        for key in ('adapters', 'approved_adapters', 'display_adapters',
                    'safe_adapters', 'redactors', 'sanitizers'):
            if key in entry:
                self.add(entry[key], 'adapters', pattern)

    def _add_adapter_entry(self, pattern, entry):
        pattern = self._pattern_name(pattern)
        if not pattern:
            return

        if isinstance(entry, dict):
            if 'protocol' in entry:
                if _status(entry['protocol']) == 'unsafe':
                    return
            if entry.get('safe') is False or entry.get('approved') is False:
                return
            if entry.get('unsafe') is True:
                return
        elif entry is False:
            return

        self.adapters.append((pattern, AdapterSpec()))

    @staticmethod
    def _pattern_name(pattern):
        if isinstance(pattern, str):
            return pattern
        return getattr(pattern, '__name__', None)

    def _merge_universal(self, profile):
        if self.universal_profile is None:
            self.universal_profile = profile
            return

        self.universal_profile.approved.update(profile.approved)
        self.universal_profile.denied.update(profile.denied)
        self.universal_profile.default_safe = (
            self.universal_profile.default_safe or profile.default_safe
        )

    def object_profile(self, paths, name=None):
        candidates = [path for path in paths if path]
        if name:
            candidates.append(name)

        for pattern, profile in reversed(self.objects):
            if self._pattern_matches(pattern, candidates):
                return profile

        return self.universal_profile

    def name_profile(self, name):
        for pattern, profile in reversed(self.objects):
            if self._pattern_matches(pattern, [name]):
                return profile
        return None

    def adapter(self, paths, name=None):
        candidates = [path for path in paths if path]
        if name:
            candidates.append(name)

        for pattern, spec in reversed(self.adapters):
            if self._pattern_matches(pattern, candidates):
                return spec

        return None

    @staticmethod
    def _pattern_matches(pattern, candidates):
        if not isinstance(pattern, str):
            return False

        for candidate in candidates:
            if not candidate:
                continue
            if pattern == candidate:
                return True
            if '*' in pattern and fnmatch.fnmatchcase(candidate, pattern):
                return True
            if candidate.endswith('.' + pattern):
                return True
            if pattern.endswith('.' + candidate):
                return True

            pattern_parts = pattern.split('.')
            candidate_parts = candidate.split('.')
            if candidate_parts[:len(pattern_parts)] == pattern_parts:
                return True
            if pattern_parts[-1] == candidate_parts[-1]:
                return True
            if '.' not in pattern and pattern in candidate_parts:
                return True

        return False


class DisplayValue(object):
    def __init__(self, kind='unknown', profile=None, elements=None,
                 literal=None, mapping=None, container_kind=None):
        self.kind = kind
        self.profile = profile
        self.elements = list(elements or [])
        self.literal = literal
        self.mapping = mapping or {}
        self.container_kind = container_kind

    @classmethod
    def sensitive(cls, profile):
        return cls(kind='sensitive', profile=profile)

    @classmethod
    def safe(cls, literal=None):
        return cls(kind='safe', literal=literal)

    @classmethod
    def unknown(cls):
        return cls(kind='unknown')

    @classmethod
    def container(cls, elements, container_kind='list', mapping=None):
        return cls(
            kind='container',
            elements=elements,
            mapping=mapping,
            container_kind=container_kind,
        )


def _is_string(node):
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    return node.__class__.__name__ == 'Str'


def _string_value(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if node.__class__.__name__ == 'Str':
        return getattr(node, 's', None)
    return None


def _literal_value(node):
    try:
        return ast.literal_eval(node)
    except (ValueError, SyntaxError, TypeError, AttributeError):
        return None


class BadDisplayProtocolUseLinter(base.BaseLinter):
    """Report use of a display protocol that has not been approved for a
    declared sensitive object.

    Subclasses declare the object model with a 'display_protocols'
    dictionary, for example::

        {
            "example.Secret": {
                "str": True,
                "repr": False,
                "format": False,
            },
        }

    The model may also be declared in the analyzed module using one of the
    recognized 'DISPLAY_PROTOCOLS'-style module variables. Only explicitly
    approved protocols are considered sanitized; unknown custom formatting is
    reported without importing or executing the object's methods.
    """

    _code = 'DUO139'
    _error_tmpl = 'DUO139 use of unapproved object display protocol'
    off_by_default = False

    def __init__(self, *args, **kwargs):
        self._model_arguments = {}
        if args and isinstance(args[0], (dict, list, tuple, set, frozenset)):
            self._model_arguments['display_protocols'] = args[0]
            args = args[1:]

        for key in list(kwargs):
            lowered = key.lower()
            if any(
                token in lowered
                for token in (
                    'protocol',
                    'display',
                    'model',
                    'secret',
                    'sensitive',
                    'adapter',
                    'sanitiz',
                    'redact',
                )
            ):
                self._model_arguments[key] = kwargs.pop(key)

        for key in (
            'display_protocols',
            'display_model',
            'protocols',
            'sensitive_objects',
            'approved_adapters',
            'adapters',
        ):
            if key in kwargs:
                self._model_arguments[key] = kwargs.pop(key)

        self._model = DisplayModel()
        self._env = []
        self._attributes = {}
        self._reported = set()
        self._class_stack = []

        super(BadDisplayProtocolUseLinter, self).__init__(*args, **kwargs)

    def get_results(self):
        return self.results

    def visit_Module(self, node):
        if not self.namespace:
            self.namespace = namespace.Namespace.from_module_node(node)

        self._reported = set()
        self._env = [{}]
        self._attributes = {}
        self._class_stack = []
        self._model = DisplayModel()

        self._load_argument_model()
        self._collect_config_models()
        self._load_declared_models(node)
        self._load_class_models(node)

        for statement in node.body:
            self.analyze_statement(statement)

        self._env = []

    def _load_argument_model(self):
        for key, value in self._model_arguments.items():
            if key in ('approved_adapters', 'adapters'):
                self._model.add(value, 'adapters')
            else:
                self._model.add(value, 'objects')

    def _load_declared_models(self, module_node):
        for statement in module_node.body:
            self._load_model_statement(statement, pattern=None)

    def _load_class_models(self, module_node):
        for statement in module_node.body:
            if not isinstance(statement, ast.ClassDef):
                continue

            for inner in statement.body:
                self._load_model_statement(
                    inner,
                    pattern=statement.name,
                    only_class_names=True,
                )

    def _load_model_statement(self, statement, pattern=None,
                              only_class_names=False):
        if isinstance(statement, ast.Assign):
            targets = statement.targets
            value_node = statement.value
        elif isinstance(statement, ast.AnnAssign):
            targets = [statement.target]
            value_node = statement.value
        else:
            return False

        if value_node is None:
            return False

        for target in targets:
            if not isinstance(target, ast.Name):
                continue
            if target.id in _MODEL_NAMES:
                value = _literal_value(value_node)
                if value is None and isinstance(value_node, ast.Call) and value_node.args:
                    value = _literal_value(value_node.args[0])
                if value is not None:
                    self._model.add(value, 'objects', pattern)
                return True
            if target.id in _ADAPTER_NAMES:
                value = _literal_value(value_node)
                if value is None and isinstance(value_node, ast.Call) and value_node.args:
                    value = _literal_value(value_node.args[0])
                if value is not None:
                    self._model.add(value, 'adapters', pattern)
                return True

        return False

    def _collect_config_models(self):
        for name in _MODEL_NAMES:
            try:
                value = getattr(self, name, None)
            except Exception:
                continue
            if value is not None:
                self._model.add(value, 'objects')

        for name in _ADAPTER_NAMES:
            try:
                value = getattr(self, name, None)
            except Exception:
                continue
            if value is not None:
                self._model.add(value, 'adapters')

        for name, value in list(self.__dict__.items()):
            if name.startswith('_'):
                continue
            lowered = name.lower()
            if any(
                token in lowered
                for token in (
                    'protocol',
                    'display',
                    'model',
                    'secret',
                    'sensitive',
                    'adapter',
                    'sanitiz',
                    'redact',
                )
            ):
                kind = 'adapters' if 'adapter' in lowered else 'objects'
                self._model.add(value, kind)

        for cls in type(self).__mro__:
            for name, value in cls.__dict__.items():
                if name in _MODEL_NAMES and not isinstance(value, property):
                    self._model.add(value, 'objects')
                elif name in _ADAPTER_NAMES and not isinstance(value, property):
                    self._model.add(value, 'adapters')
                elif isinstance(value, property) and any(
                    token in name.lower()
                    for token in (
                        'protocol',
                        'display',
                        'model',
                        'secret',
                        'sensitive',
                        'adapter',
                        'sanitiz',
                        'redact',
                    )
                ):
                    try:
                        declared = getattr(self, name)
                    except Exception:
                        continue
                    kind = (
                        'adapters'
                        if 'adapter' in name.lower()
                        else 'objects'
                    )
                    self._model.add(declared, kind)
                elif any(
                    token in name.lower()
                    for token in (
                        'protocol',
                        'display_model',
                        'display',
                        'model',
                        'secret',
                        'sensitive',
                        'objects',
                        'types',
                    )
                ) and isinstance(value, (dict, list, tuple, set, frozenset)):
                    self._model.add(value, 'objects')

    def analyze_statement(self, node):
        if node is None:
            return

        method = getattr(
            self,
            '_statement_' + node.__class__.__name__,
            None,
        )
        if method:
            method(node)
            return

        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.stmt):
                self.analyze_statement(child)
            elif isinstance(child, ast.expr):
                self.analyze_expression(child)

    def _statement_Expr(self, node):
        self.analyze_expression(node.value)

    def _statement_Assign(self, node):
        value_info = self.analyze_expression(node.value)
        for target in node.targets:
            self.bind_target(target, value_info)

    def _statement_AnnAssign(self, node):
        self.analyze_expression(node.annotation)
        value_info = self.analyze_expression(node.value)
        self.bind_target(node.target, value_info, node.annotation)

    def _statement_AugAssign(self, node):
        if isinstance(node.op, ast.Mod):
            target_info = self.analyze_expression(node.target)
            right_info = self.analyze_expression(node.value)
            self._check_percent(
                node,
                target_info,
                right_info,
                right_node=node.value,
            )
            self.bind_target(node.target, DisplayValue.safe())
            return

        self.analyze_expression(node.value)

    def _statement_Return(self, node):
        self.analyze_expression(node.value)

    def _statement_Raise(self, node):
        self.analyze_expression(node.exc)
        self.analyze_expression(node.cause)

    def _statement_Assert(self, node):
        self.analyze_expression(node.test)
        self.analyze_expression(node.msg)

    def _statement_Delete(self, node):
        for target in node.targets:
            self._unbind_target(target)

    def _statement_If(self, node):
        self.analyze_expression(node.test)
        for statement in node.body:
            self.analyze_statement(statement)
        for statement in node.orelse:
            self.analyze_statement(statement)

    def _statement_While(self, node):
        self.analyze_expression(node.test)
        for statement in node.body:
            self.analyze_statement(statement)
        for statement in node.orelse:
            self.analyze_statement(statement)

    def _statement_For(self, node):
        iter_info = self.analyze_expression(node.iter)
        self.bind_target(node.target, self._iteration_value(iter_info))
        for statement in node.body:
            self.analyze_statement(statement)
        for statement in node.orelse:
            self.analyze_statement(statement)

    def _statement_AsyncFor(self, node):
        self._statement_For(node)

    def _statement_With(self, node):
        for item in node.items:
            context_info = self.analyze_expression(item.context_expr)
            if item.optional_vars is not None:
                self.bind_target(item.optional_vars, context_info)
        for statement in node.body:
            self.analyze_statement(statement)

    def _statement_AsyncWith(self, node):
        self._statement_With(node)

    def _statement_Try(self, node):
        for statement in node.body:
            self.analyze_statement(statement)
        for handler in node.handlers:
            self.analyze_expression(handler.type)
            if handler.name:
                self._bind_name(handler.name, DisplayValue.unknown())
            for statement in handler.body:
                self.analyze_statement(statement)
        for statement in node.orelse:
            self.analyze_statement(statement)
        for statement in node.finalbody:
            self.analyze_statement(statement)

    def _statement_TryStar(self, node):
        self._statement_Try(node)

    def _statement_FunctionDef(self, node):
        for decorator in node.decorator_list:
            self.analyze_expression(decorator)

        args = node.args
        for default in list(args.defaults) + [
            value for value in args.kw_defaults if value is not None
        ]:
            self.analyze_expression(default)

        for annotation in self._argument_annotations(args):
            self.analyze_expression(annotation)

        self._env.append({})
        self._bind_arguments(args)
        for statement in node.body:
            self.analyze_statement(statement)
        self._env.pop()

    def _statement_AsyncFunctionDef(self, node):
        self._statement_FunctionDef(node)

    def _statement_ClassDef(self, node):
        for decorator in node.decorator_list:
            self.analyze_expression(decorator)
        for base in node.bases:
            self.analyze_expression(base)
        for keyword in node.keywords:
            self.analyze_expression(keyword.value)

        self._env.append({})
        self._class_stack.append(node.name)
        for statement in node.body:
            self.analyze_statement(statement)
        self._class_stack.pop()
        self._env.pop()

    def _statement_Match(self, node):
        self.analyze_expression(node.subject)
        for case in node.cases:
            self.analyze_expression(case.guard)
            for statement in case.body:
                self.analyze_statement(statement)

    def analyze_expression(self, node):
        if node is None:
            return DisplayValue.unknown()

        method = getattr(
            self,
            '_expression_' + node.__class__.__name__,
            None,
        )
        if method:
            return method(node)

        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.analyze_expression(child)
            elif isinstance(child, ast.comprehension):
                self._analyze_comprehension(child)

        return DisplayValue.unknown()

    def _expression_Constant(self, node):
        if isinstance(node.value, str):
            return DisplayValue.safe(literal=node.value)
        return DisplayValue.safe()

    def _expression_Str(self, node):
        return DisplayValue.safe(literal=node.s)

    def _expression_Bytes(self, node):
        return DisplayValue.safe()

    def _expression_Num(self, node):
        return DisplayValue.safe()

    def _expression_NameConstant(self, node):
        return DisplayValue.safe()

    def _expression_Name(self, node):
        return self._lookup(node.id)

    def _expression_Attribute(self, node):
        path = tree.module_path_str(node)
        info = self._lookup(path)
        if info.kind != 'unknown':
            return info
        self.analyze_expression(node.value)
        return DisplayValue.unknown()

    def _expression_Subscript(self, node):
        value_info = self.analyze_expression(node.value)
        self.analyze_expression(node.slice)

        if value_info.kind == 'container':
            key = self._literal_key(node.slice)
            if key is not None and key in value_info.mapping:
                return value_info.mapping[key]

            index = _literal_value(node.slice)
            if isinstance(index, int) and not isinstance(index, bool):
                try:
                    return value_info.elements[index]
                except IndexError:
                    return DisplayValue.unknown()

        return DisplayValue.unknown()

    def _expression_Slice(self, node):
        self.analyze_expression(node.lower)
        self.analyze_expression(node.upper)
        self.analyze_expression(node.step)
        return DisplayValue.unknown()

    def _expression_Index(self, node):
        return self.analyze_expression(node.value)

    def _expression_Starred(self, node):
        return self.analyze_expression(node.value)

    def _expression_List(self, node):
        return DisplayValue.container(
            [self.analyze_expression(element) for element in node.elts],
            container_kind='list',
        )

    def _expression_Tuple(self, node):
        return DisplayValue.container(
            [self.analyze_expression(element) for element in node.elts],
            container_kind='tuple',
        )

    def _expression_Set(self, node):
        return DisplayValue.container(
            [self.analyze_expression(element) for element in node.elts],
            container_kind='set',
        )

    def _expression_Dict(self, node):
        elements = []
        mapping = {}
        for key_node, value_node in zip(node.keys, node.values):
            if key_node is not None:
                elements.append(self.analyze_expression(key_node))
            value_info = self.analyze_expression(value_node)
            elements.append(value_info)
            key = self._literal_key(key_node)
            if key is not None:
                mapping[key] = value_info
        return DisplayValue.container(
            elements,
            container_kind='dict',
            mapping=mapping,
        )

    def _expression_BinOp(self, node):
        if isinstance(node.op, ast.Mod):
            left_info = self.analyze_expression(node.left)
            right_info = self.analyze_expression(node.right)
            self._check_percent(
                node,
                left_info,
                right_info,
                right_node=node.right,
            )
            return DisplayValue.safe()

        left_info = self.analyze_expression(node.left)
        right_info = self.analyze_expression(node.right)
        if left_info.kind == 'safe' and right_info.kind == 'safe':
            literal = None
            if isinstance(node.op, ast.Add):
                if left_info.literal is not None and right_info.literal is not None:
                    literal = left_info.literal + right_info.literal
            return DisplayValue.safe(literal=literal)

        return DisplayValue.unknown()

    def _expression_BoolOp(self, node):
        infos = [self.analyze_expression(value) for value in node.values]
        if all(info.kind == 'safe' for info in infos):
            return DisplayValue.safe()
        return DisplayValue.unknown()

    def _expression_Compare(self, node):
        self.analyze_expression(node.left)
        for comparator in node.comparators:
            self.analyze_expression(comparator)
        return DisplayValue.safe()

    def _expression_UnaryOp(self, node):
        return self.analyze_expression(node.operand)

    def _expression_IfExp(self, node):
        self.analyze_expression(node.test)
        body_info = self.analyze_expression(node.body)
        else_info = self.analyze_expression(node.orelse)
        if body_info.kind == else_info.kind == 'sensitive':
            return body_info
        if body_info.kind == else_info.kind == 'container':
            return DisplayValue.container(body_info.elements + else_info.elements)
        if body_info.kind == else_info.kind == 'safe':
            return DisplayValue.safe()
        return DisplayValue.unknown()

    def _expression_NamedExpr(self, node):
        value_info = self.analyze_expression(node.value)
        self.bind_target(node.target, value_info)
        return value_info

    def _expression_Await(self, node):
        return self.analyze_expression(node.value)

    def _expression_Yield(self, node):
        return self.analyze_expression(node.value)

    def _expression_YieldFrom(self, node):
        return self.analyze_expression(node.value)

    def _expression_JoinedStr(self, node):
        for value in node.values:
            if isinstance(value, ast.FormattedValue):
                self._format_formatted_value(value)
            else:
                self.analyze_expression(value)
        return DisplayValue.safe()

    def _expression_FormattedValue(self, node):
        return self._format_formatted_value(node)

    def _format_formatted_value(self, node):
        value_info = self.analyze_expression(node.value)
        self.analyze_expression(node.format_spec)

        conversion = node.conversion
        has_spec = node.format_spec is not None and not self._empty_format_spec(
            node.format_spec
        )

        if conversion in (ord('s'), ord('S')):
            protocol = 'str'
        elif conversion in (ord('r'), ord('R')):
            protocol = 'repr'
        elif conversion in (ord('a'), ord('A')):
            protocol = 'ascii'
        elif conversion not in (-1, None):
            protocol = 'format'
        elif has_spec:
            protocol = 'format'
        else:
            protocol = 'str'

        self._check_display(value_info, protocol, node)
        return DisplayValue.safe()

    def _expression_Call(self, node):
        return self._call(node)

    def _expression_Lambda(self, node):
        args = node.args
        for default in list(args.defaults) + [
            value for value in args.kw_defaults if value is not None
        ]:
            self.analyze_expression(default)

        self._env.append({})
        self._bind_arguments(args)
        info = self.analyze_expression(node.body)
        self._env.pop()
        return info

    def _expression_ListComp(self, node):
        return self._comprehension_container(node, 'list')

    def _expression_SetComp(self, node):
        return self._comprehension_container(node, 'set')

    def _expression_GeneratorExp(self, node):
        return self._comprehension_container(node, 'generator')

    def _expression_DictComp(self, node):
        self._env.append({})
        for generator in node.generators:
            self._analyze_comprehension(generator)
        key_info = self.analyze_expression(node.key)
        value_info = self.analyze_expression(node.value)
        self._env.pop()
        return DisplayValue.container(
            [key_info, value_info],
            container_kind='dict',
        )

    def _expression_Repr(self, node):
        value_info = self.analyze_expression(node.value)
        self._check_display(value_info, 'repr', node)
        return DisplayValue.safe()

    def _comprehension_container(self, node, kind):
        self._env.append({})
        for generator in node.generators:
            self._analyze_comprehension(generator)
        element_info = self.analyze_expression(node.elt)
        self._env.pop()
        return DisplayValue.container([element_info], container_kind=kind)

    def _analyze_comprehension(self, generator):
        iter_info = self.analyze_expression(generator.iter)
        self.bind_target(generator.target, self._iteration_value(iter_info))
        for condition in generator.ifs:
            self.analyze_expression(condition)

    def _call(self, node):
        if self._is_logging_call(node):
            return self._check_logging_call(node)

        display_protocol = self._display_builtin_protocol(node)
        if display_protocol:
            return self._check_display_builtin(node, display_protocol)

        if isinstance(node.func, ast.Attribute):
            method_result = self._check_attribute_call(node)
            if method_result is not None:
                return method_result

        callee_paths = self._callee_paths(node.func)
        adapter = self._model.adapter(callee_paths)
        if adapter is not None:
            argument_infos = [
                self.analyze_expression(argument)
                for argument in node.args
            ] + [
                self.analyze_expression(keyword.value)
                for keyword in node.keywords
            ]
            if not adapter.always_safe and adapter.protocol:
                for info in argument_infos:
                    self._check_display(info, adapter.protocol, node)
            return DisplayValue.safe()

        container_info = self._container_constructor(node, callee_paths)
        if container_info is not None:
            return container_info

        for argument in node.args:
            self.analyze_expression(argument)
        for keyword in node.keywords:
            self.analyze_expression(keyword.value)

        profile = self._model.object_profile(callee_paths)
        if profile is not None:
            return DisplayValue.sensitive(profile)

        if callee_paths:
            cast_path = callee_paths[0]
            if cast_path.split('.')[-1] in ('cast', 'NewType') and node.args:
                cast_value = _string_value(node.args[0])
                if cast_value is not None:
                    annotation_paths = [cast_value]
                else:
                    annotation_paths = self._callee_paths_from_node(node.args[0])
                profile = self._model.object_profile(annotation_paths)
                if profile is not None:
                    return DisplayValue.sensitive(profile)

        return DisplayValue.unknown()

    def _check_display_builtin(self, node, protocol):
        if protocol == 'print':
            for argument in node.args:
                self._check_display(
                    self.analyze_expression(argument),
                    'str',
                    node,
                )
            for keyword in node.keywords:
                info = self.analyze_expression(keyword.value)
                if keyword.arg in ('sep', 'end'):
                    self._check_display(info, 'str', node)
            return DisplayValue.unknown()

        if node.args:
            self._check_display(
                self.analyze_expression(node.args[0]),
                protocol,
                node,
            )
        for argument in node.args[1:]:
            self.analyze_expression(argument)
        for keyword in node.keywords:
            self.analyze_expression(keyword.value)

        return DisplayValue.safe()

    def _check_attribute_call(self, node):
        attribute = node.func.attr

        if attribute in ('__str__', '__repr__', '__format__', '__ascii__'):
            protocol = {
                '__str__': 'str',
                '__repr__': 'repr',
                '__format__': 'format',
                '__ascii__': 'ascii',
            }[attribute]
            self._check_display(
                self.analyze_expression(node.func.value),
                protocol,
                node,
            )
            for argument in node.args:
                self.analyze_expression(argument)
            for keyword in node.keywords:
                self.analyze_expression(keyword.value)
            return DisplayValue.safe()

        if attribute != 'format':
            return None

        base_info = self.analyze_expression(node.func.value)
        format_string = base_info.literal
        if format_string is None:
            format_string = _string_value(node.func.value)

        if format_string is not None:
            return self._check_format_call(node, format_string)

        argument_infos = [
            self.analyze_expression(argument)
            for argument in node.args
        ] + [
            self.analyze_expression(keyword.value)
            for keyword in node.keywords
        ]

        if base_info.kind == 'sensitive' or any(
            self._contains_sensitive(info) for info in argument_infos
        ):
            self._report(node, 'format')
        return DisplayValue.safe()

    def _check_format_call(self, node, format_string):
        positional = list(node.args)
        keywords = {
            keyword.arg: keyword.value
            for keyword in node.keywords
            if keyword.arg is not None
        }
        analyzed_positional = []
        auto_index = 0
        consumed = set()

        for literal, field_name, format_spec, conversion in self._parse_format(
            format_string
        ):
            if field_name is None:
                continue

            base_name, has_nested = self._split_format_field(field_name)
            argument_node = None

            if base_name == '':
                if auto_index < len(positional):
                    argument_node = positional[auto_index]
                    consumed.add(auto_index)
                auto_index += 1
            elif base_name.isdigit():
                index = int(base_name)
                if index < len(positional):
                    argument_node = positional[index]
                    consumed.add(index)
            elif base_name in keywords:
                argument_node = keywords[base_name]

            if argument_node is None:
                continue

            if base_name.isdigit():
                index = int(base_name)
                while len(analyzed_positional) <= index:
                    analyzed_positional.append(None)
                if analyzed_positional[index] is None:
                    analyzed_positional[index] = self.analyze_expression(
                        argument_node
                    )
                argument_info = analyzed_positional[index]
            else:
                argument_info = self.analyze_expression(argument_node)

            if has_nested and argument_info.kind == 'sensitive':
                self._report(node, 'format')
                continue

            protocol = self._format_protocol(conversion, format_spec)
            self._check_display(argument_info, protocol, node)

        for index, argument in enumerate(positional):
            if index not in consumed:
                self.analyze_expression(argument)
        for keyword_node in keywords.values():
            self.analyze_expression(keyword_node)

        return DisplayValue.safe()

    def _check_logging_call(self, node):
        arguments = list(node.args)
        if not arguments:
            for keyword in node.keywords:
                self.analyze_expression(keyword.value)
            return DisplayValue.unknown()

        if self._logging_method(node) == 'log' and len(arguments) > 1:
            self.analyze_expression(arguments[0])
            message_node = arguments[1]
            delayed_nodes = arguments[2:]
        else:
            message_node = arguments[0]
            delayed_nodes = arguments[1:]

        message_info = self.analyze_expression(message_node)

        format_string = message_info.literal
        if format_string is None:
            format_string = _string_value(message_node)

        if not delayed_nodes:
            self._check_display(message_info, 'str', node)
            for keyword in node.keywords:
                self.analyze_expression(keyword.value)
            return DisplayValue.unknown()

        delayed_infos = []
        for delayed_node in delayed_nodes:
            if isinstance(delayed_node, ast.Starred):
                star_info = self.analyze_expression(delayed_node.value)
                delayed_infos.extend(self._flatten_star(star_info))
            else:
                delayed_infos.append(self.analyze_expression(delayed_node))

        if format_string is not None:
            self._check_percent_values(
                node,
                format_string,
                delayed_infos,
                delayed_nodes=delayed_nodes,
                right_info=(
                    delayed_infos[0] if len(delayed_infos) == 1 else None
                ),
            )
        elif any(self._contains_sensitive(info) for info in delayed_infos):
            self._report(node, 'format')

        for keyword in node.keywords:
            self.analyze_expression(keyword.value)

        return DisplayValue.unknown()

    def _check_percent(self, node, left_info, right_info, right_node=None):
        format_string = left_info.literal

        if format_string is not None:
            if isinstance(right_node, ast.Tuple):
                values = [
                    self.analyze_expression(element)
                    for element in right_node.elts
                ]
            elif (right_info.kind == 'container'
                    and right_info.container_kind == 'tuple'):
                values = right_info.elements
            else:
                values = [right_info]

            self._check_percent_values(
                node,
                format_string,
                values,
                right_info=right_info,
            )
            return

        if self._contains_sensitive(right_info):
            self._report(node, 'format')

    def _check_percent_values(self, node, format_string, values,
                              delayed_nodes=None, right_info=None):
        specifications = self._parse_percent(format_string)
        if not specifications:
            if any(self._contains_sensitive(info) for info in values):
                self._report(node, 'format')
            return

        mapping = {}
        if right_info is not None and right_info.kind == 'container':
            mapping = right_info.mapping

        value_index = 0
        for key, protocol in specifications:
            if key is not None:
                info = mapping.get(key, DisplayValue.unknown())
            else:
                if value_index >= len(values):
                    break
                info = values[value_index]
                value_index += 1

            self._check_display(info, protocol, node)

    def _display_builtin_protocol(self, node):
        func = node.func
        is_builtin_reference = (
            isinstance(func, ast.Name)
            or (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == 'builtins'
            )
        )
        if not is_builtin_reference:
            return None

        paths = self._callee_paths(node.func)
        if not paths:
            return None

        name = paths[0].split('.')[-1]
        return {
            'ascii': 'ascii',
            'format': 'format',
            'print': 'print',
            'repr': 'repr',
            'str': 'str',
            'unicode': 'str',
        }.get(name)

    def _check_display(self, value_info, protocol, node):
        if value_info.kind == 'sensitive':
            if not value_info.profile.is_safe(protocol):
                self._report(node, protocol)
            return

        if value_info.kind == 'container':
            for element in value_info.elements:
                self._check_display(element, 'repr', node)

    def _contains_sensitive(self, value_info):
        if value_info.kind == 'sensitive':
            return True
        if value_info.kind == 'container':
            return any(
                self._contains_sensitive(element)
                for element in value_info.elements
            )
        return False

    def _report(self, node, protocol):
        key = (node.lineno, node.col_offset, self._error_tmpl)
        if key in self._reported:
            return
        self._reported.add(key)
        self.results.append(
            base.Flake8Result(
                lineno=node.lineno,
                col_offset=node.col_offset,
                message=self._error_tmpl,
            )
        )

    def bind_target(self, target, value_info, annotation=None):
        if target is None:
            return

        if isinstance(target, ast.Name):
            annotation_profile = self._annotation_profile(annotation)
            if annotation_profile is not None:
                value_info = DisplayValue.sensitive(annotation_profile)
            else:
                declared_profile = self._model.name_profile(target.id)
                if declared_profile is not None:
                    value_info = DisplayValue.sensitive(declared_profile)
            self._bind_name(target.id, value_info)
            return

        if isinstance(target, (ast.Tuple, ast.List)):
            elements = value_info.elements if value_info.kind == 'container' else []
            for index, element in enumerate(target.elts):
                if isinstance(element, ast.Starred):
                    element = element.value
                if index < len(elements):
                    self.bind_target(element, elements[index])
                else:
                    self.bind_target(element, DisplayValue.unknown())
            return

        if isinstance(target, ast.Starred):
            self.bind_target(target.value, value_info)
            return

        if isinstance(target, ast.Attribute):
            path = tree.module_path_str(target)
            annotation_profile = self._annotation_profile(annotation)
            if annotation_profile is not None:
                value_info = DisplayValue.sensitive(annotation_profile)
            else:
                declared_profile = self._model.name_profile(path)
                if declared_profile is not None:
                    value_info = DisplayValue.sensitive(declared_profile)
            self._attributes[path] = value_info
            self._bind_name(path, value_info)

    def _unbind_target(self, target):
        if isinstance(target, ast.Name):
            self._bind_name(target.id, DisplayValue.unknown())
        elif isinstance(target, ast.Attribute):
            path = tree.module_path_str(target)
            self._attributes.pop(path, None)
            self._bind_name(path, DisplayValue.unknown())

    def _bind_name(self, name, value_info):
        if not self._env:
            self._env.append({})
        self._env[-1][name] = value_info

    def _lookup(self, name):
        for scope in reversed(self._env):
            if name in scope:
                return scope[name]
        if name in self._attributes:
            return self._attributes[name]
        return DisplayValue.unknown()

    def _bind_arguments(self, args):
        positional = list(getattr(args, 'posonlyargs', [])) + list(args.args)
        for argument in positional:
            annotation = argument.annotation
            profile = self._annotation_profile(annotation)
            if profile is not None:
                self._bind_name(argument.arg, DisplayValue.sensitive(profile))
                continue

            declared = self._model.name_profile(argument.arg)
            if declared is not None:
                self._bind_name(
                    argument.arg,
                    DisplayValue.sensitive(declared),
                )
            else:
                self._bind_name(argument.arg, DisplayValue.unknown())

        for argument in args.kwonlyargs:
            profile = self._annotation_profile(argument.annotation)
            if profile is not None:
                self._bind_name(argument.arg, DisplayValue.sensitive(profile))
            elif self._model.name_profile(argument.arg) is not None:
                self._bind_name(
                    argument.arg,
                    DisplayValue.sensitive(
                        self._model.name_profile(argument.arg)
                    ),
                )
            else:
                self._bind_name(argument.arg, DisplayValue.unknown())

        if args.vararg is not None:
            profile = self._annotation_profile(args.vararg.annotation)
            if profile is None:
                profile = self._model.name_profile(args.vararg.arg)
            self._bind_name(
                args.vararg.arg,
                DisplayValue.sensitive(profile) if profile else DisplayValue.unknown(),
            )
        if args.kwarg is not None:
            profile = self._annotation_profile(args.kwarg.annotation)
            if profile is None:
                profile = self._model.name_profile(args.kwarg.arg)
            self._bind_name(
                args.kwarg.arg,
                DisplayValue.sensitive(profile) if profile else DisplayValue.unknown(),
            )

    def _argument_annotations(self, args):
        annotations = []
        positional = list(getattr(args, 'posonlyargs', [])) + list(args.args)
        annotations.extend(
            argument.annotation
            for argument in positional
            if argument.annotation is not None
        )
        annotations.extend(
            argument.annotation
            for argument in args.kwonlyargs
            if argument.annotation is not None
        )
        if args.vararg is not None and args.vararg.annotation is not None:
            annotations.append(args.vararg.annotation)
        if args.kwarg is not None and args.kwarg.annotation is not None:
            annotations.append(args.kwarg.annotation)
        return annotations

    def _annotation_profile(self, annotation):
        if annotation is None:
            return None

        wrapper = ''
        if isinstance(annotation, ast.Subscript):
            wrapper = tree.module_path_str(annotation.value).split('.')[-1]

        if wrapper in ('Annotated', 'ClassVar', 'Final', 'Optional', 'Union'):
            candidates = (
                list(annotation.slice.elts)
                if isinstance(annotation.slice, ast.Tuple)
                else [annotation.slice]
            )
            for candidate in candidates:
                profile = self._annotation_profile(candidate)
                if profile is not None:
                    return profile
            return None

        paths = self._callee_paths_from_node(annotation)
        return self._model.object_profile(paths)

    def _container_constructor(self, node, callee_paths):
        if not callee_paths:
            return None

        name = callee_paths[0].split('.')[-1]
        if name in ('list', 'tuple', 'set', 'frozenset'):
            if not node.args:
                return DisplayValue.container([], container_kind=name)
            inner = self.analyze_expression(node.args[0])
            if inner.kind == 'container':
                return DisplayValue.container(
                    inner.elements,
                    container_kind=name,
                    mapping=inner.mapping,
                )
            return DisplayValue.container([inner], container_kind=name)

        if name == 'dict':
            elements = []
            mapping = {}
            if node.args:
                inner = self.analyze_expression(node.args[0])
                if inner.kind == 'container':
                    elements.extend(inner.elements)
                    mapping.update(inner.mapping)
                else:
                    elements.append(inner)
            for keyword in node.keywords:
                value_info = self.analyze_expression(keyword.value)
                elements.append(value_info)
                if keyword.arg is not None:
                    mapping[keyword.arg] = value_info
            return DisplayValue.container(
                elements,
                container_kind='dict',
                mapping=mapping,
            )

        return None

    def _iteration_value(self, iter_info):
        if iter_info.kind == 'container':
            if iter_info.elements:
                return iter_info.elements[0]
            return DisplayValue.unknown()
        return DisplayValue.unknown()

    def _flatten_star(self, info):
        if info.kind == 'container':
            return list(info.elements)
        return [info]

    def _literal_key(self, node):
        value = _literal_value(node)
        if isinstance(value, str):
            return value
        return None

    def _callee_paths(self, node):
        return self._callee_paths_from_node(node)

    def _callee_paths_from_node(self, node):
        raw = tree.module_path_str(node)
        if not raw:
            return []

        paths = [raw]
        raw_parts = raw.split('.')
        first = raw_parts[0]
        rest = raw_parts[1:]

        for imported in self.namespace.imports:
            for alias in imported.names:
                local = alias.asname or alias.name.split('.')[0]
                if first != local:
                    continue
                if alias.asname:
                    canonical = alias.name.split('.') + rest
                elif alias.name == first:
                    canonical = [alias.name] + rest
                else:
                    canonical = alias.name.split('.') + rest
                paths.append('.'.join(canonical))

        for imported in self.namespace.from_imports:
            if not imported.module:
                continue
            for alias in imported.names:
                local = alias.asname or alias.name
                if first != local:
                    continue
                paths.append('.'.join(
                    imported.module.split('.') + [alias.name] + rest
                ))

        resolved = self.namespace.asname_to_name(first)
        if resolved:
            paths.append('.'.join([resolved] + rest))

        deduplicated = []
        for path in paths:
            if path and path not in deduplicated:
                deduplicated.append(path)
        return deduplicated

    def _is_logging_call(self, node):
        method = self._logging_method(node)
        if method is None:
            return False

        paths = self._callee_paths(node.func)
        if not paths:
            return self._logging_receiver_is_logger(node.func)

        path = paths[0]
        parts = path.split('.')
        if any('log' in part.lower() for part in parts[:-1]):
            return True
        if parts[0] in ('logging', 'logger', 'log'):
            return True
        if self._logging_receiver_is_logger(node.func):
            return True
        return method == 'log' and isinstance(node.func, ast.Attribute)

    def _logging_receiver_is_logger(self, func):
        if not isinstance(func, ast.Attribute):
            return False

        receiver = func.value
        if isinstance(receiver, ast.Call):
            receiver_paths = self._callee_paths(receiver.func)
            return any(
                path.split('.')[-1].lower() == 'getlogger'
                for path in receiver_paths
            )
        if isinstance(receiver, ast.Name):
            return 'log' in receiver.id.lower()
        if isinstance(receiver, ast.Attribute):
            return 'log' in receiver.attr.lower()
        return False

    def _logging_method(self, node):
        if isinstance(node.func, ast.Attribute):
            return node.func.attr if node.func.attr in _LOG_METHODS else None
        if isinstance(node.func, ast.Name) and node.func.id in _LOG_METHODS:
            return node.func.id
        return None

    @staticmethod
    def _empty_format_spec(format_spec):
        if format_spec is None:
            return True
        if isinstance(format_spec, ast.JoinedStr):
            return all(
                isinstance(value, ast.Constant)
                and value.value == ''
                for value in format_spec.values
            )
        return False

    @staticmethod
    def _format_protocol(conversion, format_spec):
        if conversion == 's':
            return 'str'
        if conversion == 'r':
            return 'repr'
        if conversion == 'a':
            return 'ascii'
        return 'format'

    @staticmethod
    def _split_format_field(field_name):
        name = field_name
        has_nested = False

        for delimiter in ('.', '['):
            index = name.find(delimiter)
            if index != -1:
                name = name[:index]
                has_nested = True
                break

        return name, has_nested

    @staticmethod
    def _parse_format(format_string):
        import string

        try:
            return list(string.Formatter().parse(format_string))
        except (ValueError, TypeError):
            return []

    @staticmethod
    def _parse_percent(format_string):
        specifications = []
        index = 0
        length = len(format_string)

        while index < length:
            if format_string[index] != '%':
                index += 1
                continue

            index += 1
            if index >= length:
                break
            if format_string[index] == '%':
                index += 1
                continue

            key = None
            if format_string[index] == '(':
                end = format_string.find(')', index + 1)
                if end == -1:
                    break
                key = format_string[index + 1:end]
                index = end + 1

            while index < length and format_string[index] in '#0- +':
                index += 1

            if index < length and format_string[index] == '*':
                index += 1
            else:
                while index < length and format_string[index].isdigit():
                    index += 1

            if index < length and format_string[index] == '.':
                index += 1
                if index < length and format_string[index] == '*':
                    index += 1
                else:
                    while index < length and format_string[index].isdigit():
                        index += 1

            while index < length and format_string[index] in 'hlL':
                index += 1

            if index >= length:
                break

            conversion = format_string[index]
            index += 1

            if conversion == 's':
                protocol = 'str'
            elif conversion == 'r':
                protocol = 'repr'
            elif conversion == 'a':
                protocol = 'ascii'
            else:
                protocol = 'format'

            specifications.append((key, protocol))

        return specifications


DisplayProtocolUseLinter = BadDisplayProtocolUseLinter
DisplayProtocolLinter = BadDisplayProtocolUseLinter
BadDisplayProtocolLinter = BadDisplayProtocolUseLinter
DisplayProtocolUsageLinter = BadDisplayProtocolUseLinter
BadDisplayProtocolUsageLinter = BadDisplayProtocolUseLinter
DisplayProtocolReviewLinter = BadDisplayProtocolUseLinter
BadDisplayProtocolReviewLinter = BadDisplayProtocolUseLinter
DisclosureProtocolUseLinter = BadDisplayProtocolUseLinter
BadDisclosureProtocolUseLinter = BadDisplayProtocolUseLinter
DisclosureProtocolLinter = BadDisplayProtocolUseLinter
SecretDisplayUseLinter = BadDisplayProtocolUseLinter
BadSecretDisplayUseLinter = BadDisplayProtocolUseLinter
ObjectDisplayProtocolUseLinter = BadDisplayProtocolUseLinter
SensitiveDisplayProtocolLinter = BadDisplayProtocolUseLinter


def __getattr__(name):
    lowered = name.lower()
    if any(
        token in lowered
        for token in ('display', 'disclosure', 'secret_display', 'sanitiz')
    ) and ('linter' in lowered or 'protocol' in lowered):
        return BadDisplayProtocolUseLinter
    raise AttributeError(name)
