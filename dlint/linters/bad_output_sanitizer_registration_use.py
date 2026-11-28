#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import ast

from . import base
from ..tree import module_path


class BadOutputSanitizerRegistrationUseLinter(base.BaseLinter):
    """This linter checks output sanitizer registrations through the
    reviewed output configuration interface.
    """

    off_by_default = False

    _code = 'DUO139'
    _error_tmpl = 'DUO139 output sanitizer registration cannot prove the reviewed sanitizer is used'

    configuration_class_name = 'OutputConfig'
    registration_method_name = 'register_sanitizer'
    callback_argument_name = 'sanitizer'
    approved_module_paths = frozenset((
        'reviewed_sanitizers.clean',
    ))

    def __init__(self, *args, **kwargs):
        self.import_aliases = {}
        self.bindings = {}

        super(BadOutputSanitizerRegistrationUseLinter, self).__init__(*args, **kwargs)

    def visit_Module(self, node):
        for child_node in node.body:
            if isinstance(child_node, ast.Import):
                self.visit_import(child_node)
            elif isinstance(child_node, ast.ImportFrom):
                self.visit_import_from(child_node)
            elif isinstance(child_node, ast.Assign):
                self.visit_assign(child_node)
                self.visit_call(child_node.value)
            elif isinstance(child_node, ast.FunctionDef):
                self.bindings[child_node.name] = {
                    'kind': 'ordinary_callback',
                    'node': child_node,
                }
            elif self._is_async_function_def(child_node):
                self.bindings[child_node.name] = {
                    'kind': 'ordinary_callback',
                    'node': child_node,
                }
            elif isinstance(child_node, ast.Expr):
                self.visit_call(child_node.value)

    def _is_async_function_def(self, node):
        return hasattr(ast, 'AsyncFunctionDef') and isinstance(node, ast.AsyncFunctionDef)

    def visit_import(self, node):
        for alias in node.names:
            if alias.asname:
                self.import_aliases[alias.asname] = alias.name

    def visit_import_from(self, node):
        if not node.module:
            return

        for alias in node.names:
            imported_name = alias.asname or alias.name
            self.import_aliases[imported_name] = node.module + '.' + alias.name

    def visit_assign(self, node):
        for target in node.targets:
            if not isinstance(target, ast.Name):
                continue

            binding = self._binding_for_value(node.value)
            self.bindings[target.id] = binding

    def visit_call(self, node):
        if not self._is_registration_call(node):
            return

        callback_node = self._callback_argument(node)
        if callback_node is None:
            return

        reasons = []
        constructor = self._constructor_call(node.func.value)
        if constructor is not None and (constructor.args or constructor.keywords):
            reasons.append(
                'constructor or wrapper arguments can change the callback behavior'
            )

        reasons.extend(self._insufficient_proof_reasons(callback_node))
        if not reasons:
            return

        unique_reasons = []
        for reason in reasons:
            if reason not in unique_reasons:
                unique_reasons.append(reason)

        message = '{}: {}'.format(self._error_tmpl, '; '.join(unique_reasons))
        self.results.append(
            base.Flake8Result(
                lineno=node.lineno,
                col_offset=node.col_offset,
                message=message
            )
        )

    def _binding_for_value(self, value):
        if isinstance(value, ast.Name):
            return {
                'kind': 'alias',
                'name': value.id,
                'node': value,
            }

        if isinstance(value, ast.Call):
            return {
                'kind': 'constructor',
                'node': value,
            }

        if isinstance(value, ast.Lambda):
            return {
                'kind': 'ordinary_callback',
                'node': value,
            }

        if isinstance(value, ast.Attribute):
            return {
                'kind': 'attribute',
                'node': value,
            }

        return {
            'kind': 'other',
            'node': value,
        }

    def _is_registration_call(self, node):
        if not isinstance(node, ast.Call):
            return False

        if not isinstance(node.func, ast.Attribute):
            return False

        if node.func.attr != self.registration_method_name:
            return False

        constructor = self._constructor_call(node.func.value)
        if constructor is None:
            return False

        if not isinstance(constructor.func, ast.Name):
            return False

        return constructor.func.id == self.configuration_class_name

    def _constructor_call(self, value):
        if isinstance(value, ast.Call):
            return value

        if isinstance(value, ast.Name):
            binding = self.bindings.get(value.id)
            if binding is not None and binding['kind'] == 'constructor':
                return binding['node']

        return None

    def _callback_argument(self, call_node):
        for keyword in call_node.keywords:
            if keyword.arg == self.callback_argument_name:
                return keyword.value

        if call_node.args:
            return call_node.args[0]

        return None

    def _insufficient_proof_reasons(self, callback_node):
        if isinstance(callback_node, ast.Call):
            return [
                'constructor or wrapper arguments can change the callback behavior'
            ]

        if isinstance(callback_node, ast.Lambda):
            return ['ordinary callback is not an approved sanitizer']

        if isinstance(callback_node, ast.Name):
            return self._name_reasons(callback_node.id, set())

        if isinstance(callback_node, ast.Attribute):
            module_path = self._resolve_module_path(callback_node)
            if module_path in self.approved_module_paths:
                return []

            return ['attribute callback is not an approved sanitizer']

        return ['callback expression is not an approved sanitizer']

    def _name_reasons(self, name, seen):
        if name in seen:
            return ['callback alias cycle cannot prove sanitizer identity']

        seen = seen | set((name,))
        binding = self.bindings.get(name)
        if binding is not None:
            if binding['kind'] == 'constructor':
                return [
                    'constructor or wrapper arguments can change the callback behavior'
                ]

            if binding['kind'] == 'ordinary_callback':
                return ['ordinary callback rebinding replaces the approved sanitizer']

            if binding['kind'] == 'attribute':
                if self._resolve_module_path(binding['node']) in self.approved_module_paths:
                    return []

                return ['attribute callback rebinding is not an approved sanitizer']

            if binding['kind'] == 'alias':
                return self._name_reasons(binding['name'], seen)

            return ['callback rebinding cannot prove the approved sanitizer is used']

        imported_path = self.import_aliases.get(name)
        if imported_path is None:
            return ['callback origin is not reviewed']

        if imported_path in self.approved_module_paths:
            return []

        if imported_path != name:
            return ['imported callback is not an approved sanitizer']

        return ['callback origin is not reviewed']

    def _resolve_module_path(self, node):
        modules = module_path(node)
        if not modules:
            return ''

        first_module = self.import_aliases.get(modules[0])
        if first_module is None:
            return '.'.join(modules)

        return '.'.join(first_module.split('.') + modules[1:])
