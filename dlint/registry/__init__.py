#!/usr/bin/env python

"""Static registration and allowlist contract checks.

Release gates often need to answer a narrow question: are all of the objects
registered by a static configuration inside the packages the contract allows?
This module answers that question for an intentionally small subset of Python:
module constants, literal containers, simple helper functions, and local call
flow.  Everything else is reported as ``needs-review`` rather than being
treated as safe.

The module can be used as a library or from the command line::

    python -m dlint.registry --allow-const ALLOWED_PACKAGES \
        --register register --registry REGISTRY policy.py
"""

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import argparse
import ast
import collections
import json
import sys

from .. import scope


PROVEN = 'proven'
VIOLATION = 'violation'
NEEDS_REVIEW = 'needs-review'


Source = scope.Source
Unresolved = scope.Unresolved


Contract = collections.namedtuple(
    'Contract',
    ['allowed', 'source', 'proven', 'unknowns', 'allow_subpackages']
)


class Contract(Contract):
    __slots__ = ()

    @classmethod
    def explicit(cls, allowed, allow_subpackages=True):
        return cls(
            allowed=_dedupe(allowed),
            source=Source('explicit', '<command line>', None, None),
            proven=True,
            unknowns=(),
            allow_subpackages=allow_subpackages,
        )

    @classmethod
    def unspecified(cls, reason='no allowlist contract was supplied'):
        return cls(
            allowed=(),
            source=None,
            proven=False,
            unknowns=(Unresolved(reason, None),),
            allow_subpackages=True,
        )

    @classmethod
    def from_resolution(cls, name, resolution, allow_subpackages=True):
        expanded = scope.expand_resolution(resolution)
        allowed = []
        unknowns = list(expanded.unknowns)

        for value in expanded.values:
            if isinstance(value, scope.string_types):
                allowed.append(value)
            else:
                unknowns.append(Unresolved(
                    'contract entry is not a package name: {!r}'.format(value),
                    expanded.sources_for(value)[-1]
                    if expanded.sources_for(value) else None,
                ))

        source = None
        for value in expanded.values:
            chain = expanded.sources_for(value)
            if chain:
                source = chain[-1]
                break
        if source is None:
            source = Source('contract', name, None, None)

        return cls(
            allowed=_dedupe(allowed),
            source=Source('contract', name, source.lineno, source.col_offset),
            proven=not unknowns,
            unknowns=tuple(unknowns),
            allow_subpackages=allow_subpackages,
        )

    def allows(self, value):
        if not isinstance(value, scope.string_types):
            return False

        for entry in self.allowed:
            if entry == '*':
                return True

            if entry.endswith('.*'):
                prefix = entry[:-2]
                if value == prefix or value.startswith(prefix + '.'):
                    return True
                continue

            if value == entry:
                return True
            if self.allow_subpackages and value.startswith(entry + '.'):
                return True

        return False

    def as_dict(self):
        return {
            'allowed': list(self.allowed),
            'proven': self.proven,
            'allow_subpackages': self.allow_subpackages,
            'source': _source_dict(self.source) if self.source else None,
            'unknowns': [_unresolved_dict(u) for u in self.unknowns],
        }


Registration = collections.namedtuple(
    'Registration',
    ['sink', 'lineno', 'col_offset', 'resolution', 'via', 'review_reason']
)

Finding = collections.namedtuple(
    'Finding',
    ['lineno', 'col_offset', 'status', 'value', 'sink', 'sources', 'reason']
)


class Report(object):
    def __init__(self, filename, contract, registrations, findings, notes=()):
        self.filename = filename
        self.contract = contract
        self.registrations = tuple(registrations)
        self.findings = tuple(findings)
        self.notes = tuple(notes)

    @property
    def status(self):
        statuses = set(finding.status for finding in self.findings)
        if VIOLATION in statuses:
            return VIOLATION
        if NEEDS_REVIEW in statuses:
            return NEEDS_REVIEW
        if not self.registrations:
            return NEEDS_REVIEW
        return PROVEN

    @property
    def counts(self):
        counts = {PROVEN: 0, VIOLATION: 0, NEEDS_REVIEW: 0}
        for finding in self.findings:
            counts[finding.status] += 1
        return counts

    def as_dict(self):
        return {
            'file': self.filename,
            'status': self.status,
            'counts': self.counts,
            'contract': self.contract.as_dict(),
            'registration_count': len(self.registrations),
            'registrations': [
                {
                    'sink': registration.sink,
                    'lineno': registration.lineno,
                    'col_offset': registration.col_offset,
                    'review_reason': registration.review_reason,
                    'via': [
                        _source_dict(source) for source in registration.via
                    ],
                    'values': [
                        _json_value(value)
                        for value in registration.resolution.values
                    ],
                    'unknowns': [
                        _unresolved_dict(unknown)
                        for unknown in registration.resolution.unknowns
                    ],
                }
                for registration in self.registrations
            ],
            'findings': [
                {
                    'lineno': finding.lineno,
                    'col_offset': finding.col_offset,
                    'status': finding.status,
                    'value': _json_value(finding.value),
                    'sink': finding.sink,
                    'sources': [
                        _source_dict(source) for source in finding.sources
                    ],
                    'reason': finding.reason,
                }
                for finding in self.findings
            ],
            'notes': list(self.notes),
        }


class RegistryAnalyzer(object):
    """Find registration points and check their values against a contract."""

    def __init__(
            self,
            register_functions=('register',),
            registry_names=(),
            contract=None,
            allow_constant=None,
            max_depth=6):
        self.register_functions = tuple(register_functions)
        self.registry_names = tuple(registry_names)
        self.contract = contract
        self.allow_constant = allow_constant
        self.max_depth = max_depth

    def analyze_source(self, source, filename='<string>'):
        tree = ast.parse(source, filename=filename)
        return self.analyze_tree(tree, filename=filename)

    def analyze_tree(self, tree, filename='<unknown>'):
        module_scope = scope.ModuleScope(tree, max_depth=self.max_depth)
        contract = self.contract
        notes = []

        if contract is None and self.allow_constant is not None:
            resolution = module_scope.resolve_reference(self.allow_constant)
            contract = Contract.from_resolution(
                self.allow_constant, resolution
            )
            if not contract.proven:
                notes.append(
                    'contract {!r} could not be fully resolved'.format(
                        self.allow_constant
                    )
                )
        elif contract is None:
            contract = Contract.unspecified()
            notes.append('no allowlist contract was supplied')

        if not contract.proven:
            notes.append(
                'contract is incomplete; every registration needs review'
            )

        collector = _Collector(module_scope, self)
        registrations = collector.run()
        findings = self._classify(registrations, contract)

        if not registrations:
            notes.append(
                'no registration point was found with the configured '
                'function/container names'
            )

        return Report(
            filename=filename,
            contract=contract,
            registrations=registrations,
            findings=findings,
            notes=notes,
        )

    def _classify(self, registrations, contract):
        findings = []
        seen = set()

        def add(finding):
            key = (
                finding.lineno,
                finding.col_offset,
                finding.status,
                repr(finding.value),
                finding.sink,
                finding.reason,
            )
            if key not in seen:
                seen.add(key)
                findings.append(finding)

        contract_reason = None
        if not contract.proven:
            reasons = [unknown.reason for unknown in contract.unknowns]
            contract_reason = 'contract is not fully provable: {}'.format(
                '; '.join(reasons) if reasons else 'unknown contract entries'
            )

        for registration in registrations:
            expanded = scope.expand_resolution(registration.resolution)
            value_entries = expanded.entries
            via = registration.via

            def with_via(chain):
                combined = tuple(chain)
                for source in via:
                    if source not in combined:
                        combined += (source,)
                return combined

            if registration.review_reason is not None:
                for value, chain in value_entries:
                    add(Finding(
                        registration.lineno,
                        registration.col_offset,
                        NEEDS_REVIEW,
                        value,
                        registration.sink,
                        with_via(chain),
                        registration.review_reason,
                    ))
                for unknown in expanded.unknowns:
                    add(Finding(
                        registration.lineno,
                        registration.col_offset,
                        NEEDS_REVIEW,
                        None,
                        registration.sink,
                        with_via(_unknown_sources(unknown)),
                        '{}; {}'.format(
                            registration.review_reason, unknown.reason
                        ),
                    ))
                if not value_entries and not expanded.unknowns:
                    add(Finding(
                        registration.lineno,
                        registration.col_offset,
                        NEEDS_REVIEW,
                        None,
                        registration.sink,
                        with_via(()),
                        registration.review_reason,
                    ))
                continue

            if contract_reason is not None:
                for value, chain in value_entries:
                    add(Finding(
                        registration.lineno,
                        registration.col_offset,
                        NEEDS_REVIEW,
                        value,
                        registration.sink,
                        with_via(chain),
                        contract_reason,
                    ))
                for unknown in expanded.unknowns:
                    add(Finding(
                        registration.lineno,
                        registration.col_offset,
                        NEEDS_REVIEW,
                        None,
                        registration.sink,
                        with_via(_unknown_sources(unknown)),
                        unknown.reason,
                    ))
                if not value_entries and not expanded.unknowns:
                    add(Finding(
                        registration.lineno,
                        registration.col_offset,
                        NEEDS_REVIEW,
                        None,
                        registration.sink,
                        with_via(()),
                        contract_reason,
                    ))
                continue

            for value, chain in value_entries:
                if not isinstance(value, scope.string_types):
                    add(Finding(
                        registration.lineno,
                        registration.col_offset,
                        NEEDS_REVIEW,
                        value,
                        registration.sink,
                        with_via(chain),
                        'registered value is not a package name: {!r}'.format(
                            value
                        ),
                    ))
                elif contract.allows(value):
                    add(Finding(
                        registration.lineno,
                        registration.col_offset,
                        PROVEN,
                        value,
                        registration.sink,
                        with_via(chain),
                        'registered package is inside the contract',
                    ))
                else:
                    add(Finding(
                        registration.lineno,
                        registration.col_offset,
                        VIOLATION,
                        value,
                        registration.sink,
                        with_via(chain),
                        'registered package is outside the contract',
                    ))

            for unknown in expanded.unknowns:
                add(Finding(
                    registration.lineno,
                    registration.col_offset,
                    NEEDS_REVIEW,
                    None,
                    registration.sink,
                    with_via(_unknown_sources(unknown)),
                    unknown.reason,
                ))

            if not value_entries and not expanded.unknowns:
                add(Finding(
                    registration.lineno,
                    registration.col_offset,
                    NEEDS_REVIEW,
                    None,
                    registration.sink,
                    with_via(()),
                    'registration exposes no statically visible value',
                ))

        return findings


_VALUE_KEYWORDS = frozenset([
    'package', 'packages', 'name', 'names', 'module', 'modules',
    'target', 'targets', 'obj', 'value', 'values', 'rule', 'rules',
    'item', 'items', 'plugin', 'plugins',
])

_CONFIG_KEYWORDS = frozenset([
    'dry_run', 'force', 'enabled', 'priority', 'replace', 'validate',
    'overwrite', 'optional', 'strict',
])

_TRY_TYPES = tuple(
    try_type for try_type in (
        getattr(ast, 'Try', None),
        getattr(ast, 'TryExcept', None),
        getattr(ast, 'TryFinally', None),
    )
    if try_type is not None
)


class _Collector(object):
    def __init__(self, module_scope, analyzer):
        self.scope = module_scope
        self.analyzer = analyzer
        self.registrations = []
        self.reached_functions = set()
        self._active_functions = set()

    def run(self):
        env = {}
        self._walk(self.scope.module_node.body, env, depth=0, via=())
        self._scan_unreached(self.scope.module_node.body)
        return self.registrations

    def _walk(self, statements, env, depth, via):
        for statement in statements:
            self._walk_statement(statement, env, depth, via)

    def _walk_statement(self, statement, env, depth, via):
        if isinstance(statement, ast.Assign):
            self._process_expression(statement.value, env, depth, via)
            self._record_registry_subscript(statement.targets, statement, env,
                                            via)
            self._record_container_assignment(statement.targets, statement.value,
                                              env, via, statement)
            for target in statement.targets:
                self._bind_target(target, statement.value, env, statement)
            return

        if scope.ModuleScope._is_ann_assign(statement):
            if statement.value is not None:
                self._process_expression(statement.value, env, depth, via)
                self._bind_target(statement.target, statement.value, env,
                                  statement)
            return

        if isinstance(statement, ast.AugAssign):
            self._process_expression(statement.value, env, depth, via)
            self._record_registry_subscript(
                [statement.target], statement, env, via, value_node=statement.value
            )
            if isinstance(statement.target, ast.Name):
                synthetic = ast.BinOp(
                    left=ast.Name(id=statement.target.id, ctx=ast.Load()),
                    op=statement.op,
                    right=statement.value,
                )
                synthetic.lineno = statement.lineno
                synthetic.col_offset = statement.col_offset
                env[statement.target.id] = self.scope.evaluate(
                    synthetic, env, depth + 1, ()
                ).with_source(Source(
                    'assignment', statement.target.id, statement.lineno,
                    statement.col_offset,
                ))
            return

        if isinstance(statement, ast.Expr):
            self._process_expression(statement.value, env, depth, via)
            return

        if isinstance(statement, ast.If):
            self._process_expression(statement.test, env, depth, via)
            test = self.scope.evaluate(statement.test, env)
            if test.is_proven and len(test.values) == 1 and isinstance(
                    test.values[0], bool):
                branch = statement.body if test.values[0] else statement.orelse
                self._walk(branch, env, depth, via)
                return

            body_env = dict(env)
            orelse_env = dict(env)
            self._walk(statement.body, body_env, depth, via)
            self._walk(statement.orelse, orelse_env, depth, via)
            self._merge_environments(env, [body_env, orelse_env])
            return

        if isinstance(statement, ast.For):
            self._process_expression(statement.iter, env, depth, via)
            iteration_envs = self._for_environments(statement, env, depth, via)
            self._merge_environments(env, [dict(env)] + iteration_envs)
            if statement.orelse:
                self._walk(statement.orelse, env, depth, via)
            return

        if isinstance(statement, ast.While):
            test = self.scope.evaluate(statement.test, env)
            if test.is_proven and len(test.values) == 1 and test.values[0] is False:
                self._walk(statement.orelse, env, depth, via)
                return
            body_env = dict(env)
            self._walk(statement.body, body_env, depth, via)
            self._merge_environments(env, [dict(env), body_env])
            self._walk(statement.orelse, env, depth, via)
            return

        if isinstance(statement, ast.With):
            with_items = getattr(statement, 'items', None)
            if with_items is None:
                with_items = [(statement.context_expr, statement.optional_vars)]
            else:
                with_items = [
                    (item.context_expr, item.optional_vars)
                    for item in with_items
                ]
            for context_expr, optional_vars in with_items:
                self._process_expression(context_expr, env, depth, via)
                if optional_vars is not None:
                    self._bind_target(
                        optional_vars,
                        None,
                        env,
                        statement,
                    )
            self._walk(statement.body, env, depth, via)
            return

        if _TRY_TYPES and isinstance(statement, _TRY_TYPES):
            envs = []
            body_env = dict(env)
            self._walk(statement.body, body_env, depth, via)
            envs.append(body_env)

            for handler in getattr(statement, 'handlers', []):
                handler_env = dict(env)
                handler_name = getattr(handler, 'name', None)
                if isinstance(handler_name, scope.string_types):
                    pass
                else:
                    handler_name = getattr(handler_name, 'id', None)
                if handler_name:
                    handler_env[handler_name] = scope.Resolution.unresolved(
                        'exception handler name is dynamic'
                    )
                self._walk(handler.body, handler_env, depth, via)
                envs.append(handler_env)

            orelse_env = dict(env)
            self._walk(getattr(statement, 'orelse', []), orelse_env, depth, via)
            envs.append(orelse_env)
            self._merge_environments(env, envs)
            self._walk(getattr(statement, 'finalbody', []), env, depth, via)
            return

        if isinstance(statement, ast.ClassDef):
            for decorator in statement.decorator_list:
                self._process_expression(decorator, env, depth, via)
            for base in statement.bases:
                self._process_expression(base, env, depth, via)
            for keyword in getattr(statement, 'keywords', []):
                self._process_expression(keyword.value, env, depth, via)
            self._walk(statement.body, dict(env), depth, via)
            return

        if isinstance(statement, scope.FUNCTION_TYPES):
            for decorator in statement.decorator_list:
                self._process_expression(decorator, env, depth, via)
            return

        if isinstance(statement, ast.Return):
            if statement.value is not None:
                self._process_expression(statement.value, env, depth, via)
            return

        if isinstance(statement, ast.Raise):
            if getattr(statement, 'exc', None) is not None:
                self._process_expression(statement.exc, env, depth, via)
            if getattr(statement, 'cause', None) is not None:
                self._process_expression(statement.cause, env, depth, via)
            return

        if isinstance(statement, ast.Assert):
            self._process_expression(statement.test, env, depth, via)
            if statement.msg is not None:
                self._process_expression(statement.msg, env, depth, via)
            return

    def _for_environments(self, statement, env, depth, via):
        resolution = self.scope.evaluate(statement.iter, env)
        containers = []
        unknown_iteration = bool(resolution.unknowns)

        if resolution.is_proven:
            for value in resolution.values:
                if scope.is_iterable_container(value):
                    containers.append((value, resolution.sources_for(value)))
                else:
                    unknown_iteration = True
        else:
            unknown_iteration = True

        envs = []
        for container, chain in containers:
            for item in container:
                iteration_env = dict(env)
                self._bind_target_value(
                    statement.target,
                    item,
                    iteration_env,
                    statement,
                    chain=chain,
                )
                self._walk(statement.body, iteration_env, depth, via)
                envs.append(iteration_env)

        if unknown_iteration:
            unknown_env = dict(env)
            self._bind_target_value(
                statement.target,
                None,
                unknown_env,
                statement,
                chain=(),
                unknown_reason='loop iterable is outside the inferable subset',
            )
            self._walk(statement.body, unknown_env, depth, via)
            envs.append(unknown_env)

        if not envs:
            envs.append(dict(env))
        return envs

    def _merge_environments(self, env, envs):
        if not envs:
            return
        names = set(env)
        for inner_env in envs:
            names.update(inner_env)

        for name in names:
            resolutions = []
            missing = False
            for inner_env in envs:
                if name in inner_env:
                    resolutions.append(inner_env[name])
                else:
                    missing = True

            if missing or not resolutions:
                base = env.get(name)
                if base is None:
                    base = scope.Resolution.unresolved(
                        'name {!r} is not bound on every control-flow path'
                        .format(name)
                    )
                else:
                    base = base.with_unknown(
                        'name {!r} is not bound on every control-flow path'
                        .format(name)
                    )
                env[name] = base
                continue

            merged = resolutions[0]
            for resolution in resolutions[1:]:
                merged = merged.merge(resolution, conditional=True)
            env[name] = merged

    def _bind_target(self, target, value_node, env, statement):
        if isinstance(target, ast.Name):
            if value_node is None:
                env[target.id] = scope.Resolution.unresolved(
                    'name {!r} is bound by a statement this analysis does not '
                    'model'.format(target.id),
                    Source('assignment', target.id, statement.lineno,
                           statement.col_offset),
                )
                return
            env[target.id] = self.scope.evaluate(
                value_node, env, 0, ()
            ).with_source(Source(
                'assignment', target.id, statement.lineno,
                statement.col_offset,
            ))
            return

        if isinstance(target, (ast.Tuple, ast.List)):
            value_elts = None
            if isinstance(value_node, (ast.Tuple, ast.List)):
                value_elts = value_node.elts
            if (value_elts is not None
                    and len(value_elts) == len(target.elts)
                    and not any(scope.is_starred(e) for e in target.elts)):
                for inner_target, inner_value in zip(target.elts, value_elts):
                    self._bind_target(inner_target, inner_value, env, statement)
            else:
                for inner_target in target.elts:
                    if scope.is_starred(inner_target):
                        inner_target = inner_target.value
                    self._bind_target(inner_target, None, env, statement)
            return

        if scope.is_starred(target):
            self._bind_target(target.value, None, env, statement)

    def _bind_target_value(self, target, value, env, statement, chain=(),
                           unknown_reason=None):
        lineno = getattr(statement, 'lineno', None)
        col_offset = getattr(statement, 'col_offset', None)
        if lineno is None:
            lineno = getattr(target, 'lineno', None)
            col_offset = getattr(target, 'col_offset', None)

        if isinstance(target, ast.Name):
            if unknown_reason is not None:
                env[target.id] = scope.Resolution.unresolved(
                    unknown_reason,
                    Source('loop', target.id, lineno, col_offset),
                )
            else:
                env[target.id] = scope.Resolution.value(value, chain).with_source(
                    Source('loop', target.id, lineno, col_offset)
                )
            return

        if isinstance(target, (ast.Tuple, ast.List)):
            if (unknown_reason is None
                    and isinstance(value, (tuple, list))
                    and len(value) == len(target.elts)):
                for inner_target, inner_value in zip(target.elts, value):
                    self._bind_target_value(
                        inner_target, inner_value, env, statement,
                        chain=chain,
                    )
            else:
                for inner_target in target.elts:
                    if scope.is_starred(inner_target):
                        inner_target = inner_target.value
                    self._bind_target_value(
                        inner_target, None, env, statement,
                        unknown_reason=(unknown_reason
                                        or 'loop tuple cannot be destructured'),
                    )
            return

        if scope.is_starred(target):
            self._bind_target_value(
                target.value, None, env, statement,
                unknown_reason=(unknown_reason
                                or 'starred loop target is not modeled'),
            )

    def _process_expression(self, expression, env, depth, via):
        if expression is None:
            return

        if isinstance(expression, ast.Call):
            sink = self._match_sink(expression)
            if sink is not None:
                kind, label, value_nodes = sink
                self._mark_register_target_reached(expression, kind)
                self._record_call_values(
                    label, value_nodes, expression, env, via
                )
                return

            dynamic_label = self._dynamic_registration_hint(expression)

            self._process_expression(expression.func, env, depth, via)
            for argument in expression.args:
                self._process_expression(argument, env, depth, via)
            for keyword in expression.keywords:
                self._process_expression(keyword.value, env, depth, via)

            if dynamic_label is not None:
                self._record_call_values(
                    '<dynamic:{}>'.format(dynamic_label),
                    list(expression.args),
                    expression,
                    env,
                    via,
                    review_reason=(
                        'registration target {!r} is selected dynamically; '
                        'confirm the call and its value'.format(dynamic_label)
                    ),
                )
                return

            function = self._local_call_target(expression)
            if function is not None:
                self._inline_function(function, expression, env, depth, via)
            return

        if isinstance(expression, ast.Lambda):
            lambda_env = dict(env)
            all_args = list(getattr(expression.args, 'posonlyargs', [])) + list(
                expression.args.args
            )
            for argument in all_args:
                lambda_env[scope.argument_name(argument)] = (
                    scope.Resolution.unresolved(
                        'lambda parameter {!r} is dynamic'.format(
                            scope.argument_name(argument)
                        )
                    )
                )
            self._process_expression(expression.body, lambda_env, depth, via)
            return

        if isinstance(expression, (ast.ListComp, ast.SetComp, ast.GeneratorExp,
                                   ast.DictComp)):
            comprehension_env = dict(env)
            for generator in expression.generators:
                self._process_expression(generator.iter, comprehension_env,
                                         depth, via)
                self._bind_target_value(
                    generator.target, None, comprehension_env, generator,
                    unknown_reason='comprehension target is dynamic',
                )
                for condition in generator.ifs:
                    self._process_expression(condition, comprehension_env,
                                             depth, via)

            if isinstance(expression, ast.DictComp):
                self._process_expression(expression.key, comprehension_env,
                                         depth, via)
                self._process_expression(expression.value, comprehension_env,
                                         depth, via)
            else:
                self._process_expression(expression.elt, comprehension_env,
                                         depth, via)
            return

        for child in ast.iter_child_nodes(expression):
            if isinstance(child, (ast.expr, ast.keyword, ast.comprehension)):
                self._process_expression(child, env, depth, via)

    def _match_sink(self, call):
        path = self._call_path(call.func)

        for configure in self.analyzer.register_functions:
            if path == configure or path.endswith('.' + configure):
                return ('register', path, self._register_value_nodes(call))

        if isinstance(call.func, ast.Attribute):
            base = call.func.value
            if (isinstance(base, ast.Name)
                    and base.id in self.analyzer.registry_names
                    and call.func.attr in ('add', 'append', 'extend', 'update',
                                           'register', 'insert')):
                if call.func.attr == 'insert':
                    value_nodes = call.args[1:2]
                else:
                    value_nodes = call.args[:1]
                return ('registry', path, value_nodes)

        return None

    def _dynamic_registration_hint(self, call):
        if isinstance(call.func, (ast.Name, ast.Attribute)):
            return None

        labels = set(self.analyzer.register_functions)
        labels.update(self.analyzer.registry_names)
        labels.update(('register', 'add', 'append', 'extend', 'update'))

        for node in ast.walk(call.func):
            is_literal, value = scope.literal_value(node)
            if not is_literal or not isinstance(value, scope.string_types):
                continue
            if value in labels or value.split('.')[-1] in labels:
                return value

        return None

    def _register_value_nodes(self, call):
        value_nodes = list(call.args)
        keyword_values = [
            keyword.value for keyword in call.keywords
            if keyword.arg in _VALUE_KEYWORDS
            or (not call.args and keyword.arg not in _CONFIG_KEYWORDS)
        ]
        value_nodes.extend(keyword_values)
        return value_nodes

    def _record_call_values(self, label, value_nodes, call, env, via,
                            review_reason=None):
        if not value_nodes:
            self._add_registration(
                label,
                call.lineno,
                call.col_offset,
                scope.Resolution.unresolved(
                    'registration call exposes no value argument'
                ),
                via,
                review_reason,
            )
            return

        for value_node in value_nodes:
            if scope.is_starred(value_node):
                resolution = scope.expand_resolution(self.scope.evaluate(
                    value_node.value, env
                ))
            else:
                resolution = self.scope.evaluate(value_node, env)
            self._add_registration(
                label,
                getattr(value_node, 'lineno', call.lineno),
                getattr(value_node, 'col_offset', call.col_offset),
                resolution,
                via,
                review_reason,
            )

    def _add_registration(self, sink, lineno, col_offset, resolution, via,
                          review_reason):
        self.registrations.append(Registration(
            sink=sink,
            lineno=lineno,
            col_offset=col_offset,
            resolution=resolution,
            via=tuple(via),
            review_reason=review_reason,
        ))

    def _record_registry_subscript(self, targets, statement, env, via,
                                   value_node=None):
        for target in targets:
            if not isinstance(target, ast.Subscript):
                continue
            container = target.value
            if (isinstance(container, ast.Name)
                    and container.id in self.analyzer.registry_names):
                node = value_node if value_node is not None else statement.value
                self._record_call_values(
                    container.id + '[...]',
                    [node],
                    statement,
                    env,
                    via,
                )

    def _record_container_assignment(self, targets, value, env, via, statement):
        for target in targets:
            if not (isinstance(target, ast.Name)
                    and target.id in self.analyzer.registry_names):
                continue
            if isinstance(value, (ast.Tuple, ast.List, ast.Set)):
                if not value.elts:
                    continue
            if isinstance(value, ast.Dict) and not value.keys:
                continue
            self._record_call_values(
                target.id,
                [value],
                statement,
                env,
                via,
            )

    def _local_call_target(self, call):
        if isinstance(call.func, ast.Name):
            return self.scope.functions.get(call.func.id)
        return None

    def _mark_register_target_reached(self, call, kind):
        if kind != 'register':
            return
        function = self._local_call_target(call)
        if function is not None:
            self.reached_functions.add(id(function))

    def _inline_function(self, function, call, env, depth, via):
        if depth >= self.analyzer.max_depth:
            return
        if id(function) in self._active_functions:
            return

        self.reached_functions.add(id(function))
        parameter_env = self.scope.bind_call_arguments(function, call, env, depth)
        call_source = Source(
            'call', function.name, call.lineno, call.col_offset
        )
        self._active_functions.add(id(function))
        try:
            self._walk(
                function.body,
                parameter_env,
                depth + 1,
                via + (call_source,),
            )
        finally:
            self._active_functions.remove(id(function))

    def _scan_unreached(self, body):
        for function in _iter_function_defs(body):
            if id(function) in self.reached_functions:
                continue
            sinks = _find_sink_calls(
                function.body, self._match_sink
            )
            if not sinks:
                continue
            reason = (
                'registration inside function {!r} has no statically known '
                'call site'.format(function.name)
            )
            for call in sinks:
                sink = self._match_sink(call)
                if sink is None:
                    continue
                kind, label, value_nodes = sink
                function_env = {
                    scope.argument_name(argument): scope.Resolution.unresolved(
                        'function parameter {!r} is dynamic'.format(
                            scope.argument_name(argument)
                        )
                    )
                    for argument in (
                        list(getattr(function.args, 'posonlyargs', []))
                        + list(function.args.args)
                    )
                }
                self._record_call_values(
                    label,
                    value_nodes,
                    call,
                    function_env,
                    (),
                    review_reason=reason,
                )

    @staticmethod
    def _call_path(func):
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            base = _Collector._call_path(func.value)
            return (base + '.' if base else '') + func.attr
        return ''


def _iter_function_defs(body):
    for node in body:
        if isinstance(node, scope.FUNCTION_TYPES):
            yield node
            for child in _iter_function_defs(node.body):
                yield child
        elif isinstance(node, ast.ClassDef):
            for child in _iter_function_defs(node.body):
                yield child
        else:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, scope.FUNCTION_TYPES + (ast.ClassDef,)):
                    for nested in _iter_function_defs([child]):
                        yield nested


def _find_sink_calls(body, matcher):
    results = []

    def walk(node):
        if isinstance(node, scope.FUNCTION_TYPES) or isinstance(node, ast.ClassDef):
            return
        if isinstance(node, ast.Call) and matcher(node) is not None:
            results.append(node)
        for child in ast.iter_child_nodes(node):
            walk(child)

    for statement in body:
        walk(statement)
    return results


def _dedupe(values):
    result = []
    seen = set()
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return tuple(result)


def _unknown_sources(unknown):
    if unknown.source is None:
        return ()
    return (unknown.source,)


def _source_dict(source):
    return {
        'kind': source.kind,
        'label': source.label,
        'lineno': source.lineno,
        'col_offset': source.col_offset,
    }


def _unresolved_dict(unknown):
    return {
        'reason': unknown.reason,
        'source': _source_dict(unknown.source) if unknown.source else None,
    }


def _json_value(value):
    if isinstance(value, scope.string_types):
        return value
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, (tuple, list, frozenset, set)):
        return [_json_value(item) for item in value]
    return repr(value)


def analyze(
        source,
        register_functions=('register',),
        registry_names=(),
        allowed=None,
        allow_constant=None,
        contract=None,
        max_depth=6,
        filename='<string>'):
    """Convenience wrapper around :class:`RegistryAnalyzer`."""

    if contract is None and allowed is not None:
        contract = Contract.explicit(allowed)

    analyzer = RegistryAnalyzer(
        register_functions=register_functions,
        registry_names=registry_names,
        contract=contract,
        allow_constant=allow_constant,
        max_depth=max_depth,
    )
    return analyzer.analyze_source(source, filename=filename)


def _split_arguments(values):
    result = []
    for value in values or ():
        result.extend(part.strip() for part in value.split(',') if part.strip())
    return result


def _format_source(source):
    if source is None:
        return ''
    if source.lineno is None:
        return '{} {}'.format(source.kind, source.label)
    return '{} {} (line {})'.format(source.kind, source.label, source.lineno)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='python -m dlint.registry',
        description=(
            'Check that statically visible registry entries stay inside an '
            'allowlist contract. Unknown values are reported for review.'
        ),
    )
    parser.add_argument('files', nargs='+', help='Python source files to analyze')
    parser.add_argument(
        '--register', action='append',
        help='registration function name; may be repeated or comma separated '
             '(default: register)',
    )
    parser.add_argument(
        '--registry', action='append',
        help='registry container name for add/append/extend/update/subscript '
             'writes; may be repeated or comma separated',
    )
    parser.add_argument(
        '--allow', action='append',
        help='allowed package prefix; may be repeated or comma separated',
    )
    parser.add_argument(
        '--allow-const',
        help='module constant or zero-argument helper holding allowed package '
             'prefixes',
    )
    parser.add_argument(
        '--max-depth', type=int, default=6,
        help='maximum local helper/call evaluation depth (default: 6)',
    )
    parser.add_argument(
        '--json', action='store_true',
        help='emit machine readable JSON',
    )
    parser.add_argument(
        '--exit-zero', action='store_true',
        help='always exit 0 even when findings are not proven',
    )

    args = parser.parse_args(argv)
    register_functions = _split_arguments(args.register) or ['register']
    registry_names = _split_arguments(args.registry)
    allowed = _split_arguments(args.allow)

    if not allowed and not args.allow_const:
        parser.error('one of --allow or --allow-const is required')

    contract = Contract.explicit(allowed) if allowed else None
    reports = []

    for filename in args.files:
        try:
            with open(filename, 'r') as file_handle:
                source = file_handle.read()
            analyzer = RegistryAnalyzer(
                register_functions=register_functions,
                registry_names=registry_names,
                contract=contract,
                allow_constant=args.allow_const,
                max_depth=args.max_depth,
            )
            reports.append(analyzer.analyze_source(source, filename=filename))
        except SyntaxError as error:
            sys.stderr.write('{}: {}'.format(filename, error))
            sys.stderr.write('\n')
            return 3
        except IOError as error:
            sys.stderr.write('{}: {}'.format(filename, error))
            sys.stderr.write('\n')
            return 3

    if args.json:
        print(json.dumps(
            [report.as_dict() for report in reports],
            indent=2,
            sort_keys=True,
        ))
    else:
        for report in reports:
            for finding in report.findings:
                value = finding.value
                if value is None:
                    value = '?'
                elif isinstance(value, scope.string_types):
                    value = repr(value)
                else:
                    value = repr(value)
                print('{}:{}:{}: {} {} -> {}'.format(
                    report.filename,
                    finding.lineno if finding.lineno is not None else 0,
                    finding.col_offset if finding.col_offset is not None else 0,
                    finding.status.upper(),
                    finding.sink,
                    value,
                ))
                if finding.status != PROVEN:
                    print('    {}'.format(finding.reason))
                    for source in finding.sources:
                        print('    source: {}'.format(_format_source(source)))

            counts = report.counts
            print('{}: {} ({} proven, {} violation, {} needs review)'.format(
                report.filename,
                report.status,
                counts[PROVEN],
                counts[VIOLATION],
                counts[NEEDS_REVIEW],
            ))
            for note in report.notes:
                print('    note: {}'.format(note))

    if args.exit_zero:
        return 0
    if any(report.status == VIOLATION for report in reports):
        return 1
    if any(report.status == NEEDS_REVIEW for report in reports):
        return 2
    return 0
