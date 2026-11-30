"""Audit generated C files for handoff exits that still depend on a retiring macro.

The audit is driven by two inputs supplied by the caller:

* a set of generated C translation units (parsed with pycparser), and
* a *limited* macro expansion source: an explicit mapping of macro name to
  replacement text plus a provenance label ('origin').  Nothing is expanded
  beyond this source -- unknown macros, runtime values and function calls make
  the affected guard undecidable instead of being guessed.

For every handoff exit (a 'return' or a call to a designated handoff
function) the enclosing if/loop guards are evaluated with a tri-state
evaluator and the exit is classified as:

* 'macro_participates'      -- the retiring macro takes part in a guard;
* 'other_checks_satisfied'  -- every guard is decidable from the source
  without the retiring macro (a *safe* exit for the removal);
* 'undecidable'             -- the limited source cannot decide a guard.

Every macro lookup records its provenance, so two expansion sources that yield
identical replacements but come from different origins are never conflated:
each audit run carries its own source object and its own parse cache, and the
report attributes proofs to the origins that were actually consulted.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field

from pycparser import CParser, c_ast, c_generator

STATUS_MACRO_PARTICIPATES = "macro_participates"
STATUS_OTHER_CHECKS_SATISFIED = "other_checks_satisfied"
STATUS_UNDECIDABLE = "undecidable"

ALL_STATUSES = (
    STATUS_MACRO_PARTICIPATES,
    STATUS_OTHER_CHECKS_SATISFIED,
    STATUS_UNDECIDABLE,
)


@dataclass(frozen=True)
class Expansion:
    """One caller-provided macro expansion with its provenance."""

    name: str
    replacement: str
    origin: str


class MacroSource:
    """A limited, caller-provided macro expansion source.

    Only macros registered here are expanded.  The source object is the unit
    of attribution: an audit run uses exactly one source, and every recorded
    reference carries the origin stored in that source.
    """

    def __init__(self, expansions=()):
        self._by_name = {}
        for expansion in expansions:
            self._by_name[expansion.name] = expansion

    @classmethod
    def from_mapping(cls, mapping):
        """Build from {name: {'replacement': str, 'origin': str}}."""
        expansions = [
            Expansion(name=name, replacement=str(spec["replacement"]), origin=str(spec["origin"]))
            for name, spec in mapping.items()
        ]
        return cls(expansions)

    @classmethod
    def from_json(cls, text):
        return cls.from_mapping(json.loads(text))

    def lookup(self, name):
        return self._by_name.get(name)

    def names(self):
        return sorted(self._by_name)


@dataclass(frozen=True)
class MacroRef:
    """A macro actually consulted while evaluating a guard."""

    name: str
    replacement: str
    origin: str


@dataclass
class GuardProof:
    """One guard on the path to an exit, with its evaluation outcome."""

    expr: str
    polarity: bool
    result: object  # True / False / None (undecidable)
    macros: list = field(default_factory=list)  # list[MacroRef]
    identifiers: list = field(default_factory=list)  # names seen in the guard

    def to_dict(self):
        return {
            "expr": self.expr,
            "polarity": self.polarity,
            "result": self.result,
            "identifiers": self.identifiers,
            "macros": [
                {"name": m.name, "replacement": m.replacement, "origin": m.origin}
                for m in self.macros
            ],
        }


@dataclass
class ExitProof:
    """Proof aggregated at one handoff exit."""

    file: str
    function: str
    line: int
    kind: str  # "return" or "handoff"
    status: str
    reachable: object  # True / False / None (undecidable)
    guards: list = field(default_factory=list)  # list[GuardProof]

    @property
    def macro_names(self):
        return sorted({m.name for g in self.guards for m in g.macros})

    @property
    def attribution(self):
        return sorted({m.origin for g in self.guards for m in g.macros})

    def to_dict(self):
        return {
            "file": self.file,
            "function": self.function,
            "line": self.line,
            "kind": self.kind,
            "status": self.status,
            "reachable": self.reachable,
            "macro_names": self.macro_names,
            "attribution": self.attribution,
            "guards": [g.to_dict() for g in self.guards],
        }


class GuardEvaluator:
    """Tri-state constant evaluator backed by one MacroSource.

    Returns True / False / None (undecidable).  The parsed-expansion cache is
    keyed by the full expansion identity (name, replacement, origin) and lives
    on the evaluator instance, so two sources with identical replacements but
    different origins can never share attributed results.
    """

    def __init__(self, source):
        self.source = source
        self._parsed = {}

    def evaluate(self, node):
        """Evaluate node -> (True/False/None, list[MacroRef])."""
        refs = []
        value = self._eval(node, refs)
        return value, refs

    def _parse_replacement(self, expansion):
        key = (expansion.name, expansion.replacement, expansion.origin)
        if key not in self._parsed:
            try:
                wrapper = "void __handoff_audit_wrap(void) { __v = (%s); }" % expansion.replacement
                parsed = CParser().parse(wrapper)
                self._parsed[key] = parsed.ext[0].body.block_items[0].rvalue
            except Exception:
                self._parsed[key] = None
        return self._parsed[key]

    def _eval(self, node, refs):
        if isinstance(node, c_ast.Constant):
            return self._eval_constant(node)
        if isinstance(node, c_ast.ID):
            expansion = self.source.lookup(node.name)
            if expansion is None:
                return None
            refs.append(MacroRef(expansion.name, expansion.replacement, expansion.origin))
            replacement = self._parse_replacement(expansion)
            if replacement is None:
                return None
            return self._eval(replacement, refs)
        if isinstance(node, c_ast.UnaryOp):
            return self._eval_unary(node, refs)
        if isinstance(node, c_ast.BinaryOp):
            return self._eval_binary(node, refs)
        if isinstance(node, c_ast.TernaryOp):
            cond = self._eval(node.cond, refs)
            if cond is None:
                return None
            return self._eval(node.iftrue if cond else node.iffalse, refs)
        if isinstance(node, c_ast.Cast):
            return self._eval(node.expr, refs)
        return None

    @staticmethod
    def _eval_constant(node):
        text = node.value
        if node.type in ("int", "unsigned int", "long int", "unsigned long int",
                         "long long int", "unsigned long long int"):
            stripped = text.rstrip("uUlL") or "0"
            try:
                return int(stripped, 0)
            except ValueError:
                return None
        if node.type == "char":
            try:
                return ord(eval(text))
            except Exception:
                return None
        return None

    def _eval_unary(self, node, refs):
        value = self._eval(node.expr, refs)
        if value is None:
            return None
        if node.op == "!":
            return int(not value)
        if node.op == "-":
            return -value
        if node.op == "+":
            return +value
        if node.op == "~":
            return ~value
        return None

    def _eval_binary(self, node, refs):
        if node.op == "&&":
            left = self._eval(node.left, refs)
            if left is not None and not left:
                return 0
            right = self._eval(node.right, refs)
            if left is None or right is None:
                return None
            return int(bool(left) and bool(right))
        if node.op == "||":
            left = self._eval(node.left, refs)
            if left is not None and left:
                return 1
            right = self._eval(node.right, refs)
            if left is None or right is None:
                return None
            return int(bool(left) or bool(right))
        left = self._eval(node.left, refs)
        right = self._eval(node.right, refs)
        if left is None or right is None:
            return None
        try:
            if node.op == "+":
                return left + right
            if node.op == "-":
                return left - right
            if node.op == "*":
                return left * right
            if node.op == "/":
                return None if right == 0 else int(left / right)
            if node.op == "%":
                return None if right == 0 else left % right
            if node.op == "<<":
                return left << right
            if node.op == ">>":
                return left >> right
            if node.op == "&":
                return left & right
            if node.op == "|":
                return left | right
            if node.op == "^":
                return left ^ right
            if node.op == "<":
                return int(left < right)
            if node.op == "<=":
                return int(left <= right)
            if node.op == ">":
                return int(left > right)
            if node.op == ">=":
                return int(left >= right)
            if node.op == "==":
                return int(left == right)
            if node.op == "!=":
                return int(left != right)
        except (ArithmeticError, ValueError):
            return None
        return None


class _ExitFinder:
    """Collects handoff exits together with the guards on their path."""

    def __init__(self, handoff_funcs):
        self.handoff_funcs = set(handoff_funcs)
        self.exits = []  # list of (kind, node, guards); guards = [(cond, polarity)]

    def find(self, func_def):
        self._visit(func_def.body, [])
        exits, self.exits = self.exits, []
        return exits

    def _visit(self, node, guards):
        if node is None:
            return
        if isinstance(node, c_ast.If):
            self._visit(node.iftrue, guards + [(node.cond, True)])
            self._visit(node.iffalse, guards + [(node.cond, False)])
            return
        if isinstance(node, (c_ast.While, c_ast.DoWhile)):
            self._visit(node.stmt, guards + [(node.cond, True)])
            return
        if isinstance(node, c_ast.For):
            if node.cond is not None:
                guards = guards + [(node.cond, True)]
            self._visit(node.stmt, guards)
            return
        if isinstance(node, c_ast.Return):
            self.exits.append(("return", node, guards))
            return
        if isinstance(node, c_ast.FuncCall) and self._call_name(node) in self.handoff_funcs:
            self.exits.append(("handoff", node, guards))
        for _, child in node.children():
            self._visit(child, guards)

    @staticmethod
    def _call_name(node):
        return node.name.name if isinstance(node.name, c_ast.ID) else None


@dataclass
class AuditReport:
    target_macro: str
    handoff_funcs: list
    exits: list = field(default_factory=list)  # list[ExitProof]

    def by_status(self, status):
        return [e for e in self.exits if e.status == status]

    def safe_exits(self):
        """Exits provably decidable without the retiring macro."""
        return [
            e for e in self.exits
            if e.status == STATUS_OTHER_CHECKS_SATISFIED and e.reachable is not False
        ]

    def macro_dependent_exits(self):
        """Exits that still depend on the retiring macro."""
        return self.by_status(STATUS_MACRO_PARTICIPATES)

    def summary(self):
        counts = {status: 0 for status in ALL_STATUSES}
        for exit_proof in self.exits:
            counts[exit_proof.status] += 1
        return {
            "target_macro": self.target_macro,
            "total_exits": len(self.exits),
            "counts": counts,
            "safe_exits": len(self.safe_exits()),
            "macro_dependent_exits": len(self.macro_dependent_exits()),
        }

    def to_dict(self):
        return {
            "summary": self.summary(),
            "exits": [e.to_dict() for e in self.exits],
        }


def _walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        if current is None:
            continue
        yield current
        stack.extend(child for _, child in current.children())


def _classify(guard_proofs, target_macro):
    participates = any(
        ref.name == target_macro
        for guard in guard_proofs
        for ref in guard.macros
    ) or any(
        target_macro in guard.identifiers
        for guard in guard_proofs
    )
    if participates:
        return STATUS_MACRO_PARTICIPATES
    if any(guard.result is None for guard in guard_proofs):
        return STATUS_UNDECIDABLE
    return STATUS_OTHER_CHECKS_SATISFIED


def _strip_comments(text):
    """Remove C comments while preserving strings, chars and line numbers."""
    out = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            i += 2
            while i < n and not (text[i] == "*" and i + 1 < n and text[i + 1] == "/"):
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            i += 2
        elif ch in ("'", '"'):
            out.append(ch)
            i += 1
            while i < n and text[i] != ch:
                if text[i] == "\\":
                    out.append(text[i])
                    i += 1
                if i < n:
                    out.append(text[i])
                    i += 1
            if i < n:
                out.append(text[i])
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def audit_text(text, source, target_macro, handoff_funcs=(), filename="<string>"):
    """Audit one translation unit and return an AuditReport."""
    ast = CParser().parse(_strip_comments(text), filename=filename)
    evaluator = GuardEvaluator(source)
    generator = c_generator.CGenerator()
    report = AuditReport(target_macro=target_macro, handoff_funcs=list(handoff_funcs))
    for node in ast.ext:
        if not isinstance(node, c_ast.FuncDef):
            continue
        func_name = node.decl.name
        for kind, exit_node, guards in _ExitFinder(handoff_funcs).find(node):
            guard_proofs = []
            for cond, polarity in guards:
                value, refs = evaluator.evaluate(cond)
                result = None if value is None else bool(value) == polarity
                guard_proofs.append(GuardProof(
                    expr=generator.visit(cond),
                    polarity=polarity,
                    result=result,
                    macros=refs,
                    identifiers=sorted(
                        {n.name for n in _walk(cond) if isinstance(n, c_ast.ID)}
                    ),
                ))
            if any(g.result is None for g in guard_proofs):
                reachable = None
            else:
                reachable = all(g.result for g in guard_proofs)
            report.exits.append(ExitProof(
                file=filename,
                function=func_name,
                line=exit_node.coord.line,
                kind=kind,
                status=_classify(guard_proofs, target_macro),
                reachable=reachable,
                guards=guard_proofs,
            ))
    return report


def audit_file(path, source, target_macro, handoff_funcs=()):
    with open(path, "r", encoding="utf-8") as handle:
        return audit_text(
            handle.read(), source, target_macro,
            handoff_funcs=handoff_funcs, filename=path,
        )


def audit_files(paths, source, target_macro, handoff_funcs=()):
    merged = AuditReport(target_macro=target_macro, handoff_funcs=list(handoff_funcs))
    for path in paths:
        merged.exits.extend(audit_file(path, source, target_macro, handoff_funcs).exits)
    return merged


def _format_text(report):
    lines = []
    summary = report.summary()
    lines.append(
        "target macro: {target_macro} | exits: {total_exits} "
        "(macro_participates={c[macro_participates]}, "
        "other_checks_satisfied={c[other_checks_satisfied]}, "
        "undecidable={c[undecidable]})".format(
            target_macro=summary["target_macro"],
            total_exits=summary["total_exits"],
            c=summary["counts"],
        )
    )
    for exit_proof in report.exits:
        lines.append(
            "%s:%d [%s] %s() %s reachable=%s"
            % (exit_proof.file, exit_proof.line, exit_proof.status,
               exit_proof.function, exit_proof.kind, exit_proof.reachable)
        )
        for guard in exit_proof.guards:
            refs = ", ".join(
                "%s <- %s" % (m.name, m.origin) for m in guard.macros
            ) or "no macros"
            lines.append(
                "    guard %s%s => %s (%s)"
                % ("" if guard.polarity else "!",
                   guard.expr, guard.result, refs)
            )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit handoff exits for dependence on a retiring macro.",
    )
    parser.add_argument("files", nargs="+", help="generated C files to audit")
    parser.add_argument("--target-macro", required=True,
                        help="the macro being removed, e.g. LEGACY_AUTH_OK")
    parser.add_argument("--macro-source",
                        help="JSON file: {name: {replacement, origin}}")
    parser.add_argument("--macro-source-json",
                        help="inline JSON with the same schema")
    parser.add_argument("--handoff-func", action="append", default=[],
                        dest="handoff_funcs",
                        help="handoff function name (repeatable)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)

    if bool(args.macro_source) == bool(args.macro_source_json):
        parser.error("provide exactly one of --macro-source / --macro-source-json")
    if args.macro_source:
        with open(args.macro_source, "r", encoding="utf-8") as handle:
            source = MacroSource.from_json(handle.read())
    else:
        source = MacroSource.from_json(args.macro_source_json)

    report = audit_files(
        args.files, source, args.target_macro, handoff_funcs=args.handoff_funcs,
    )
    if args.format == "json":
        json.dump(report.to_dict(), sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        print(_format_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
