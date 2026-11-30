"""Static release review for C interface length parameters.

This module compares a *generated* C interface declaration file against the
declarations supplied by the caller (a reference header, or a JSON target
model).  It is deliberately a pure static analysis:

* input is read as text and parsed with :mod:`pycparser`;
* no C compiler, preprocessor, linker or generated binary is invoked;
* no code from the input is executed;
* ``#include`` directives are recorded but never followed, so the review is
  limited to declarations explicitly provided by the caller.

The review focuses on input length parameters but also reports the signature
properties that make a length argument unsafe to reason about:

* symbol aliases (object-like macros, wrapper macros, JSON model aliases);
* parameter reordering;
* return/parameter type and arity mismatches;
* missing definitions, which remain ``unresolved`` instead of silently
  passing;
* length unit differences, always accompanied by source evidence (file, line,
  column and the original source line).

Command line::

    python -m pycparser.interface_review \
        --interface generated.h --definitions reference.h \
        --format json

The Python entry points are :func:`review_sources`, :func:`review_files` and
:func:`render_text`.
"""

from __future__ import annotations

import argparse
import bisect
import json
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

try:  # normal package import
    from . import c_ast, c_generator, c_parser
except ImportError:  # direct script execution / vendored use
    from pycparser import c_ast, c_generator, c_parser


TOOL_NAME = "pycparser-interface-review"
TOOL_VERSION = "1.0.0"


class ReviewError(Exception):
    """Raised when the supplied text cannot be parsed statically."""

    def __init__(
        self,
        message: str,
        filename: Optional[str] = None,
        line: Optional[int] = None,
        column: Optional[int] = None,
        excerpt: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.filename = filename
        self.line = line
        self.column = column
        self.excerpt = excerpt

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": "parse_error",
            "severity": "error",
            "message": self.message,
            "file": self.filename,
            "line": self.line,
            "column": self.column,
            "excerpt": self.excerpt,
        }


# ---------------------------------------------------------------------------
# Source preprocessing (text only; never invokes cpp or a compiler)
# ---------------------------------------------------------------------------


@dataclass
class Macro:
    name: str
    value: str
    line: int
    function_like: bool = False
    params: str = ""


@dataclass
class Include:
    line: int
    target: str
    quoted: bool


@dataclass
class Preprocessed:
    text: str
    macros: Dict[str, Macro]
    includes: List[Include]
    diagnostics: List[Dict[str, Any]]
    original_lines: List[str]


def _blank_line(line: str) -> str:
    """Replace every non-newline character with a space, keeping columns."""

    return "".join(ch if ch in "\r\n" else " " for ch in line)


def _strip_comments(text: str) -> str:
    """Remove C comments while preserving line/column layout and literals."""

    out = list(text)
    i = 0
    n = len(text)
    state = "normal"
    while i < n:
        ch = text[i]
        if state == "normal":
            if ch == "/" and i + 1 < n and text[i + 1] == "/":
                out[i] = out[i + 1] = " "
                i += 2
                state = "line"
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "*":
                out[i] = out[i + 1] = " "
                i += 2
                state = "block"
                continue
            if ch == '"':
                state = "string"
            elif ch == "'":
                state = "char"
            i += 1
        elif state == "line":
            if ch == "\n":
                state = "normal"
            else:
                out[i] = " "
            i += 1
        elif state == "block":
            if ch == "*" and i + 1 < n and text[i + 1] == "/":
                out[i] = out[i + 1] = " "
                i += 2
                state = "normal"
                continue
            if ch not in "\r\n":
                out[i] = " "
            i += 1
        else:  # string or char literal
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if (state == "string" and ch == '"') or (state == "char" and ch == "'"):
                state = "normal"
            i += 1
    return "".join(out)


_DIRECTIVE_RE = re.compile(r"^\s*#\s*(\w+)(.*)$")
_IDENT_RE = re.compile(r"[A-Za-z_]\w*")


_EXTENSION_GROUP_TOKENS = {"__attribute__", "__declspec", "__asm__", "__asm"}
_EXTENSION_BARE_TOKENS = {
    "__extension__",
    "__restrict",
    "__restrict__",
    "__inline",
    "__inline__",
    "__forceinline",
    "__ptr32",
    "__ptr64",
    "__unaligned",
    "__w64",
    "_Nonnull",
    "_Nullable",
    "_Null_unspecified",
    "__nonnull",
    "__nullable",
}
_CALLING_CONVENTION_TOKENS = {
    "__cdecl",
    "__stdcall",
    "__fastcall",
    "__vectorcall",
    "__thiscall",
    "__clrcall",
}
_ASSUMED_UNDEFINED = {"__cplusplus"}


def _skip_literal(text: str, index: int) -> int:
    quote = text[index]
    i = index + 1
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            i += 2
            continue
        if text[i] == quote:
            return i + 1
        i += 1
    return i


def _match_balanced(text: str, index: int) -> Optional[int]:
    """Return the index just past the balanced group starting at ``index``."""

    opener = text[index]
    closer = {"(": ")", "{": "}", "[": "]"}.get(opener)
    if closer is None:
        return None
    depth = 1
    i = index + 1
    while i < len(text):
        ch = text[i]
        if ch in "\"'":
            i = _skip_literal(text, i)
            continue
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _normalize_extensions(text: str, filename: str) -> Tuple[str, List[Dict[str, Any]]]:
    """Blank compiler extensions while preserving source coordinates.

    The blanks are recorded as diagnostics: the review must not silently imply
    that attributes or calling conventions were compared.
    """

    out = list(text)
    diagnostics: List[Dict[str, Any]] = []
    directive_lines = {
        number
        for number, line in enumerate(text.splitlines(), start=1)
        if _DIRECTIVE_RE.match(line)
    }

    def blank(start: int, end: int) -> None:
        for position in range(start, min(end, len(out))):
            if out[position] not in "\r\n":
                out[position] = " "

    line_starts = [0]
    line_starts.extend(match.end() for match in re.finditer("\n", text))

    def line_of(position: int) -> int:
        return bisect.bisect_right(line_starts, position)

    def note(code: str, severity: str, token: str, position: int) -> None:
        diagnostics.append(
            {
                "code": code,
                "severity": severity,
                "message": "ignored compiler extension %s; it is not compared" % token,
                "file": filename,
                "line": line_of(position),
            }
        )

    i = 0
    while i < len(text):
        ch = text[i]
        if ch in "\"'":
            i = _skip_literal(text, i)
            continue
        match = _IDENT_RE.match(text, i)
        if not match:
            i += 1
            continue
        token = match.group(0)
        end = match.end()
        if line_of(i) in directive_lines:
            i = end
            continue

        if token == "extern":
            j = end
            while j < len(text) and text[j] in " \t":
                j += 1
            if j < len(text) and text[j] == '"':
                literal_end = _skip_literal(text, j)
                if text[j + 1 : literal_end - 1].strip() == "C":
                    blank(i, literal_end)
                    note("extern_c_removed", "info", 'extern "C"', i)
                    k = literal_end
                    while k < len(text) and text[k] in " \t":
                        k += 1
                    if k < len(text) and text[k] == "{":
                        close = _match_balanced(text, k)
                        if close is not None:
                            blank(k, k + 1)
                            blank(close - 1, close)
                    # Keep scanning inside the block so declarations are still
                    # available to the parser; only the braces disappear.
                    i = literal_end
                    continue
            i = end
            continue

        if token in _EXTENSION_GROUP_TOKENS:
            j = end
            while j < len(text) and text[j] in " \t":
                j += 1
            if j < len(text) and text[j] == "(":
                close = _match_balanced(text, j)
                if close is not None:
                    end = close
            blank(i, end)
            severity = "warning" if token in ("__asm__", "__asm", "__declspec") else "info"
            note("compiler_extension_ignored", severity, token, i)
            i = end
            continue

        if token in _EXTENSION_BARE_TOKENS or token in _CALLING_CONVENTION_TOKENS:
            blank(i, end)
            if token in _CALLING_CONVENTION_TOKENS:
                note("calling_convention_ignored", "warning", token, i)
            else:
                note("compiler_extension_ignored", "info", token, i)
            i = end
            continue

        i = end

    return "".join(out), diagnostics

def _tokenize_bool(expr: str) -> Optional[List[str]]:
    tokens: List[str] = []
    i = 0
    while i < len(expr):
        if expr[i].isspace():
            i += 1
            continue
        if expr.startswith("&&", i) or expr.startswith("||", i):
            tokens.append(expr[i : i + 2])
            i += 2
            continue
        if expr[i] in "!()":
            tokens.append(expr[i])
            i += 1
            continue
        m = re.match(r"\d+", expr[i:])
        if m:
            tokens.append(m.group(0))
            i += len(m.group(0))
            continue
        return None
    return tokens


def _eval_bool_expr(expr: str) -> Tuple[bool, bool]:
    """Evaluate a tiny 0/1 boolean expression without ``eval``.

    Returns ``(value, known)``.  Anything outside the accepted grammar is
    reported as unknown; callers then include the branch for coverage.
    """

    tokens = _tokenize_bool(expr)
    if tokens is None:
        return True, False

    pos = 0

    def peek() -> Optional[str]:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> Optional[str]:
        nonlocal pos
        tok = peek()
        if tok is not None:
            pos += 1
        return tok

    def parse_primary() -> Optional[bool]:
        tok = take()
        if tok is None:
            return None
        if tok == "!":
            val = parse_primary()
            return None if val is None else not val
        if tok == "(":
            val = parse_or()
            if take() != ")":
                return None
            return val
        if tok.isdigit():
            return tok != "0"
        return None

    def parse_and() -> Optional[bool]:
        left = parse_primary()
        if left is None:
            return None
        while peek() == "&&":
            take()
            right = parse_primary()
            if right is None:
                return None
            left = left and right
        return left

    def parse_or() -> Optional[bool]:
        left = parse_and()
        if left is None:
            return None
        while peek() == "||":
            take()
            right = parse_and()
            if right is None:
                return None
            left = left or right
        return left

    value = parse_or()
    if value is None or pos != len(tokens):
        return True, False
    return value, True


def _eval_condition(expr: str, macros: Mapping[str, Macro]) -> Tuple[bool, bool]:
    """Evaluate a preprocessor condition conservatively."""

    cleaned = expr.strip()
    if not cleaned:
        return True, False

    def defined_paren(match: re.Match[str]) -> str:
        name = match.group(1)
        return "1" if name in macros and name not in _ASSUMED_UNDEFINED else "0"

    def defined_plain(match: re.Match[str]) -> str:
        name = match.group(1)
        return "1" if name in macros and name not in _ASSUMED_UNDEFINED else "0"

    cleaned = re.sub(
        r"defined\s*\(\s*([A-Za-z_]\w*)\s*\)", defined_paren, cleaned
    )
    cleaned = re.sub(r"defined\s+([A-Za-z_]\w*)", defined_plain, cleaned)
    cleaned = re.sub(r"\b__cplusplus\b", "0", cleaned)

    for name, macro in macros.items():
        if re.fullmatch(r"\d+", macro.value.strip()):
            cleaned = re.sub(r"\b" + re.escape(name) + r"\b", macro.value.strip(), cleaned)

    if _IDENT_RE.search(cleaned):
        return True, False
    return _eval_bool_expr(cleaned)


def _parse_define(rest: str, line: int) -> Optional[Macro]:
    match = re.match(r"([A-Za-z_]\w*)(\()?(.*)$", rest)
    if not match:
        return None
    name = match.group(1)
    function_like = bool(match.group(2))
    params = ""
    value = ""
    if function_like:
        close = rest.find(")", match.end(1))
        if close < 0:
            return None
        params = rest[match.end(1) + 1 : close]
        value = rest[close + 1 :].strip()
    else:
        value = rest[match.end(1) :].strip()
    return Macro(
        name=name,
        value=value,
        line=line,
        function_like=function_like,
        params=params,
    )


def preprocess(text: str, filename: str = "<text>") -> Preprocessed:
    """Strip comments/directives while preserving source coordinates."""

    stripped = _strip_comments(text)
    normalized, extension_diagnostics = _normalize_extensions(stripped, filename)
    physical = normalized.splitlines(keepends=True)
    original_lines = text.splitlines()
    output = list(physical)
    macros: Dict[str, Macro] = {}
    includes: List[Include] = []
    diagnostics: List[Dict[str, Any]] = list(extension_diagnostics)
    # Each frame: parent_active, active, taken, line.
    stack: List[Dict[str, Any]] = []

    def active() -> bool:
        return all(frame["active"] for frame in stack)

    def parent_active() -> bool:
        return all(frame["active"] for frame in stack[:-1])

    def note(code: str, severity: str, message: str, line: int) -> None:
        diagnostics.append(
            {
                "code": code,
                "severity": severity,
                "message": message,
                "file": filename,
                "line": line,
            }
        )

    i = 0
    while i < len(physical):
        line = physical[i]
        if not _DIRECTIVE_RE.match(line):
            if not active():
                output[i] = _blank_line(line)
            i += 1
            continue

        j = i
        logical = line
        while logical.rstrip("\r\n").endswith("\\") and j + 1 < len(physical):
            logical = logical.rstrip("\r\n")[:-1] + " " + physical[j + 1]
            j += 1

        match = _DIRECTIVE_RE.match(logical)
        assert match is not None
        directive = match.group(1).lower()
        rest = match.group(2).strip()
        line_no = i + 1

        if directive == "include":
            if active():
                quoted = rest.startswith('"')
                target = rest.strip().strip('"<>').strip()
                includes.append(Include(line=line_no, target=target, quoted=quoted))
                note(
                    "include_not_followed",
                    "info",
                    (
                        "include <%s> is recorded but not followed; "
                        "only caller-provided text is reviewed"
                    )
                    % target,
                    line_no,
                )
        elif directive == "define":
            if active():
                macro = _parse_define(rest, line_no)
                if macro is not None:
                    macros[macro.name] = macro
        elif directive == "undef":
            if active():
                name = rest.split()[0] if rest.split() else ""
                macros.pop(name, None)
        elif directive == "if":
            value, known = _eval_condition(rest, macros)
            if not known:
                note(
                    "conditional_unknown",
                    "info",
                    "condition %r is not statically decidable; branch is included for coverage"
                    % rest,
                    line_no,
                )
            par = active()
            stack.append(
                {"parent": par, "active": par and value, "taken": value, "line": line_no}
            )
        elif directive == "ifdef":
            name = rest.split()[0] if rest.split() else ""
            if name in _ASSUMED_UNDEFINED:
                value = False
                note(
                    "assumed_undefined",
                    "info",
                    "%s is treated as undefined for a C interface review" % name,
                    line_no,
                )
            else:
                value = True
                if name not in macros:
                    note(
                        "conditional_unknown",
                        "info",
                        "#ifdef %s is treated as true because its value is not "
                        "defined in the supplied text" % name,
                        line_no,
                    )
            par = active()
            stack.append(
                {"parent": par, "active": par and value, "taken": value, "line": line_no}
            )
        elif directive == "ifndef":
            name = rest.split()[0] if rest.split() else ""
            if name in _ASSUMED_UNDEFINED:
                value = True
                note(
                    "assumed_undefined",
                    "info",
                    "%s is treated as undefined for a C interface review" % name,
                    line_no,
                )
            else:
                value = name not in macros
            par = active()
            stack.append(
                {"parent": par, "active": par and value, "taken": value, "line": line_no}
            )
        elif directive == "elif":
            if stack:
                frame = stack[-1]
                par = parent_active()
                if frame["taken"] or not par:
                    value = False
                else:
                    value, known = _eval_condition(rest, macros)
                    if not known:
                        note(
                            "conditional_unknown",
                            "info",
                            (
                                "condition %r is not statically decidable; "
                                "branch is included for coverage"
                            )
                            % rest,
                            line_no,
                        )
                    frame["taken"] = value
                frame["active"] = par and value
        elif directive == "else":
            if stack:
                frame = stack[-1]
                par = parent_active()
                value = par and not frame["taken"]
                frame["active"] = value
                frame["taken"] = True
        elif directive == "endif":
            if stack:
                stack.pop()
        elif directive in ("pragma", "line", "error", "warning"):
            if directive in ("error", "warning") and active():
                note(
                    "directive_%s" % directive,
                    "warning",
                    "#%s: %s" % (directive, rest),
                    line_no,
                )
        # Unknown directives are ignored (blanked) by design.

        for k in range(i, j + 1):
            output[k] = _blank_line(physical[k])
        i = j + 1

    return Preprocessed(
        text="".join(output),
        macros=macros,
        includes=includes,
        diagnostics=diagnostics,
        original_lines=original_lines,
    )


# ---------------------------------------------------------------------------
# Type canonicalization
# ---------------------------------------------------------------------------


# Parser shims only.  They make common fixed-width spellings parseable without
# invoking a system preprocessor.  If the reviewed text defines one of these
# names itself, the later declaration wins in the typedef table.
DEFAULT_TYPE_SHIMS: Dict[str, str] = {
    "size_t": "unsigned long",
    "ssize_t": "long",
    "ptrdiff_t": "long",
    "intptr_t": "long",
    "uintptr_t": "unsigned long",
    "int8_t": "signed char",
    "uint8_t": "unsigned char",
    "int16_t": "short",
    "uint16_t": "unsigned short",
    "int32_t": "int",
    "uint32_t": "unsigned int",
    "int64_t": "long long",
    "uint64_t": "unsigned long long",
    "wchar_t": "int",
    "char16_t": "unsigned short",
    "char32_t": "unsigned int",
    "bool": "_Bool",
    "time_t": "long",
    "off_t": "long",
}

_BUILTIN_WORDS = {
    "void",
    "char",
    "short",
    "int",
    "long",
    "float",
    "double",
    "signed",
    "unsigned",
    "_Bool",
}

_INTEGRAL_BASES = {
    "char",
    "signed char",
    "unsigned char",
    "short",
    "unsigned short",
    "int",
    "unsigned int",
    "long",
    "unsigned long",
    "long long",
    "unsigned long long",
    "_Bool",
}


def _canonical_builtin(names: Sequence[str]) -> str:
    tokens = list(names)
    signedness = "unsigned" if "unsigned" in tokens else ("signed" if "signed" in tokens else "")
    if tokens.count("long") >= 2:
        size = "long long"
    elif "long" in tokens:
        size = "long"
    elif "short" in tokens:
        size = "short"
    else:
        size = ""
    if "void" in tokens:
        base = "void"
    elif "char" in tokens:
        base = "char"
    elif "float" in tokens:
        base = "float"
    elif "double" in tokens:
        base = "double"
    elif "_Bool" in tokens:
        base = "_Bool"
    elif "int" in tokens or not size or signedness:
        base = "int"
    else:
        base = "int"
    if base == "int":
        if size:
            return " ".join(part for part in (signedness, size) if part)
        return "unsigned int" if signedness == "unsigned" else "int"
    if base == "char":
        return "%s char" % signedness if signedness else "char"
    if base == "double" and size == "long":
        return "long double"
    return " ".join(part for part in (signedness, size, base) if part)


@dataclass(frozen=True)
class TypeSpec:
    canonical: str
    pointer_depth: int
    innermost: str

    @property
    def is_pointer(self) -> bool:
        return self.pointer_depth > 0

    @property
    def is_integral(self) -> bool:
        return self.innermost in _INTEGRAL_BASES

    def to_dict(self) -> Dict[str, Any]:
        return {
            "canonical": self.canonical,
            "pointer_depth": self.pointer_depth,
            "innermost": self.innermost,
        }


class TypeModel:
    """Resolve typedefs and produce a comparable canonical spelling."""

    def __init__(self, typedefs: Mapping[str, Any]) -> None:
        self.typedefs = dict(typedefs)

    def spec(self, node: Any) -> TypeSpec:
        canonical = self._canonical(node, top_level=True, stack=())
        depth = 0
        inner = canonical
        while inner.startswith("ptr<") and inner.endswith(">"):
            depth += 1
            inner = inner[4:-1]
        return TypeSpec(canonical=canonical, pointer_depth=depth, innermost=inner)

    def _canonical(self, node: Any, top_level: bool, stack: Tuple[str, ...]) -> str:
        if node is None:
            return "void"
        if isinstance(node, c_ast.Typename):
            return self._canonical(node.type, top_level=top_level, stack=stack)
        if isinstance(node, c_ast.PtrDecl):
            inner = self._canonical(node.type, top_level=False, stack=stack)
            return "ptr<%s>" % inner
        if isinstance(node, c_ast.ArrayDecl):
            # In a function parameter list an array decays to a pointer.
            inner = self._canonical(node.type, top_level=False, stack=stack)
            return "ptr<%s>" % inner
        if isinstance(node, c_ast.FuncDecl):
            ret = self._canonical(node.type, top_level=False, stack=stack)
            args = node.args.params if node.args else []
            params = []
            for param in args:
                if isinstance(param, c_ast.EllipsisParam):
                    params.append("...")
                else:
                    params.append(self._canonical(param.type, top_level=False, stack=stack))
            return "fn<%s(%s)>" % (ret, ",".join(params))
        if isinstance(node, c_ast.TypeDecl):
            base = self._canonical(node.type, top_level=False, stack=stack)
            if "const" in (node.quals or []) and not top_level:
                return "const " + base
            return base
        if isinstance(node, c_ast.IdentifierType):
            return self._identifier(node.names, stack)
        if isinstance(node, c_ast.Struct):
            if node.name:
                return "struct %s" % node.name
            return "struct{%s}" % self._fields(node.decls, stack)
        if isinstance(node, c_ast.Union):
            if node.name:
                return "union %s" % node.name
            return "union{%s}" % self._fields(node.decls, stack)
        if isinstance(node, c_ast.Enum):
            return "enum %s" % (node.name or "?")
        if isinstance(node, c_ast.EllipsisParam):
            return "..."
        return type(node).__name__

    def _fields(self, decls: Optional[Sequence[Any]], stack: Tuple[str, ...]) -> str:
        if not decls:
            return ""
        parts = []
        for decl in decls:
            if isinstance(decl, c_ast.Decl):
                parts.append(
                    "%s:%s" % (decl.name or "?", self._canonical(decl.type, False, stack))
                )
        return ",".join(parts)

    def _identifier(self, names: Sequence[str], stack: Tuple[str, ...]) -> str:
        key = " ".join(names)
        if len(names) == 1:
            name = names[0]
            if name in self.typedefs and name not in stack:
                return self._canonical(
                    self.typedefs[name], top_level=False, stack=stack + (name,)
                )
        if all(name in _BUILTIN_WORDS for name in names):
            return _canonical_builtin(names)
        return "named<%s>" % key


# ---------------------------------------------------------------------------
# Length parameter recognition and units
# ---------------------------------------------------------------------------


_LENGTH_TOKENS = {
    "len",
    "length",
    "size",
    "siz",
    "sz",
    "count",
    "cnt",
    "num",
    "nr",
    "nmemb",
    "nel",
    "nelem",
    "elems",
    "elements",
    "bytes",
    "nbytes",
    "chars",
    "nchars",
    "bits",
    "nbits",
    "words",
    "nwords",
    "units",
    "entries",
    "items",
    "capacity",
    "cap",
    "buflen",
    "bufsize",
    "bufsz",
    "strlen",
}

_NON_LENGTH_TOKENS = {
    "offset",
    "off",
    "index",
    "idx",
    "pos",
    "position",
    "flags",
    "flag",
    "id",
    "fd",
    "type",
    "kind",
    "mode",
    "status",
    "err",
    "error",
    "code",
    "ret",
}

_UNIT_TOKEN_MAP: Dict[str, str] = {
    "byte": "bytes",
    "bytes": "bytes",
    "octet": "bytes",
    "octets": "bytes",
    "char": "chars",
    "chars": "chars",
    "character": "chars",
    "characters": "chars",
    "strlen": "chars",
    "elem": "elements",
    "elems": "elements",
    "element": "elements",
    "elements": "elements",
    "item": "elements",
    "items": "elements",
    "entry": "elements",
    "entries": "elements",
    "count": "elements",
    "cnt": "elements",
    "num": "elements",
    "n": "elements",
    "nmemb": "elements",
    "nel": "elements",
    "nelem": "elements",
    "bit": "bits",
    "bits": "bits",
    "word": "words",
    "words": "words",
    "unit": "units",
    "units": "units",
    "page": "pages",
    "pages": "pages",
}

KNOWN_UNITS = {"bytes", "elements", "chars", "bits", "words", "units", "pages"}
_GENERIC_COUNT_TOKENS = {"n", "num", "cnt", "count"}


def _name_tokens(name: Optional[str]) -> List[str]:
    if not name:
        return []
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [part.lower() for part in re.split(r"[^A-Za-z0-9]+", spaced) if part]


def normalize_unit(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    token = value.strip().lower()
    if token in KNOWN_UNITS:
        return token
    return _UNIT_TOKEN_MAP.get(token)


def _unit_from_name(name: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    tokens = _name_tokens(name)
    # A concrete unit word (``bytes``, ``chars``, ...) wins over a generic
    # count word, so ``n_bytes`` means bytes rather than elements.
    for token in tokens:
        if token in _GENERIC_COUNT_TOKENS:
            continue
        unit = _UNIT_TOKEN_MAP.get(token)
        if unit:
            return unit, token
    for token in tokens:
        unit = _UNIT_TOKEN_MAP.get(token)
        if unit:
            return unit, token
    low = (name or "").lower()
    for marker, unit in (
        ("nbytes", "bytes"),
        ("nchars", "chars"),
        ("nbits", "bits"),
        ("nwords", "words"),
        ("nmemb", "elements"),
    ):
        if marker in low:
            return unit, marker
    if low in ("n",):
        return "elements", "n"
    return None, None


def is_length_name(name: Optional[str]) -> bool:
    tokens = _name_tokens(name)
    if not tokens:
        return False
    if any(token in _LENGTH_TOKENS for token in tokens):
        return True
    if tokens == ["n"]:
        return True
    if "n" in tokens and not any(token in _NON_LENGTH_TOKENS for token in tokens):
        return True
    joined = "".join(tokens)
    if joined.endswith(("len", "length", "size", "count", "bytes", "chars")):
        return True
    return False


_UNIT_ANNOTATION_RE = re.compile(
    r"(?:@unit|\bunit\s*[:=])\s*([A-Za-z_]+)", re.IGNORECASE
)
_UNIT_PROSE_RE = re.compile(
    r"\b(?:in|as|measured\s+in)\s+(bytes|elements|chars|characters|bits|words|units|pages)\b",
    re.IGNORECASE,
)


def _parameter_segment(line_text: str, column: Optional[int]) -> Tuple[str, int]:
    """Slice the source line belonging to one parameter.

    The slice stops at the next top-level comma that is outside a block comment
    or bracket group.  This prevents an annotation for parameter *n* from
    leaking onto parameter *n+1* when both share a line.
    """

    if not column:
        return line_text, 0
    start = max(0, column - 1)
    end = len(line_text)
    i = start
    depth = 0
    in_block = False
    while i < len(line_text):
        if not in_block and line_text.startswith("/*", i):
            in_block = True
            i += 2
            continue
        if in_block and line_text.startswith("*/", i):
            in_block = False
            i += 2
            continue
        if not in_block:
            ch = line_text[i]
            if ch in "([{":
                depth += 1
            elif ch in ")]}" and depth:
                depth -= 1
            elif ch == "," and depth == 0:
                end = i
                break
        i += 1
    return line_text[start:end], start


def _unit_from_annotation(
    line_text: str,
    column: Optional[int] = None,
) -> Tuple[Optional[str], Optional[int], Optional[str]]:
    segment, base = _parameter_segment(line_text, column)
    match = _UNIT_ANNOTATION_RE.search(segment)
    if match:
        unit = normalize_unit(match.group(1))
        if unit:
            return unit, base + match.start(1) + 1, "annotation"
    match = _UNIT_PROSE_RE.search(segment)
    if match:
        unit = normalize_unit(match.group(1))
        if unit:
            return unit, base + match.start(1) + 1, "annotation"
    return None, None, None


# ---------------------------------------------------------------------------
# Extracted declaration model
# ---------------------------------------------------------------------------


@dataclass
class Site:
    file: str
    line: int
    column: int
    excerpt: str = ""
    end_column: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "excerpt": self.excerpt,
        }
        if self.end_column is not None:
            result["end_column"] = self.end_column
        return result


@dataclass
class Evidence:
    role: str
    site: Site
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        result = {"role": self.role}
        result.update(self.site.to_dict())
        if self.detail:
            result["detail"] = self.detail
        return result


@dataclass
class Finding:
    code: str
    severity: str
    message: str
    details: Dict[str, Any] = field(default_factory=dict)
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "details": self.details,
            "evidence": [item.to_dict() for item in self.evidence],
        }


@dataclass
class ParamInfo:
    index: int
    name: Optional[str]
    type: TypeSpec
    declaration: str
    site: Site
    is_length: bool = False
    unit: Optional[str] = None
    unit_source: Optional[str] = None
    unit_token: Optional[str] = None
    length_for: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "type": self.type.to_dict(),
            "declaration": self.declaration,
            "site": self.site.to_dict(),
            "is_length": self.is_length,
            "unit": self.unit,
            "unit_source": self.unit_source,
            "unit_token": self.unit_token,
            "length_for": self.length_for,
        }


@dataclass
class FuncInfo:
    name: str
    ret: TypeSpec
    params: List[ParamInfo]
    variadic: bool
    site: Site
    signature: str
    source_kind: str = "declaration"
    alias: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "return": self.ret.to_dict(),
            "variadic": self.variadic,
            "signature": self.signature,
            "site": self.site.to_dict(),
            "source_kind": self.source_kind,
            "alias": self.alias,
            "params": [param.to_dict() for param in self.params],
        }


@dataclass
class FunctionReport:
    name: str
    status: str
    interface: FuncInfo
    definition: Optional[FuncInfo]
    match_kind: Optional[str]
    alias_path: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    alignment: List[Dict[str, Any]] = field(default_factory=list)
    notes: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "match_kind": self.match_kind,
            "alias_path": self.alias_path,
            "interface": self.interface.to_dict(),
            "definition": self.definition.to_dict() if self.definition else None,
            "findings": [finding.to_dict() for finding in self.findings],
            "alignment": self.alignment,
            "notes": self.notes,
        }


@dataclass
class ReviewReport:
    functions: List[FunctionReport]
    diagnostics: List[Dict[str, Any]]
    inputs: Dict[str, Any]

    @property
    def error_count(self) -> int:
        count = sum(
            1
            for func in self.functions
            for finding in func.findings
            if finding.severity == "error"
        )
        count += sum(1 for diag in self.diagnostics if diag.get("severity") == "error")
        return count

    @property
    def warning_count(self) -> int:
        count = sum(
            1
            for func in self.functions
            for finding in func.findings
            if finding.severity == "warning"
        )
        count += sum(1 for diag in self.diagnostics if diag.get("severity") == "warning")
        return count

    @property
    def unresolved_count(self) -> int:
        return sum(1 for func in self.functions if func.status == "unresolved")

    @property
    def mismatch_count(self) -> int:
        return sum(1 for func in self.functions if func.status == "mismatch")

    @property
    def match_count(self) -> int:
        return sum(1 for func in self.functions if func.status == "match")

    @property
    def verdict(self) -> str:
        if self.error_count:
            return "fail"
        if not self.functions or self.unresolved_count:
            return "incomplete"
        return "pass"

    def summary(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "functions": len(self.functions),
            "matched": self.match_count,
            "mismatched": self.mismatch_count,
            "unresolved": self.unresolved_count,
            "errors": self.error_count,
            "warnings": self.warning_count,
        }

    def to_dict(self) -> Dict[str, Any]:
        unresolved = []
        mismatches = []
        for func in self.functions:
            if func.status == "unresolved":
                reason = func.findings[0] if func.findings else None
                unresolved.append(
                    {
                        "name": func.name,
                        "site": func.interface.site.to_dict(),
                        "reason": reason.code if reason else "unknown",
                        "message": reason.message if reason else "",
                    }
                )
            elif func.status == "mismatch":
                mismatches.append(
                    {
                        "name": func.name,
                        "site": func.interface.site.to_dict(),
                        "codes": [
                            finding.code
                            for finding in func.findings
                            if finding.severity == "error"
                        ],
                    }
                )
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "inputs": self.inputs,
            "summary": self.summary(),
            "functions": [func.to_dict() for func in self.functions],
            "mismatches": mismatches,
            "unresolved": unresolved,
            "diagnostics": self.diagnostics,
        }


# ---------------------------------------------------------------------------
# Parsing caller-supplied text
# ---------------------------------------------------------------------------


def _prelude_lines(extra_prelude: str, macros: Mapping[str, Macro]) -> List[str]:
    lines = ["typedef %s %s;" % (ctype, name) for name, ctype in DEFAULT_TYPE_SHIMS.items()]
    if extra_prelude:
        lines.extend(extra_prelude.splitlines())

    # Object-like macros can also be type aliases (a common generated-header
    # pattern).  Only keep candidates that parse as a typedef under the shims
    # accumulated so far.
    candidates = []
    known_types = {
        line.split()[-1].rstrip(";") for line in lines if line.strip()
    }
    possible_types = known_types | set(macros)
    for macro in macros.values():
        if macro.function_like or not macro.value or macro.value.strip() == macro.name:
            continue
        if not re.fullmatch(r"[A-Za-z_]\w*", macro.name):
            continue
        if not _looks_like_type(macro.value, possible_types):
            continue
        candidates.append(macro)

    added: List[str] = []
    progress = True
    while progress and candidates:
        progress = False
        remaining = []
        for macro in candidates:
            trial = "typedef %s %s;" % (macro.value, macro.name)
            if _parses_as_typedef(trial, lines):
                lines.append(trial)
                added.append(trial)
                progress = True
            else:
                remaining.append(macro)
        candidates = remaining
    return lines


def _looks_like_type(value: str, known_types: Set[str]) -> bool:
    stripped = value.strip()
    if not stripped or stripped.startswith(("#", "'", '"')):
        return False
    if re.fullmatch(r"[+-]?\d+", stripped):
        return False
    if stripped in known_types:
        return True
    if re.fullmatch(r"[A-Za-z_]\w*", stripped):
        return stripped.endswith("_t") or stripped in _BUILTIN_WORDS
    if "*" in stripped or "[" in stripped:
        return True
    type_words = {
        "void",
        "char",
        "short",
        "int",
        "long",
        "float",
        "double",
        "signed",
        "unsigned",
        "_Bool",
        "struct",
        "union",
        "enum",
        "const",
        "volatile",
    }
    return bool(set(_IDENT_RE.findall(stripped)) & type_words)


def _parses_as_typedef(trial: str, prelude: Sequence[str]) -> bool:
    text = "".join(line + "\n" for line in prelude) + trial
    try:
        c_parser.CParser().parse(text, filename="<typedef-probe>")
        return True
    except Exception:
        return False


def _offset_error(
    exc: Exception, filename: str, offset: int, original_lines: Sequence[str]
) -> ReviewError:
    raw = str(exc)
    match = re.match(r"^(.*):(\d+):(\d+):\s*(.*)$", raw)
    line = column = None
    message = raw
    if match:
        line = max(1, int(match.group(2)) - offset)
        column = int(match.group(3))
        message = match.group(4)
    excerpt = ""
    if line is not None and 1 <= line <= len(original_lines):
        excerpt = original_lines[line - 1]
    return ReviewError(message, filename=filename, line=line, column=column, excerpt=excerpt)


def _site(
    filename: str,
    coord: Any,
    offset: int,
    original_lines: Sequence[str],
    span: Optional[str] = None,
) -> Site:
    if coord is None:
        return Site(file=filename, line=1, column=1)
    line = max(1, coord.line - offset)
    column = coord.column
    excerpt = original_lines[line - 1] if 1 <= line <= len(original_lines) else ""
    end_column = column + len(span) if span else None
    return Site(file=filename, line=line, column=column, excerpt=excerpt, end_column=end_column)


@dataclass
class ParsedUnit:
    filename: str
    text: str
    original_lines: List[str]
    typedefs: Dict[str, Any]
    macros: Dict[str, Macro]
    includes: List[Include]
    diagnostics: List[Dict[str, Any]]
    functions: Dict[str, FuncInfo]
    conflicts: Dict[str, List[FuncInfo]]
    prelude_lines: int


def _collect_typedefs(ext: Sequence[Any]) -> Dict[str, Any]:
    typedefs: Dict[str, Any] = {}
    for node in ext:
        if isinstance(node, c_ast.Typedef):
            typedefs[node.name] = node.type
    return typedefs


def _signature_of(func: FuncInfo) -> Tuple[Any, ...]:
    return (
        func.ret.canonical,
        func.variadic,
        tuple(param.type.canonical for param in func.params),
    )


def _extract_functions(
    ext: Sequence[Any],
    typedefs: Mapping[str, Any],
    filename: str,
    offset: int,
    original_lines: Sequence[str],
) -> Tuple[Dict[str, FuncInfo], Dict[str, List[FuncInfo]]]:
    model = TypeModel(typedefs)
    generator = c_generator.CGenerator()
    extracted: List[FuncInfo] = []

    for node in ext:
        decl = None
        source_kind = "declaration"
        if isinstance(node, c_ast.FuncDef):
            decl = node.decl
            source_kind = "definition"
        elif isinstance(node, c_ast.Decl) and isinstance(node.type, c_ast.FuncDecl):
            decl = node
        else:
            continue
        if decl.coord is not None and decl.coord.line <= offset:
            continue  # synthesized prelude
        if not isinstance(decl.type, c_ast.FuncDecl):
            continue

        func_decl = decl.type
        ret = model.spec(func_decl.type)
        params: List[ParamInfo] = []
        variadic = False
        if func_decl.args:
            raw_params = list(func_decl.args.params)
            # C spells a no-argument prototype as ``f(void)``.  Normalize it so
            # arity comparison sees zero parameters, not one void parameter.
            if (
                len(raw_params) == 1
                and not isinstance(raw_params[0], c_ast.EllipsisParam)
                and model.spec(raw_params[0].type).canonical == "void"
            ):
                raw_params = []
            for param in raw_params:
                if isinstance(param, c_ast.EllipsisParam):
                    variadic = True
                    continue
                index = len(params)
                raw = generator.visit(param)
                site = _site(filename, param.coord, offset, original_lines, span=raw)
                is_length = is_length_name(param.name)
                unit = None
                unit_source = None
                unit_token = None
                if 1 <= site.line <= len(original_lines):
                    annotated, _col, source = _unit_from_annotation(
                        original_lines[site.line - 1], site.column
                    )
                    if annotated:
                        unit = annotated
                        unit_source = source
                        unit_token = annotated
                if unit is None:
                    unit, token = _unit_from_name(param.name)
                    if unit:
                        unit_source = "name-token"
                        unit_token = token
                params.append(
                    ParamInfo(
                        index=index,
                        name=param.name,
                        type=model.spec(param.type),
                        declaration=raw,
                        site=site,
                        is_length=is_length,
                        unit=unit,
                        unit_source=unit_source,
                        unit_token=unit_token,
                    )
                )

        # Pair a length parameter with the adjacent buffer parameter, when the
        # shape is unambiguous.  This is a structural hint, never a guess about
        # the unit.
        for param in params:
            if not param.is_length:
                continue
            for neighbour in (param.index - 1, param.index + 1):
                if 0 <= neighbour < len(params) and params[neighbour].type.is_pointer:
                    param.length_for = neighbour
                    break

        signature = generator.visit(decl)
        extracted.append(
            FuncInfo(
                name=decl.name,
                ret=ret,
                params=params,
                variadic=variadic,
                site=_site(filename, decl.coord, offset, original_lines, span=decl.name),
                signature=signature,
                source_kind=source_kind,
            )
        )

    functions: Dict[str, FuncInfo] = {}
    conflicts: Dict[str, List[FuncInfo]] = {}
    for func in extracted:
        if func.name not in functions:
            functions[func.name] = func
            continue
        existing = functions[func.name]
        if _signature_of(existing) == _signature_of(func):
            if existing.source_kind != "definition" and func.source_kind == "definition":
                functions[func.name] = func
            continue
        conflicts.setdefault(func.name, [existing])
        conflicts[func.name].append(func)
    return functions, conflicts


def parse_c_unit(text: str, filename: str, extra_prelude: str = "") -> ParsedUnit:
    """Parse caller-provided C text without running cpp or a compiler."""

    pp = preprocess(text, filename)
    prelude = _prelude_lines(extra_prelude, pp.macros)
    prefix = "".join(line + "\n" for line in prelude)
    offset = len(prelude)
    combined = prefix + pp.text
    try:
        ast = c_parser.CParser().parse(combined, filename=filename)
    except Exception as exc:  # pycparser.ParseError and lexer errors
        raise _offset_error(exc, filename, offset, pp.original_lines) from exc

    typedefs = _collect_typedefs(ast.ext)
    functions, conflicts = _extract_functions(
        ast.ext, typedefs, filename, offset, pp.original_lines
    )
    return ParsedUnit(
        filename=filename,
        text=text,
        original_lines=pp.original_lines,
        typedefs=typedefs,
        macros=pp.macros,
        includes=pp.includes,
        diagnostics=pp.diagnostics,
        functions=functions,
        conflicts=conflicts,
        prelude_lines=offset,
    )


# ---------------------------------------------------------------------------
# Optional JSON target model
# ---------------------------------------------------------------------------


def _find_json_key(
    text: str, key: str, start_line: int = 1, prefer_value: bool = False
) -> Tuple[int, int]:
    lines = text.splitlines()
    key_pattern = re.compile(r'"' + re.escape(key) + r'"\s*:')
    value_pattern = re.compile(r'"name"\s*:\s*"' + re.escape(key) + r'"')
    bare_pattern = re.compile(r'"' + re.escape(key) + r'"')
    patterns = (
        (value_pattern, key_pattern, bare_pattern)
        if prefer_value
        else (key_pattern, value_pattern, bare_pattern)
    )
    for pattern in patterns:
        for index in range(max(0, start_line - 1), len(lines)):
            match = pattern.search(lines[index])
            if match:
                return index + 1, match.start() + 1
    return start_line, 1


def _line_at(text: str, line: int) -> str:
    lines = text.splitlines()
    return lines[line - 1] if 0 < line <= len(lines) else ""


def _model_type(fragment: str, prelude: Sequence[str]) -> TypeSpec:
    text = "".join(line + "\n" for line in prelude)
    text += "void __review_probe(" + fragment + ");\n"
    try:
        ast = c_parser.CParser().parse(text, filename="<model-type>")
        decl = ast.ext[-1]
        param = decl.type.args.params[0]
        return TypeModel(_collect_typedefs(ast.ext)).spec(param.type)
    except Exception:
        named = "named<%s>" % fragment.strip()
        return TypeSpec(canonical=named, pointer_depth=0, innermost=fragment.strip())


def _model_return_type(fragment: str, prelude: Sequence[str]) -> TypeSpec:
    text = "".join(line + "\n" for line in prelude)
    text += fragment + " __review_probe(void);\n"
    try:
        ast = c_parser.CParser().parse(text, filename="<model-return>")
        decl = ast.ext[-1]
        return TypeModel(_collect_typedefs(ast.ext)).spec(decl.type.type)
    except Exception:
        named = "named<%s>" % fragment.strip()
        return TypeSpec(canonical=named, pointer_depth=0, innermost=fragment.strip())


def load_model(
    model_text: str, model_name: str = "model.json"
) -> Tuple[Dict[str, FuncInfo], Dict[str, str], List[Dict[str, Any]]]:
    """Load an optional JSON target model.

    Accepted shape::

        {
          "aliases": {"API_ENC": "encrypt"},
          "functions": {
            "encrypt": {
              "return": "int",
              "variadic": false,
              "params": [
                {"name": "in", "type": "const uint8_t *"},
                {"name": "in_len", "type": "size_t", "length": true,
                 "unit": "bytes"}
              ]
            }
          }
        }

    ``functions`` may also be a list of objects carrying ``name``.
    """

    diagnostics: List[Dict[str, Any]] = []
    try:
        data = json.loads(model_text)
    except json.JSONDecodeError as exc:
        raise ReviewError(
            "invalid JSON target model: %s" % exc.msg,
            filename=model_name,
            line=exc.lineno,
            column=exc.colno,
            excerpt=_line_at(model_text, exc.lineno),
        ) from exc
    if not isinstance(data, dict):
        raise ReviewError("target model root must be a JSON object", filename=model_name)

    prelude = list(_prelude_lines("", {}))
    raw_functions = data.get("functions", data.get("definitions", {}))
    entries: List[Tuple[str, Mapping[str, Any]]] = []
    if isinstance(raw_functions, dict):
        for name, spec in raw_functions.items():
            if isinstance(spec, Mapping):
                entries.append((str(name), spec))
    elif isinstance(raw_functions, list):
        for spec in raw_functions:
            if isinstance(spec, Mapping) and spec.get("name"):
                entries.append((str(spec["name"]), spec))
    else:
        diagnostics.append(
            {
                "code": "model_schema",
                "severity": "error",
                "message": "model 'functions' must be an object or a list",
                "file": model_name,
                "line": 1,
            }
        )

    funcs: Dict[str, FuncInfo] = {}
    for name, spec in entries:
        func_line, func_col = _find_json_key(model_text, name)
        raw_params = spec.get("params") or spec.get("parameters") or []
        params: List[ParamInfo] = []
        model_names: Dict[str, int] = {}
        for index, raw_param in enumerate(raw_params):
            if not isinstance(raw_param, Mapping):
                continue
            pname = raw_param.get("name")
            ptype = str(raw_param.get("type", "void"))
            p_line, p_col = (
                _find_json_key(model_text, str(pname), func_line, prefer_value=True)
                if pname
                else (func_line, 1)
            )
            unit = normalize_unit(raw_param.get("unit"))
            length_flag = raw_param.get("length")
            is_length = bool(length_flag) if length_flag is not None else is_length_name(pname)
            unit_source = "model" if unit else None
            unit_token = str(raw_param.get("unit")) if unit else None
            params.append(
                ParamInfo(
                    index=index,
                    name=str(pname) if pname is not None else None,
                    type=_model_type(ptype, prelude),
                    declaration=ptype,
                    site=Site(
                        file=model_name,
                        line=p_line,
                        column=p_col,
                        excerpt=_line_at(model_text, p_line),
                    ),
                    is_length=is_length,
                    unit=unit,
                    unit_source=unit_source,
                    unit_token=unit_token,
                )
            )
            if pname:
                model_names[str(pname)] = index
        for param in params:
            raw_param = raw_params[param.index] if param.index < len(raw_params) else {}
            target_name = raw_param.get("length_for") if isinstance(raw_param, Mapping) else None
            if target_name in model_names:
                param.length_for = model_names[target_name]
            elif param.is_length:
                for neighbour in (param.index - 1, param.index + 1):
                    if 0 <= neighbour < len(params) and params[neighbour].type.is_pointer:
                        param.length_for = neighbour
                        break
        ret_text = str(spec.get("return", spec.get("return_type", "int")))
        variadic = bool(spec.get("variadic", False))
        funcs[name] = FuncInfo(
            name=name,
            ret=_model_return_type(ret_text, prelude),
            params=params,
            variadic=variadic,
            site=Site(
                file=model_name,
                line=func_line,
                column=func_col,
                excerpt=_line_at(model_text, func_line),
            ),
            signature="%s %s(%s)" % (ret_text, name, ", ".join(p.declaration for p in params)),
            source_kind="model",
        )

    aliases: Dict[str, str] = {}
    raw_aliases = data.get("aliases", {})
    if isinstance(raw_aliases, dict):
        for key, value in raw_aliases.items():
            if isinstance(value, str):
                aliases[str(key)] = value
    elif isinstance(raw_aliases, list):
        for item in raw_aliases:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                aliases[str(item[0])] = str(item[1])
    return funcs, aliases, diagnostics


# ---------------------------------------------------------------------------
# Alias graph and parameter alignment
# ---------------------------------------------------------------------------


_WRAPPER_IGNORED = {"__attribute__", "__declspec", "_Static_assert", "sizeof"}


def _alias_edges(
    macros: Mapping[str, Macro], model_aliases: Mapping[str, str]
) -> Dict[str, Set[str]]:
    graph: Dict[str, Set[str]] = {}

    def link(left: str, right: str) -> None:
        if not left or not right or left == right:
            return
        graph.setdefault(left, set()).add(right)
        graph.setdefault(right, set()).add(left)

    for macro in macros.values():
        value = macro.value.strip()
        if not macro.function_like:
            if re.fullmatch(r"[A-Za-z_]\w*", value):
                link(macro.name, value)
        else:
            match = re.match(r"([A-Za-z_]\w*)\s*\(", value)
            if match and match.group(1) not in _WRAPPER_IGNORED:
                link(macro.name, match.group(1))
    for left, right in model_aliases.items():
        link(left, right)
    return graph


def _alias_candidates(
    start: str, targets: Set[str], graph: Mapping[str, Set[str]], max_depth: int = 6
) -> Tuple[List[str], List[str]]:
    """Return ``(candidates, shortest_path)`` reachable from ``start``."""

    if start not in graph:
        return [], [start]
    queue: List[Tuple[str, List[str]]] = [(start, [start])]
    seen = {start}
    found: List[Tuple[str, List[str]]] = []
    while queue:
        node, path = queue.pop(0)
        if len(path) > max_depth:
            continue
        for neighbour in sorted(graph.get(node, ())):
            if neighbour in seen:
                continue
            seen.add(neighbour)
            next_path = path + [neighbour]
            if neighbour in targets:
                found.append((neighbour, next_path))
            queue.append((neighbour, next_path))
    found.sort(key=lambda item: (len(item[1]), item[0]))
    return [item[0] for item in found], (found[0][1] if found else [start])


def _normalized_symbol(name: str) -> str:
    return name.lstrip("_")


def _token_overlap(left: Optional[str], right: Optional[str]) -> Set[str]:
    return set(_name_tokens(left)) & set(_name_tokens(right))


def _param_score(left: ParamInfo, right: ParamInfo) -> float:
    score = 0.0
    if left.type.canonical == right.type.canonical:
        score += 100.0
    elif (
        left.type.innermost == right.type.innermost
        and left.type.pointer_depth == right.type.pointer_depth
    ):
        score += 60.0
    elif left.type.innermost == right.type.innermost:
        score += 35.0
    elif left.type.pointer_depth == right.type.pointer_depth:
        score += 15.0
    else:
        score -= 40.0

    if left.name and right.name:
        if _normalized_symbol(left.name) == _normalized_symbol(right.name):
            score += 80.0
        else:
            score += 12.0 * len(_token_overlap(left.name, right.name))
    if left.is_length and right.is_length:
        score += 25.0
    elif left.is_length != right.is_length:
        score -= 20.0
    if left.unit and right.unit:
        score += 18.0 if left.unit == right.unit else -12.0
    # Stable tie-break: keep the original order when semantics are equal.
    score -= abs(left.index - right.index) * 0.05
    return score


def _best_assignment(
    left: Sequence[ParamInfo], right: Sequence[ParamInfo]
) -> List[Tuple[int, int]]:
    """Maximum-weight one-to-one assignment for small parameter lists."""

    if not left or not right:
        return []
    if len(left) <= 10 and len(right) <= 10:
        memo: Dict[Tuple[int, int], Tuple[float, Tuple[Tuple[int, int], ...]]] = {}

        def solve(
            i: int, used: int
        ) -> Tuple[float, Tuple[Tuple[int, int], ...]]:
            key = (i, used)
            if key in memo:
                return memo[key]
            if i == len(left):
                return 0.0, ()
            best: Tuple[float, Tuple[Tuple[int, int], ...]] = solve(i + 1, used)
            for j in range(len(right)):
                if used & (1 << j):
                    continue
                rest_score, rest_pairs = solve(i + 1, used | (1 << j))
                candidate = _param_score(left[i], right[j]) + rest_score
                if candidate > best[0] + 1e-9:
                    best = (candidate, ((i, j),) + rest_pairs)
            memo[key] = best
            return best

        _, pairs = solve(0, 0)
        return sorted(pairs)

    edges = []
    for i, lhs in enumerate(left):
        for j, rhs in enumerate(right):
            edges.append((_param_score(lhs, rhs), i, j))
    edges.sort(reverse=True)
    used_left: Set[int] = set()
    used_right: Set[int] = set()
    assignment: List[Tuple[int, int]] = []
    for _score, i, j in edges:
        if i in used_left or j in used_right:
            continue
        used_left.add(i)
        used_right.add(j)
        assignment.append((i, j))
        if len(assignment) == min(len(left), len(right)):
            break
    return sorted(assignment)


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------


def _kind_of_difference(left: TypeSpec, right: TypeSpec) -> str:
    if left.pointer_depth != right.pointer_depth:
        return "pointer_depth"
    qualifiers = {"const", "volatile", "restrict"}

    def unqualified(value: str) -> str:
        return " ".join(word for word in value.split() if word not in qualifiers)

    if unqualified(left.innermost) != unqualified(right.innermost):
        return "base_type"
    return "qualifier"


def _evidence_pair(
    iface_site: Site,
    def_site: Optional[Site],
    iface_detail: str = "",
    def_detail: str = "",
) -> List[Evidence]:
    evidence = [Evidence(role="interface", site=iface_site, detail=iface_detail)]
    if def_site is not None:
        evidence.append(Evidence(role="definition", site=def_site, detail=def_detail))
    return evidence


def _alignment_rows(
    iface: FuncInfo, definition: FuncInfo, mapping: Sequence[Tuple[int, int]]
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for i, iface_param in enumerate(iface.params):
        j = next((b for a, b in mapping if a == i), None)
        target = definition.params[j] if j is not None else None
        rows.append(
            {
                "interface_index": i,
                "interface_name": iface_param.name,
                "interface_type": iface_param.type.canonical,
                "interface_unit": iface_param.unit,
                "definition_index": j,
                "definition_name": target.name if target else None,
                "definition_type": target.type.canonical if target else None,
                "definition_unit": target.unit if target else None,
                "interface_site": iface_param.site.to_dict(),
                "definition_site": target.site.to_dict() if target else None,
            }
        )
    return rows


def _compare_functions(
    iface: FuncInfo,
    definition: FuncInfo,
    match_kind: str,
    alias_path: Sequence[str],
) -> FunctionReport:
    findings: List[Finding] = []
    if iface.ret.canonical != definition.ret.canonical:
        ret_kind = _kind_of_difference(iface.ret, definition.ret)
        ret_severity = "error" if ret_kind != "qualifier" else "warning"
        findings.append(
            Finding(
                code=(
                    "return_type_mismatch"
                    if ret_severity == "error"
                    else "return_qualifier_mismatch"
                ),
                severity=ret_severity,
                message="return type %s does not match %s"
                % (iface.ret.canonical, definition.ret.canonical),
                details={
                    "kind": ret_kind,
                    "interface": iface.ret.canonical,
                    "definition": definition.ret.canonical,
                },
                evidence=_evidence_pair(
                    iface.site,
                    definition.site,
                    "interface return type: %s" % iface.ret.canonical,
                    "definition return type: %s" % definition.ret.canonical,
                ),
            )
        )

    if iface.variadic != definition.variadic:
        findings.append(
            Finding(
                code="variadic_mismatch",
                severity="error",
                message="variadic marker differs (%s vs %s)"
                % (iface.variadic, definition.variadic),
                evidence=_evidence_pair(iface.site, definition.site),
            )
        )

    if len(iface.params) != len(definition.params):
        findings.append(
            Finding(
                code="arity_mismatch",
                severity="error",
                message="parameter count differs: interface has %d, definition has %d"
                % (len(iface.params), len(definition.params)),
                details={
                    "interface_count": len(iface.params),
                    "definition_count": len(definition.params),
                },
                evidence=_evidence_pair(iface.site, definition.site),
            )
        )

    # Positional comparison is what the ABI actually uses.
    for position in range(min(len(iface.params), len(definition.params))):
        left = iface.params[position]
        right = definition.params[position]
        if left.type.canonical != right.type.canonical:
            kind = _kind_of_difference(left.type, right.type)
            severity = "error" if kind != "qualifier" else "warning"
            findings.append(
                Finding(
                    code="signature_mismatch" if severity == "error" else "qualifier_mismatch",
                    severity=severity,
                    message="parameter %d (%s) has type %s, definition expects %s"
                    % (
                        position,
                        left.name or "<unnamed>",
                        left.type.canonical,
                        right.type.canonical,
                    ),
                    details={
                        "kind": kind,
                        "position": position,
                        "interface_type": left.type.canonical,
                        "definition_type": right.type.canonical,
                        "interface_name": left.name,
                        "definition_name": right.name,
                    },
                    evidence=_evidence_pair(
                        left.site,
                        right.site,
                        "interface: %s" % left.declaration,
                        "definition: %s" % right.declaration,
                    ),
                )
            )

    # Semantic alignment detects reordering even when the positional types are
    # identical (for example two size_t parameters swapped).
    mapping = _best_assignment(iface.params, definition.params)
    reordered = [(i, j) for i, j in mapping if i != j]
    if reordered:
        moves = []
        for i, j in reordered:
            moves.append(
                {
                    "interface_index": i,
                    "interface_name": iface.params[i].name,
                    "definition_index": j,
                    "definition_name": (
                        definition.params[j].name
                        if j < len(definition.params)
                        else None
                    ),
                }
            )
        evidence: List[Evidence] = []
        for i, j in reordered:
            evidence.append(
                Evidence(
                    role="interface",
                    site=iface.params[i].site,
                    detail="interface parameter %d %s" % (i, iface.params[i].declaration),
                )
            )
            if j < len(definition.params):
                evidence.append(
                    Evidence(
                        role="definition",
                        site=definition.params[j].site,
                        detail="definition parameter %d %s" % (j, definition.params[j].declaration),
                    )
                )
        findings.append(
            Finding(
                code="parameter_reordered",
                severity="error",
                message="semantic parameter order differs from the target (positions %s)"
                % ", ".join("%d->%d" % item for item in reordered),
                details={"moves": moves},
                evidence=evidence,
            )
        )

    # Compare length semantics on the semantic pairs, where names make the
    # intended correspondence clear even if positions were shuffled.
    matched_iface: Set[int] = set()
    for i, j in mapping:
        if i >= len(iface.params) or j >= len(definition.params):
            continue
        left = iface.params[i]
        right = definition.params[j]
        matched_iface.add(i)
        if left.is_length != right.is_length:
            findings.append(
                Finding(
                    code="length_parameter_mismatch",
                    severity="warning",
                    message="parameter %s is length-like in only one declaration"
                    % (left.name or right.name or "<unnamed>"),
                    details={
                        "interface_is_length": left.is_length,
                        "definition_is_length": right.is_length,
                    },
                    evidence=_evidence_pair(
                        left.site,
                        right.site,
                        "interface: %s" % left.declaration,
                        "definition: %s" % right.declaration,
                    ),
                )
            )
        if not (left.is_length or right.is_length or left.unit or right.unit):
            continue
        if left.unit and right.unit and left.unit != right.unit:
            findings.append(
                Finding(
                    code="length_unit_mismatch",
                    severity="warning",
                    message="length %s is measured in %s in the interface but %s in the target"
                    % (
                        left.name or right.name or "<unnamed>",
                        left.unit,
                        right.unit,
                    ),
                    details={
                        "interface_unit": left.unit,
                        "definition_unit": right.unit,
                        "interface_unit_source": left.unit_source,
                        "definition_unit_source": right.unit_source,
                        "interface_unit_token": left.unit_token,
                        "definition_unit_token": right.unit_token,
                    },
                    evidence=_evidence_pair(
                        left.site,
                        right.site,
                        "interface unit=%s (%s); %s"
                        % (left.unit, left.unit_source, left.declaration),
                        "definition unit=%s (%s); %s"
                        % (right.unit, right.unit_source, right.declaration),
                    ),
                )
            )
        elif bool(left.unit) != bool(right.unit):
            known = left if left.unit else right
            unknown = right if left.unit else left
            findings.append(
                Finding(
                    code="length_unit_unverified",
                    severity="info",
                    message="unit for length %s is %s on one side and not inferable on the other"
                    % (known.name or unknown.name or "<unnamed>", known.unit),
                    details={
                        "known_unit": known.unit,
                        "known_unit_source": known.unit_source,
                        "unknown_side": "definition" if left.unit else "interface",
                    },
                    evidence=_evidence_pair(
                        left.site,
                        right.site,
                        "interface unit=%s (%s); %s"
                        % (left.unit, left.unit_source, left.declaration),
                        "definition unit=%s (%s); %s"
                        % (right.unit, right.unit_source, right.declaration),
                    ),
                )
            )

    for i, param in enumerate(iface.params):
        if param.is_length and i not in matched_iface:
            findings.append(
                Finding(
                    code="length_parameter_unmatched",
                    severity="warning",
                    message="interface length parameter %s has no counterpart in the target"
                    % (param.name or "<unnamed>"),
                    details={"interface_index": i},
                    evidence=[
                        Evidence(
                            role="interface",
                            site=param.site,
                            detail="interface: %s" % param.declaration,
                        )
                    ],
                )
            )

    # Declaration names are useful evidence but not an ABI defect.
    notes = []
    for i, j in mapping:
        if i < len(iface.params) and j < len(definition.params):
            left, right = iface.params[i], definition.params[j]
            if left.name and right.name and left.name != right.name:
                notes.append(
                    {
                        "code": "parameter_name_changed",
                        "interface_index": i,
                        "interface_name": left.name,
                        "definition_index": j,
                        "definition_name": right.name,
                    }
                )

    has_error = any(finding.severity == "error" for finding in findings)
    status = "mismatch" if has_error else "match"
    return FunctionReport(
        name=iface.name,
        status=status,
        interface=iface,
        definition=definition,
        match_kind=match_kind,
        alias_path=list(alias_path),
        findings=findings,
        alignment=_alignment_rows(iface, definition, mapping),
        notes=notes,
    )


def _unresolved_report(
    iface: FuncInfo, code: str, message: str, evidence: Sequence[Evidence]
) -> FunctionReport:
    return FunctionReport(
        name=iface.name,
        status="unresolved",
        interface=iface,
        definition=None,
        match_kind=None,
        findings=[
            Finding(
                code=code,
                severity="warning",
                message=message,
                evidence=list(evidence),
            )
        ],
    )


def _conflict_report(funcs: Sequence[FuncInfo]) -> FunctionReport:
    first = funcs[0]
    evidence = [
        Evidence(
            role=func.source_kind,
            site=func.site,
            detail="%s: %s" % (func.source_kind, func.signature),
        )
        for func in funcs
    ]
    return FunctionReport(
        name=first.name,
        status="unresolved",
        interface=first,
        definition=None,
        match_kind=None,
        findings=[
            Finding(
                code="conflicting_declarations",
                severity="error",
                message="multiple incompatible declarations for %s" % first.name,
                evidence=evidence,
            )
        ],
    )


# ---------------------------------------------------------------------------
# Public review entry points
# ---------------------------------------------------------------------------


def _normalize_definition_sources(definition_texts: Any) -> List[Tuple[str, str]]:
    if definition_texts is None:
        return []
    if isinstance(definition_texts, str):
        return [("definitions.h", definition_texts)]
    if isinstance(definition_texts, dict):
        return [(str(name), str(text)) for name, text in definition_texts.items()]
    if (
        isinstance(definition_texts, tuple)
        and len(definition_texts) == 2
        and all(isinstance(item, str) for item in definition_texts)
    ):
        return [(definition_texts[0], definition_texts[1])]
    return [(str(name), str(text)) for name, text in definition_texts]


def review_sources(
    interface_text: str,
    definition_texts: Optional[Sequence[Tuple[str, str]]] = None,
    *,
    interface_name: str = "interface.h",
    model_text: Optional[str] = None,
    model_name: str = "model.json",
    prelude: str = "",
) -> ReviewReport:
    """Review ``interface_text`` against caller-supplied definitions/model.

    ``definition_texts`` is a sequence of ``(filename, text)`` pairs.  The
    optional ``model_text`` is the JSON target model described in
    :func:`load_model`.  No file system access, compilation or execution
    happens here.
    """

    definition_texts = _normalize_definition_sources(definition_texts)

    if not definition_texts and model_text is None:
        raise ValueError("at least one definition text or a target model is required")

    interface = parse_c_unit(interface_text, interface_name, extra_prelude=prelude)
    diagnostics: List[Dict[str, Any]] = list(interface.diagnostics)

    target_funcs: Dict[str, FuncInfo] = {}
    target_conflicts: Dict[str, List[FuncInfo]] = {}
    target_alias_map: Dict[str, str] = {}
    target_macros: Dict[str, Macro] = {}
    definition_names: List[str] = []

    for filename, text in definition_texts or []:
        unit = parse_c_unit(text, filename, extra_prelude=prelude)
        definition_names.append(filename)
        diagnostics.extend(unit.diagnostics)
        target_macros.update(unit.macros)
        for name, func in unit.functions.items():
            if name in target_funcs and _signature_of(target_funcs[name]) != _signature_of(func):
                target_conflicts.setdefault(name, [target_funcs[name]]).append(func)
            elif name not in target_funcs:
                target_funcs[name] = func
            elif (
                target_funcs[name].source_kind != "definition"
                and func.source_kind == "definition"
            ):
                target_funcs[name] = func
        for name, funcs in unit.conflicts.items():
            target_conflicts.setdefault(name, []).extend(funcs)

    if model_text is not None:
        model_funcs, model_aliases, model_diagnostics = load_model(model_text, model_name)
        definition_names.append(model_name)
        diagnostics.extend(model_diagnostics)
        target_alias_map.update(model_aliases)
        for name, func in model_funcs.items():
            # The explicit model is authoritative for the functions it lists.
            target_funcs[name] = func
            target_conflicts.pop(name, None)

    alias_graph = _alias_edges(target_macros, target_alias_map)
    # Interface-local macros can also rename symbols.
    interface_alias_graph = _alias_edges(interface.macros, {})
    for left, neighbours in interface_alias_graph.items():
        alias_graph.setdefault(left, set()).update(neighbours)

    reports: List[FunctionReport] = []
    for name, funcs in interface.conflicts.items():
        reports.append(_conflict_report(funcs))

    available = {name for name in target_funcs if name not in target_conflicts}
    matched_targets: Set[str] = set()
    pending: List[FuncInfo] = []
    for name, iface in interface.functions.items():
        if name in interface.conflicts:
            continue
        if name in available:
            matched_targets.add(name)
            reports.append(_compare_functions(iface, target_funcs[name], "exact", [name, name]))
        elif name in target_conflicts:
            reports.append(_conflict_report(target_conflicts[name]))
        else:
            pending.append(iface)

    # Alias pass.
    still_pending: List[FuncInfo] = []
    for iface in pending:
        candidates, path = _alias_candidates(iface.name, available - matched_targets, alias_graph)
        if len(candidates) == 1:
            target_name = candidates[0]
            matched_targets.add(target_name)
            reports.append(
                _compare_functions(
                    iface, target_funcs[target_name], "alias", path
                )
            )
        elif len(candidates) > 1:
            evidence = [
                Evidence(
                    role="interface",
                    site=iface.site,
                    detail="interface declaration: %s" % iface.signature,
                )
            ]
            for candidate in candidates:
                evidence.append(
                    Evidence(
                        role="definition",
                        site=target_funcs[candidate].site,
                        detail="alias candidate %s: %s"
                        % (candidate, target_funcs[candidate].signature),
                    )
                )
            reports.append(
                _unresolved_report(
                    iface,
                    "ambiguous_alias",
                    "symbol %s resolves to multiple targets: %s"
                    % (iface.name, ", ".join(candidates)),
                    evidence,
                )
            )
        else:
            still_pending.append(iface)

    # Conservative name-normalization pass (leading underscores only).
    final_pending: List[FuncInfo] = []
    for iface in still_pending:
        normalized = _normalized_symbol(iface.name)
        matches = [
            name
            for name in available - matched_targets
            if _normalized_symbol(name) == normalized
        ]
        if len(matches) == 1:
            matched_targets.add(matches[0])
            reports.append(
                _compare_functions(
                    iface,
                    target_funcs[matches[0]],
                    "normalized-name",
                    [iface.name, matches[0]],
                )
            )
        else:
            final_pending.append(iface)

    for iface in final_pending:
        reports.append(
            _unresolved_report(
                iface,
                "missing_definition",
                "no target definition found for %s; left unresolved" % iface.name,
                [
                    Evidence(
                        role="interface",
                        site=iface.site,
                        detail="interface declaration: %s" % iface.signature,
                    )
                ],
            )
        )

    # Keep the report in interface declaration order for stable output.
    order = {name: index for index, name in enumerate(interface.functions)}
    reports.sort(key=lambda report: order.get(report.name, len(order)))

    for name, func in target_funcs.items():
        if name not in matched_targets:
            diagnostics.append(
                {
                    "code": "unmatched_definition",
                    "severity": "info",
                    "message": "target declares %s but the interface does not" % name,
                    "file": func.site.file,
                    "line": func.site.line,
                }
            )

    inputs = {
        "interface": interface_name,
        "definitions": definition_names,
        "model": model_name if model_text is not None else None,
        "includes_recorded": [
            {"file": include.target, "line": include.line} for include in interface.includes
        ],
    }
    return ReviewReport(functions=reports, diagnostics=diagnostics, inputs=inputs)


def _read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def review_files(
    interface_path: str,
    definition_paths: Sequence[str] = (),
    *,
    model_path: Optional[str] = None,
    prelude_path: Optional[str] = None,
) -> ReviewReport:
    """Review files on disk.  The files are only read and parsed."""

    prelude = _read_text(prelude_path) if prelude_path else ""
    definitions = [(path, _read_text(path)) for path in definition_paths]
    model_text = _read_text(model_path) if model_path else None
    return review_sources(
        _read_text(interface_path),
        definitions,
        interface_name=interface_path,
        model_text=model_text,
        model_name=model_path or "model.json",
        prelude=prelude,
    )


# ---------------------------------------------------------------------------
# Rendering and CLI
# ---------------------------------------------------------------------------


def _format_site(site: Optional[Site]) -> str:
    if site is None:
        return "<none>"
    return "%s:%d:%d" % (site.file, site.line, site.column)


def render_text(report: ReviewReport) -> str:
    """Render a human-readable review, including source testimony."""

    summary = report.summary()
    lines = [
        "Interface review: %s" % report.inputs.get("interface"),
        "Targets: %s"
        % (", ".join(report.inputs.get("definitions") or []) or "<none>"),
        "Verdict: %s (%d matched, %d mismatched, %d unresolved, %d warning%s)"
        % (
            summary["verdict"].upper(),
            summary["matched"],
            summary["mismatched"],
            summary["unresolved"],
            summary["warnings"],
            "" if summary["warnings"] == 1 else "s",
        ),
    ]

    for func in report.functions:
        marker = {"match": "OK", "mismatch": "FAIL", "unresolved": "UNRESOLVED"}.get(
            func.status, func.status.upper()
        )
        target = _format_site(func.definition.site) if func.definition else "<missing>"
        lines.append("")
        lines.append(
            "[%s] %s  (%s -> %s)"
            % (marker, func.name, _format_site(func.interface.site), target)
        )
        if func.match_kind and func.match_kind != "exact":
            lines.append("  matched via %s: %s" % (func.match_kind, " -> ".join(func.alias_path)))
        for finding in func.findings:
            lines.append("  - [%s] %s: %s" % (finding.severity, finding.code, finding.message))
            for evidence in finding.evidence:
                excerpt = evidence.site.excerpt.strip()
                lines.append(
                    "      %s %s  %s"
                    % (evidence.role, _format_site(evidence.site), excerpt)
                )
                if evidence.detail:
                    lines.append("        %s" % evidence.detail)

    interesting = [
        diag
        for diag in report.diagnostics
        if diag.get("severity") in ("warning", "error")
    ]
    if interesting:
        lines.append("")
        lines.append("Diagnostics:")
        for diag in interesting:
            location = ""
            if diag.get("file"):
                location = " %s:%s" % (diag.get("file"), diag.get("line", "?"))
            lines.append(
                "  - [%s] %s:%s%s"
                % (diag.get("severity"), diag.get("code"), location, " " + diag.get("message", ""))
            )
    return "\n".join(lines) + "\n"


def render_json(report: ReviewReport, indent: int = 2) -> str:
    """Render the machine-readable report, including all evidence sites."""

    return json.dumps(report.to_dict(), indent=indent, sort_keys=False) + "\n"


# Short aliases for callers that prefer a verb-style API.
review = review_sources


def _exit_code(report: ReviewReport, fail_on: str) -> int:
    if fail_on == "never":
        return 0
    if fail_on == "warning" and (report.error_count or report.warning_count):
        return 1
    if fail_on == "error" and report.error_count:
        return 1
    if fail_on == "unresolved":
        if report.error_count:
            return 1
        if report.unresolved_count:
            return 2
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m pycparser.interface_review",
        description=(
            "Statically compare generated C interface length parameters with "
            "caller-supplied definitions.  Never compiles or executes input."
        ),
    )
    parser.add_argument("--interface", required=True, help="generated interface header")
    parser.add_argument(
        "--definitions",
        nargs="*",
        default=[],
        metavar="HEADER",
        help="caller-supplied reference header(s); includes are not followed",
    )
    parser.add_argument("--model", help="optional JSON target model")
    parser.add_argument("--prelude", help="optional text file of extra typedef shims")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", help="write the report to this file")
    parser.add_argument(
        "--fail-on",
        choices=("never", "error", "warning", "unresolved"),
        default="unresolved",
        help="exit non-zero on the selected condition (default: unresolved)",
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + TOOL_VERSION)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if not args.definitions and not args.model:
        parser.error("provide at least one --definitions header or --model file")

    try:
        report = review_files(
            args.interface,
            args.definitions,
            model_path=args.model,
            prelude_path=args.prelude,
        )
        rendered = (
            render_json(report)
            if args.format == "json"
            else render_text(report)
        )
        if args.output:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(rendered)
        else:
            sys.stdout.write(rendered)
        return _exit_code(report, args.fail_on)
    except ReviewError as exc:
        payload = {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "summary": {"verdict": "error", "errors": 1},
            "diagnostics": [exc.to_dict()],
        }
        if args.format == "json":
            sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        else:
            sys.stderr.write("error: %s\n" % exc.message)
            if exc.filename:
                sys.stderr.write("  at %s:%s:%s\n" % (exc.filename, exc.line, exc.column))
        return 4
    except OSError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
