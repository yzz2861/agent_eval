"""Compatibility module for the receiver-side range assembly API.

The canonical implementation lives in :mod:`webob.range_assembly`; this
module re-exports it so ``from webob.range_assembler import RangeAssembler``
keeps working for callers that use the assembler-style module name.
"""

from webob.range_assembly import *  # noqa: F401,F403
from webob.range_assembly import (
    AssemblyError,
    AssemblyIncomplete,
    AssemblyIssue,
    AssemblyReport,
    Fragment,
    FragmentParseError,
    LengthMismatch,
    MissingRange,
    OverlapConflict,
    RangeAssembler,
    Span,
    VersionAssembly,
    VersionMismatch,
    assemble_206,
    assemble_body,
    assemble_fragments,
    assemble_responses,
    build_complete_body,
    judge_assembly,
)

__all__ = [
    "AssemblyError",
    "AssemblyIncomplete",
    "AssemblyIssue",
    "AssemblyReport",
    "Fragment",
    "FragmentParseError",
    "LengthMismatch",
    "MissingRange",
    "OverlapConflict",
    "RangeAssembler",
    "Span",
    "VersionAssembly",
    "VersionMismatch",
    "assemble_206",
    "assemble_body",
    "assemble_fragments",
    "assemble_responses",
    "build_complete_body",
    "judge_assembly",
]
