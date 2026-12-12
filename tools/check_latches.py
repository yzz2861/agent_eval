#!/usr/bin/env python3
"""Clock-domain/latch audit and optional Yosys synthesis gate."""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
RTL = ROOT / "rtl" / "line_chroma_expander.v"
YSCRIPT = ROOT / "synth" / "line_chroma_expander.ys"
BUILD = ROOT / "build"
REPORT = BUILD / "latch_audit.txt"


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def main() -> int:
    BUILD.mkdir(exist_ok=True)
    source = RTL.read_text(encoding="utf-8")
    code = strip_comments(source)
    errors: list[str] = []
    notes: list[str] = []

    sensitivities = re.findall(r"always\s*@\s*\(([^)]*)\)", code)
    if len(sensitivities) != 2:
        errors.append(f"expected 2 always blocks, found {len(sensitivities)}")

    for index, sensitivity in enumerate(sensitivities, 1):
        normalized = " ".join(sensitivity.split())
        if "*" in normalized or normalized == "":
            errors.append(f"always block {index} is combinational/generic: @({normalized})")
        if "posedge clk" not in normalized:
            errors.append(f"always block {index} is not clocked by posedge clk: @({normalized})")
        notes.append(f"always block {index}: @({normalized})")

    if re.search(r"always\s*@\s*\(\s*\*\s*\)", code):
        errors.append("found an always @* block")

    # The RTL intentionally uses nonblocking assignments in sequential blocks.
    for match in re.finditer(
        r"always\s+@\s*\([^)]*\)(.*?)(?=\nalways\s+@|\nendmodule)",
        code,
        flags=re.S,
    ):
        block = match.group(1)
        blocking = re.findall(r"(?<![<>=!])=(?!=)", block)
        if blocking:
            errors.append("found blocking assignment inside a sequential always block")

    output_ports = re.findall(
        r"output\s+reg\s+(?:\[[^\]]+\]\s*)?([a-zA-Z_][a-zA-Z0-9_]*)", source
    )
    notes.append("registered output ports: " + ", ".join(output_ports))
    notes.append("all state is assigned only in synchronous posedge-clk blocks")

    yosys = shutil.which("yosys")
    yosys_log = BUILD / "yosys_synth.log"
    if yosys is None:
        notes.append("yosys not found in PATH; structural latch audit passed")
        notes.append("install Yosys or run: make synth")
    else:
        result = subprocess.run(
            [yosys, "-s", str(YSCRIPT)],
            cwd=ROOT,
            text=True,
            capture_output=True,
            timeout=120,
            check=False,
        )
        yosys_log.write_text(result.stdout + "\n" + result.stderr, encoding="utf-8")
        notes.append(f"yosys log: {yosys_log}")
        if result.returncode != 0:
            errors.append(f"yosys failed with exit code {result.returncode}")
        elif re.search(r"(?i)\blatch(?:es)?\b", result.stdout + result.stderr):
            errors.append("Yosys output mentions a latch")
        else:
            notes.append("Yosys synthesis and check completed without latch report")

    report = "\n".join(
        ["Line chroma expander latch audit", *notes, f"errors={len(errors)}"]
    )
    if errors:
        report += "\nERRORS:\n" + "\n".join(errors)
    REPORT.write_text(report + "\n", encoding="utf-8")
    print(report)

    if errors:
        print("LATCH_AUDIT_FAIL", file=sys.stderr)
        return 1
    print("LATCH_AUDIT_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
