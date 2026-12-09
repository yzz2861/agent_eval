from __future__ import annotations

import json
from pathlib import Path

from .util import run_command


def test_record_check_command_on_shipped_wheel() -> None:
    wheel_path = (
        Path(__file__).parents[1] / "testdata" / "test-1.0-py2.py3-none-any.whl"
    )

    text_output = run_command("record-check", str(wheel_path))
    assert "Wheel RECORD read-only inspection" in text_output
    assert "structure: PEP 427 RECORD CSV" in text_output
    assert "result: OK" in text_output

    json_output = run_command("record-check", str(wheel_path), "--format", "json")
    payload = json.loads(json_output)
    assert payload["ok"] is True
    assert payload["record_path"] == "test-1.0.dist-info/RECORD"


def test_record_check_alias_is_available() -> None:
    wheel_path = (
        Path(__file__).parents[1] / "testdata" / "test-1.0-py2.py3-none-any.whl"
    )

    output = run_command("inspect-record", str(wheel_path), "--verify", "0")
    assert "Selected member verification:" in output
    assert "PASS hello.pyd: Verified 'hello.pyd' against RECORD" in output
    assert "bytes read: 6656" in output
