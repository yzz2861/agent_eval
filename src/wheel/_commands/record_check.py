from __future__ import annotations

import json
from dataclasses import asdict
from zipfile import ZipFile

from ..record_inspect import inspect_record


def record_check(
    wheel_path: str,
    output_format: str = "text",
    verify_members: list[str] | None = None,
) -> int:
    """Print a read-only RECORD diagnostic report and optional row checks."""
    report = inspect_record(wheel_path)
    requested_members = verify_members or []
    verifications = []

    if requested_members:
        with ZipFile(wheel_path, mode="r") as archive:
            for requested in requested_members:
                key: int | str = int(requested) if requested.isdigit() else requested
                row = report.get_row(key)
                verification = report.verify_row(archive, row)
                verifications.append(verification)

    if output_format == "json":
        payload = report.to_dict()
        payload["verifications"] = [asdict(result) for result in verifications]
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(report.render_text())
        if verifications:
            print("")
            print("Selected member verification:")
            for result in verifications:
                status = "PASS" if result.verified else "FAIL"
                print(f"  {status} {result.path}: {result.message}")
                print(f"    bytes read: {result.bytes_read}")

    exit_code = 0 if report.ok else 1
    if any(not result.verified for result in verifications):
        exit_code = 1

    return exit_code
