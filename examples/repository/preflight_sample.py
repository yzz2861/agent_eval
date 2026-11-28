#!/usr/bin/env python3
# Copyright 2024 python-tuf contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Small responsibility preflight sample with deliberately shared signers.

The release has two regional signer groups. They share the release-wide
``targets`` key and one regional key, so the checklist must show that some
regional approvals are only possible with shared signers.
"""

from __future__ import annotations

from securesystemslib.signer import CryptoSigner

from tuf.api.metadata import (
    DelegatedRole,
    Delegations,
    Role,
    Root,
    TargetFile,
    Targets,
)
from tuf.repository.preflight import build_responsibility_checklist


def generate(name: str) -> CryptoSigner:
    """Generate a signer and print a readable label for the sample."""
    signer = CryptoSigner.generate_ecdsa()
    print(f"{name}: {signer.public_key.keyid}")
    return signer


def main() -> None:
    """Build the sample repository state and print its checklist."""
    release = generate("release (shared)")
    shared = generate("regional shared")
    us_1 = generate("us-1")
    us_2 = generate("us-2")
    eu_1 = generate("eu-1")

    root = Root(
        keys={
            signer.public_key.keyid: signer.public_key
            for signer in (release, shared, us_1, us_2, eu_1)
        },
        roles={
            "root": Role([release.public_key.keyid], 1),
            "targets": Role([release.public_key.keyid], 1),
            "snapshot": Role([release.public_key.keyid], 1),
            "timestamp": Role([release.public_key.keyid], 1),
        },
    )

    targets = Targets(
        delegations=Delegations(
            {
                signer.public_key.keyid: signer.public_key
                for signer in (shared, us_1, us_2, eu_1)
            },
            {
                "targets-us": DelegatedRole(
                    "targets-us",
                    [
                        shared.public_key.keyid,
                        us_1.public_key.keyid,
                        us_2.public_key.keyid,
                    ],
                    2,
                    False,
                    ["us/*"],
                ),
                "targets-eu": DelegatedRole(
                    "targets-eu",
                    [shared.public_key.keyid, eu_1.public_key.keyid],
                    2,
                    False,
                    ["eu/*"],
                ),
            },
        )
    )
    targets_us = Targets(
        targets={"us/app.txt": TargetFile.from_data("us/app.txt", b"us")}
    )
    targets_eu = Targets(
        targets={"eu/app.txt": TargetFile.from_data("eu/app.txt", b"eu")}
    )

    teams = {
        "us": {
            release.public_key.keyid,
            shared.public_key.keyid,
            us_1.public_key.keyid,
            us_2.public_key.keyid,
        },
        "eu": {
            release.public_key.keyid,
            shared.public_key.keyid,
            eu_1.public_key.keyid,
        },
    }

    checklist = build_responsibility_checklist(
        root,
        {
            "targets": targets,
            "targets-us": targets_us,
            "targets-eu": targets_eu,
        },
        teams,
    )
    print()
    print(checklist.format_text())


if __name__ == "__main__":
    main()
