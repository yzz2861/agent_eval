#!/usr/bin/env python
"""Demonstrate section-preserving pcapng merge and verification.

Two captures are built with different section endianness and the same
interface name (``eth0``).  The second capture also has an ``eth1`` packet,
and the first has one packet referencing an interface that does not exist.
The merged output keeps both sections, remaps nothing implicitly, quarantines
the dangling packet, and lets every written packet report its source.
"""

import json
import os
import tempfile

import pcapng.blocks as blocks
from pcapng import FileScanner, merge_pcapng, verify_pcapng
from pcapng.merge import capture_source, packet_direction
from pcapng.structs import EPBFlags


def build_capture(path, endianness, interfaces, packets, dangling_packet=None):
    section = blocks.SectionHeader(endianness=endianness)
    with open(path, "wb") as stream:
        blocks.Block._write(section, stream)
        for interface_name in interfaces:
            interface = section.new_member(
                blocks.InterfaceDescription,
                link_type=1,
                snaplen=65535,
                options={"if_name": interface_name},
            )
            blocks.Block._write(interface, stream)

        for interface_id, payload, direction in packets:
            flags = EPBFlags(0)
            flags.inout = direction
            packet = section.new_member(
                blocks.EnhancedPacket,
                interface_id=interface_id,
                timestamp_high=0,
                timestamp_low=1,
                packet_data=payload,
                options={"epb_flags": flags},
            )
            blocks.Block._write(packet, stream)

        if dangling_packet is not None:
            interface_id, payload = dangling_packet
            packet = section.new_member(
                blocks.EnhancedPacket,
                interface_id=interface_id,
                timestamp_high=0,
                timestamp_low=2,
                packet_data=payload,
            )
            blocks.Block._write(packet, stream)


def main():
    workdir = tempfile.mkdtemp(prefix="pcapng-merge-demo-")
    alpha_path = os.path.join(workdir, "alpha.pcapng")
    beta_path = os.path.join(workdir, "beta.pcapng")
    merged_path = os.path.join(workdir, "merged.pcapng")
    quarantine_path = os.path.join(workdir, "quarantine.jsonl")
    report_path = os.path.join(workdir, "merge-report.json")

    build_capture(
        alpha_path,
        "<",
        ["eth0"],
        [(0, b"alpha-inbound", "inbound")],
        dangling_packet=(9, b"dangling"),
    )
    build_capture(
        beta_path,
        ">",
        ["eth0", "eth1"],
        [(1, b"beta-outbound", "outbound")],
    )

    report = merge_pcapng(
        [alpha_path, beta_path],
        merged_path,
        source_names=["alpha", "beta"],
        quarantine=quarantine_path,
        report_path=report_path,
    )

    print("merged:", merged_path)
    with open(merged_path, "rb") as stream:
        for block in FileScanner(stream):
            if isinstance(block, blocks.SectionHeader):
                print(
                    "section endianness={!r} provenance={}".format(
                        block.endianness, capture_source(block)
                    )
                )
            elif isinstance(block, blocks.InterfaceDescription):
                print(
                    "  interface id={} name={!r} source={!r}".format(
                        block.interface_id,
                        block.options.get("if_name"),
                        capture_source(block)["source"],
                    )
                )
            elif isinstance(block, blocks.BasePacketBlock):
                provenance = capture_source(block)
                print(
                    "  packet id={} source={!r} source_section={} "
                    "interface={!r} direction={!r}".format(
                        provenance["interface_id"],
                        provenance["source"],
                        provenance["source_section"],
                        provenance["if_name"],
                        packet_direction(block),
                    )
                )

    print("quarantined:")
    print(json.dumps([item.as_dict() for item in report.quarantined], indent=2))

    verification = verify_pcapng(merged_path, expected=report_path)
    print("verified:", verification.ok)
    if verification.errors:
        print(json.dumps(verification.errors, indent=2))


if __name__ == "__main__":
    main()
