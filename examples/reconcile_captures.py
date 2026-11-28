#!/usr/bin/env python
"""
Side-by-side preservation review for two captures of one interface.

This example builds two synthetic captures that reproduce a realistic
collection accident:

* capture A is little-endian and contains two sections, the second one being
  produced by a collection-device restart (a new capture generation);
* capture B is big-endian and is missing its beginning, so it is repaired
  with a credential-backed SHB/IDB fragment when the handover batch changes.

It then prints the three parallel preservation opinions:
true overlap, uncovered packets and cross-generation, non-comparable pairs.
Run with: ``python examples/reconcile_captures.py``
"""

from __future__ import print_function

import io

import pcapng.blocks as blocks
from pcapng import FileWriter, FragmentRegistry, reconcile_captures


def build_section(endianness, packets):
    shb = blocks.SectionHeader(endianness=endianness)
    shb.new_member(
        blocks.InterfaceDescription,
        link_type=1,
        snaplen=65535,
        options={"if_name": "eth0"},
    )
    stream = io.BytesIO()
    writer = FileWriter(stream, shb)
    for index, payload in enumerate(packets):
        packet = shb.new_member(blocks.EnhancedPacket)
        packet.packet_data = payload
        packet.timestamp_low = index + 1
        writer.write_block(packet)
    return stream.getvalue()


def main():
    shared = b"\x00" * 20 + b"shared"
    only_a = b"\x01" * 20 + b"only-a"
    only_b = b"\x02" * 20 + b"only-b"
    cross = b"\x03" * 20 + b"cross-generation"

    # A: two generations because of the device restart.
    capture_a = build_section("<", [shared, only_a]) + build_section(
        "<", [cross]
    )

    # B: one big-endian generation, then its prefix is truncated away.
    section_b = build_section(">", [shared, only_b, cross])
    prefix_b = build_section(">", [])
    headless_b = section_b[len(prefix_b):]

    # The previous handover batch stored the missing fragment and issued a
    # credential.  After changing batch number, the same credential still
    # resolves it.
    registry = FragmentRegistry()
    credential = registry.register_fragment(
        batch_number="batch-007", fragment=prefix_b
    )
    recovered_prefix = registry.retrieve_fragment(credential)

    result = reconcile_captures(
        io.BytesIO(capture_a),
        io.BytesIO(headless_b),
        prefix_b=recovered_prefix,
    )

    print("Preservation opinions:", result.summary)
    for record_a, record_b in result.true_overlap:
        print("  overlap :", record_a.location(), "<->", record_b.location())
    for record in result.only_in_a:
        print("  only A  :", record.location())
    for record in result.only_in_b:
        print("  only B  :", record.location())
    for record_a, record_b in result.cross_generation:
        print(
            "  cross-gen (not comparable):",
            record_a.location(),
            "gen",
            record_a.generation,
            "<->",
            record_b.location(),
            "gen",
            record_b.generation,
        )


if __name__ == "__main__":
    main()
