import io
import json

import pcapng.blocks as blocks
from pcapng import FileScanner, merge_and_verify, merge_pcapng, verify_pcapng
from pcapng.merge import capture_source, packet_direction, source_name
from pcapng.structs import EPBFlags


def _enhanced_packet(section, interface_id, payload, direction=None):
    options = {}
    if direction is not None:
        flags = EPBFlags(0)
        flags.inout = direction
        options["epb_flags"] = flags
    return section.new_member(
        blocks.EnhancedPacket,
        interface_id=interface_id,
        timestamp_high=0,
        timestamp_low=1,
        packet_data=payload,
        options=options,
    )


def _build_source(section_specs):
    """Build a pcapng byte string from simple section descriptions.

    Each section spec is a dict with ``endianness``, ``interfaces`` (names),
    ``packets`` (interface id, payload, direction) and optional ``invalid``
    (interface id, payload) records.
    """
    stream = io.BytesIO()
    for spec in section_specs:
        section = blocks.SectionHeader(endianness=spec.get("endianness", "<"))
        blocks.Block._write(section, stream)
        for name in spec.get("interfaces", []):
            interface = section.new_member(
                blocks.InterfaceDescription,
                link_type=1,
                snaplen=65535,
                options={"if_name": name},
            )
            blocks.Block._write(interface, stream)
        for interface_id, payload, direction in spec.get("packets", []):
            packet = _enhanced_packet(
                section, interface_id, payload, direction=direction
            )
            blocks.Block._write(packet, stream)
        for interface_id, payload in spec.get("invalid", []):
            packet = _enhanced_packet(section, interface_id, payload)
            blocks.Block._write(packet, stream)
    return stream.getvalue()


def test_merge_preserves_sections_interface_maps_and_directions():
    first = _build_source(
        [
            {
                "endianness": "<",
                "interfaces": ["eth0"],
                "packets": [(0, b"from-alpha", "inbound")],
                "invalid": [(9, b"must-not-be-written")],
            }
        ]
    )
    second = _build_source(
        [
            {
                "endianness": ">",
                "interfaces": ["eth0", "eth1"],
                "packets": [(1, b"from-beta", "outbound")],
            }
        ]
    )

    quarantine = io.StringIO()
    destination = io.BytesIO()
    report = merge_pcapng(
        [io.BytesIO(first), io.BytesIO(second)],
        destination,
        source_names=["alpha", "beta"],
        quarantine=quarantine,
    )

    assert report.sources == ["alpha", "beta"]
    assert [section.endianness for section in report.sections] == ["<", ">"]
    assert [section.interface_map for section in report.sections] == [
        {0: "eth0"},
        {0: "eth0", 1: "eth1"},
    ]
    assert [packet.source for packet in report.packets] == ["alpha", "beta"]
    assert [packet.interface_name for packet in report.packets] == ["eth0", "eth1"]
    assert [packet.direction for packet in report.packets] == ["inbound", "outbound"]
    assert len(report.quarantined) == 1
    assert report.quarantined[0].source == "alpha"
    assert report.quarantined[0].interface_id == 9
    assert report.quarantined[0].packet_data == b"must-not-be-written"

    quarantined_lines = [
        json.loads(line) for line in quarantine.getvalue().splitlines()
    ]
    assert len(quarantined_lines) == 1
    assert quarantined_lines[0]["source"] == "alpha"
    assert quarantined_lines[0]["interface_id"] == 9

    destination.seek(0)
    output_blocks = list(FileScanner(destination))
    output_sections = [
        block for block in output_blocks if isinstance(block, blocks.SectionHeader)
    ]
    assert [section.endianness for section in output_sections] == ["<", ">"]
    output_packets = [
        block for block in output_blocks if isinstance(block, blocks.BasePacketBlock)
    ]
    assert [packet.packet_data for packet in output_packets] == [
        b"from-alpha",
        b"from-beta",
    ]
    assert [source_name(packet) for packet in output_packets] == ["alpha", "beta"]
    assert [packet_direction(packet) for packet in output_packets] == [
        "inbound",
        "outbound",
    ]
    assert [capture_source(packet)["interface_id"] for packet in output_packets] == [
        0,
        1,
    ]
    assert b"must-not-be-written" not in destination.getvalue()


def test_verify_merged_output_against_report():
    first = _build_source(
        [
            {
                "endianness": "<",
                "interfaces": ["eth0"],
                "packets": [(0, b"one", "inbound")],
            }
        ]
    )
    second = _build_source(
        [
            {
                "endianness": ">",
                "interfaces": ["eth0"],
                "packets": [(0, b"two", "outbound")],
            }
        ]
    )

    destination = io.BytesIO()
    merge_report = merge_pcapng([io.BytesIO(first), io.BytesIO(second)], destination)
    destination.seek(0)
    verification = verify_pcapng(destination, expected=merge_report)

    assert verification.ok, verification.errors
    assert [packet.source for packet in verification.packets] == [
        "source-1",
        "source-2",
    ]
    assert [packet.interface_name for packet in verification.packets] == [
        "eth0",
        "eth0",
    ]
    assert [packet.direction for packet in verification.packets] == [
        "inbound",
        "outbound",
    ]


def test_verify_detects_dangling_interface_reference():
    stream = io.BytesIO()
    section = blocks.SectionHeader(endianness="<")
    blocks.Block._write(section, stream)
    interface = section.new_member(
        blocks.InterfaceDescription,
        link_type=1,
        snaplen=65535,
        options={"if_name": "eth0"},
    )
    blocks.Block._write(interface, stream)
    packet = _enhanced_packet(section, 7, b"dangling")
    blocks.Block._write(packet, stream)
    stream.seek(0)

    report = verify_pcapng(stream, require_provenance=False)

    assert not report.ok
    assert any("interface_id 7" in error for error in report.errors)


def test_simple_packet_uses_section_provenance():
    source = io.BytesIO()
    section = blocks.SectionHeader(endianness="<")
    blocks.Block._write(section, source)
    interface = section.new_member(
        blocks.InterfaceDescription,
        link_type=1,
        snaplen=65535,
        options={"if_name": "eth0"},
    )
    blocks.Block._write(interface, source)
    packet = section.new_member(blocks.SimplePacket, packet_data=b"simple")
    blocks.Block._write(packet, source)
    source.seek(0)

    destination = io.BytesIO()
    report = merge_pcapng([source], destination, source_names=["spb"])
    assert [packet.source for packet in report.packets] == ["spb"]
    assert [packet.interface_id for packet in report.packets] == [0]

    destination.seek(0)
    output_packets = [
        block
        for block in FileScanner(destination)
        if isinstance(block, blocks.SimplePacket)
    ]
    assert source_name(output_packets[0]) == "spb"


def test_interface_statistics_with_missing_interface_is_quarantined():
    source = io.BytesIO()
    section = blocks.SectionHeader(endianness="<")
    blocks.Block._write(section, source)
    blocks.Block._write(
        section.new_member(
            blocks.InterfaceDescription,
            link_type=1,
            snaplen=65535,
            options={"if_name": "eth0"},
        ),
        source,
    )
    blocks.Block._write(
        section.new_member(blocks.InterfaceStatistics, interface_id=5),
        source,
    )
    source.seek(0)
    destination = io.BytesIO()
    report = merge_pcapng([source], destination, source_names=["stats"])

    assert len(report.quarantined) == 1
    assert report.quarantined[0].interface_id == 5
    assert report.quarantined[0].block_type == "InterfaceStatistics"


def test_multiple_sections_from_one_source_keep_order_and_verify():
    source = io.BytesIO(
        _build_source(
            [
                {
                    "endianness": "<",
                    "interfaces": ["eth0"],
                    "packets": [(0, b"first-section", "inbound")],
                },
                {
                    "endianness": ">",
                    "interfaces": ["eth0"],
                    "packets": [(0, b"second-section", "outbound")],
                },
            ]
        )
    )
    destination = io.BytesIO()
    report = merge_pcapng([source], destination, source_names=["multi"])

    assert [section.source_section for section in report.sections] == [0, 1]
    assert [section.endianness for section in report.sections] == ["<", ">"]
    destination.seek(0)
    verification = verify_pcapng(destination, expected=report)
    assert verification.ok, verification.errors


def test_file_paths_report_and_merge_and_verify(tmp_path):
    alpha = tmp_path / "alpha.pcapng"
    beta = tmp_path / "beta.pcapng"
    alpha.write_bytes(
        _build_source(
            [
                {
                    "endianness": "<",
                    "interfaces": ["eth0"],
                    "packets": [(0, b"path-alpha", "inbound")],
                }
            ]
        )
    )
    beta.write_bytes(
        _build_source(
            [
                {
                    "endianness": ">",
                    "interfaces": ["eth0"],
                    "packets": [(0, b"path-beta", "outbound")],
                }
            ]
        )
    )

    merged = tmp_path / "merged.pcapng"
    quarantine = tmp_path / "quarantine.jsonl"
    report_path = tmp_path / "report.json"
    merge_report, verification = merge_and_verify(
        [str(alpha), str(beta)],
        str(merged),
        source_names=["alpha", "beta"],
        quarantine=str(quarantine),
        report_path=str(report_path),
    )

    assert merge_report.packets[0].packet_data == b"path-alpha"
    assert verification.ok, verification.errors
    assert merged.exists()
    assert quarantine.exists()
    assert report_path.exists()
    assert verify_pcapng(str(merged), expected=str(report_path)).ok
