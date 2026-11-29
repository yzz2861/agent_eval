import io
import json

import pytest

import pcapng.blocks as blocks
import pcapng.export as pcapng_export
from pcapng import FileScanner, FileWriter
from pcapng.export import (
    BlockClassification,
    ExportMode,
    ExportPolicy,
    classify_block,
    export_capture,
    is_secret_block,
    sanitize_capture,
    scan_restricted,
)
from pcapng.exceptions import RestrictedBlockError, RestrictedOutputError
from pcapng.structs import write_bytes_padded, write_int


# Deliberately invalid / non-sensitive drill material. It must never appear in
# a public output or an audit report.
DRILL_SECRET = b"DRILL-NOT-A-REAL-TLS-KEY-\x00\x01\x02"


def _append_unknown(stream, endianness, payload=b"custom-review-me"):
    length = 12 + len(payload)
    length += (4 - len(payload) % 4) % 4
    write_int(0x00000BAD, stream, 32, endianness=endianness)
    write_int(length, stream, 32, endianness=endianness)
    write_bytes_padded(stream, payload)
    write_int(length, stream, 32, endianness=endianness)


def _make_capture():
    out = io.BytesIO()
    for section_index, endianness in enumerate(("<", ">")):
        shb = blocks.SectionHeader(
            endianness=endianness,
            options={
                "shb_os": "drill-os-{0}".format(section_index),
                "shb_hardware": "drill-hardware",
                "opt_comment": "do not export this comment",
            },
        )
        shb.new_member(
            blocks.InterfaceDescription,
            link_type=1,
            snaplen=65535,
            options={
                "if_name": "eth{0}".format(section_index),
                "if_description": "drill interface",
                "opt_comment": "interface comment",
                "custom_bytes_safe": [(1, b"custom option")],
            },
        )
        writer = FileWriter(out, shb)
        packet_data = "tiny packet {0}".format(section_index).encode("ascii")
        writer.write_block(
            shb.new_member(
                blocks.EnhancedPacket,
                interface_id=0,
                packet_data=packet_data,
                packet_len=len(packet_data),
                options={"epb_packetid": section_index + 1},
            )
        )
        writer.write_block(
            shb.new_member(
                blocks.DecryptionSecrets,
                secrets_type=0x544C534B,
                secrets_data=DRILL_SECRET,
                options={"opt_comment": "secret block comment"},
            )
        )
        _append_unknown(out, endianness)
    return out.getvalue()


def test_decryption_secrets_classification_and_repr_are_opaque():
    data = _make_capture()
    parsed = list(FileScanner(io.BytesIO(data)))
    dsb = [b for b in parsed if isinstance(b, blocks.DecryptionSecrets)][0]

    assert classify_block(dsb) == BlockClassification.SECRET
    assert is_secret_block(dsb)
    assert is_secret_block(0x0000000A)
    assert dsb.secret_data == DRILL_SECRET
    assert dsb.secrets_type_name == "TLS Key Log"
    assert DRILL_SECRET not in repr(dsb).encode()


def test_cleanup_keeps_packets_interfaces_and_allowed_options(tmp_path):
    source = tmp_path / "source.pcapng"
    destination = tmp_path / "public.pcapng"
    source.write_bytes(_make_capture())
    original = source.read_bytes()

    result = sanitize_capture(source, destination, mode=ExportMode.CLEANUP)

    assert result.published
    assert result.readback_verified
    assert result.sections == 2
    assert result.packets == 2
    assert result.interfaces == 2
    assert len(result.secret_blocks) == 2
    assert len(result.unknown_blocks) == 2
    assert result.audit["restricted_in_output"] == 0
    assert source.read_bytes() == original

    public = destination.read_bytes()
    assert DRILL_SECRET not in public
    assert b"custom-review-me" not in public
    assert b"do not export this comment" not in public
    assert b"custom option" not in public

    parsed = list(FileScanner(destination.open("rb")))
    assert [type(b) for b in parsed] == [
        blocks.SectionHeader,
        blocks.InterfaceDescription,
        blocks.EnhancedPacket,
        blocks.SectionHeader,
        blocks.InterfaceDescription,
        blocks.EnhancedPacket,
    ]
    assert parsed[0].options["shb_os"] == "drill-os-0"
    assert parsed[1].options["if_name"] == "eth0"
    assert "opt_comment" not in parsed[1].options
    assert "custom_bytes_safe" not in parsed[1].options
    assert parsed[2].options["epb_packetid"] == 1
    assert parsed[2].packet_data == b"tiny packet 0"

    audit_text = json.dumps(result.audit.to_dict())
    assert DRILL_SECRET.decode("latin-1") not in audit_text
    assert "custom-review-me" not in audit_text
    assert "do not export this comment" not in audit_text


def test_reject_mode_refuses_restricted_capture_without_output(tmp_path):
    source = tmp_path / "source.pcapng"
    destination = tmp_path / "public.pcapng"
    source.write_bytes(_make_capture())
    original = source.read_bytes()

    with pytest.raises(RestrictedBlockError):
        export_capture(source, destination, mode="reject")

    assert not destination.exists()
    assert source.read_bytes() == original


def test_preserve_mode_isolates_secret_and_unknown_blocks(tmp_path):
    source = tmp_path / "source.pcapng"
    destination = tmp_path / "public.pcapng"
    quarantine = tmp_path / "evidence.quarantine"
    source.write_bytes(_make_capture())

    result = export_capture(
        source, destination, mode="preserve", quarantine=quarantine
    )

    assert result.published
    assert result.quarantine_path == str(quarantine)
    assert DRILL_SECRET not in destination.read_bytes()

    quarantined = quarantine.read_bytes()
    assert DRILL_SECRET in quarantined
    assert b"custom-review-me" in quarantined
    qblocks = list(FileScanner(quarantine.open("rb")))
    assert [type(b).__name__ for b in qblocks] == [
        "SectionHeader",
        "DecryptionSecrets",
        "UnknownBlock",
        "SectionHeader",
        "DecryptionSecrets",
        "UnknownBlock",
    ]
    assert DRILL_SECRET.decode("latin-1") not in json.dumps(result.audit.to_dict())


def test_unknown_custom_block_requires_explicit_approval(tmp_path):
    source = tmp_path / "source.pcapng"
    source.write_bytes(_make_capture())

    denied = export_capture(
        source, tmp_path / "denied.pcapng", mode="cleanup"
    )
    assert b"custom-review-me" not in (tmp_path / "denied.pcapng").read_bytes()

    approved = export_capture(
        source,
        tmp_path / "approved.pcapng",
        policy=ExportPolicy(
            mode="cleanup", approved_block_types={0x00000BAD}
        ),
    )
    assert DRILL_SECRET not in (tmp_path / "approved.pcapng").read_bytes()
    assert b"custom-review-me" in (tmp_path / "approved.pcapng").read_bytes()
    assert approved.audit["restricted_in_output"] == 0
    assert denied.audit["restricted_in_output"] == 0


def test_scan_restricted_does_not_expose_secret_bytes():
    report = scan_restricted(io.BytesIO(_make_capture()))
    assert len(report) == 4
    text = json.dumps(report)
    assert DRILL_SECRET.decode("latin-1") not in text
    assert "custom-review-me" not in text
    assert all(item["classification"] in ("secret", "unknown") for item in report)


def test_failed_readback_never_publishes(tmp_path, monkeypatch):
    source = tmp_path / "source.pcapng"
    destination = tmp_path / "public.pcapng"
    source.write_bytes(_make_capture())

    def fake_rescan(stream, policy):
        return [], [object()]

    monkeypatch.setattr(pcapng_export, "_rescan_for_restrictions", fake_rescan)
    with pytest.raises(RestrictedOutputError):
        export_capture(source, destination, mode="cleanup")
    assert not destination.exists()


def test_unknown_options_are_dropped_unless_explicitly_allowed(tmp_path):
    out = io.BytesIO()
    shb = blocks.SectionHeader(
        options={"shb_os": "drill", 40000: b"unknown shb option"}
    )
    shb.new_member(
        blocks.InterfaceDescription,
        link_type=1,
        snaplen=64,
        options={
            "if_name": "eth0",
            "opt_comment": "drop me",
            40001: b"unknown if option",
        },
    )
    writer = FileWriter(out, shb)
    writer.write_block(
        shb.new_member(
            blocks.EnhancedPacket,
            interface_id=0,
            packet_data=b"p",
            packet_len=1,
        )
    )
    source = tmp_path / "options.pcapng"
    source.write_bytes(out.getvalue())

    destination = tmp_path / "cleaned.pcapng"
    export_capture(source, destination)
    cleaned = destination.read_bytes()
    assert b"unknown shb option" not in cleaned
    assert b"unknown if option" not in cleaned
    assert b"drop me" not in cleaned

    allowed_destination = tmp_path / "allowed.pcapng"
    export_capture(
        source,
        allowed_destination,
        policy=ExportPolicy(
            allowed_options={40000, "if_name"},
            allow_unknown_options=True,
            include_comments=True,
        ),
    )
    allowed = allowed_destination.read_bytes()
    assert b"unknown shb option" in allowed
    assert b"unknown if option" not in allowed
    assert b"drop me" in allowed
