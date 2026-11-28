import io

import pytest

import pcapng
import pcapng.blocks as blocks
from pcapng import FileScanner, FileWriter, reconcile_captures, resync
from pcapng.handover import Credential, FragmentRegistry
from pcapng.recovery import (
    find_section_header,
    iter_sections,
    load_capture,
)


def make_section(endianness, packets, interface_options=None):
    """Build one pcap-ng section (SHB + IDB + EPBs) and return its bytes."""
    shb = blocks.SectionHeader(endianness=endianness)
    options = dict(interface_options or {})
    options.setdefault("if_name", "eth0")
    shb.new_member(
        blocks.InterfaceDescription,
        link_type=1,
        snaplen=65535,
        options=options,
    )
    stream = io.BytesIO()
    writer = FileWriter(stream, shb)
    for index, payload in enumerate(packets):
        packet = shb.new_member(blocks.EnhancedPacket)
        packet.packet_data = payload
        packet.timestamp_high = 0
        packet.timestamp_low = index + 1
        writer.write_block(packet)
    return stream.getvalue()


def make_capture(sections):
    """Concatenate independently built sections into one capture."""
    return b"".join(sections)


PKT_SHARED = b"\x00" * 20 + b"shared-packet"
PKT_ONLY_A = b"\x01" * 20 + b"only-in-a"
PKT_ONLY_B = b"\x02" * 20 + b"only-in-b"
PKT_CROSS = b"\x03" * 20 + b"cross-generation"


def build_captures():
    # Capture A: little-endian, two sections (the second models a device
    # restart).  Generation 0 holds the shared + A-only packets; after the
    # restart, a packet with identical wire bytes to one in capture B gets a
    # fresh generation number.
    section_a0 = make_section("<", [PKT_SHARED, PKT_ONLY_A])
    section_a1 = make_section("<", [PKT_CROSS])
    capture_a = make_capture([section_a0, section_a1])

    # Capture B: big-endian single section.  It shares one packet with
    # generation 0 of A, keeps one packet for itself, and its copy of
    # PKT_CROSS belongs to generation 0, while A's copy belongs to
    # generation 1.
    section_b0 = make_section(">", [PKT_SHARED, PKT_ONLY_B, PKT_CROSS])
    capture_b = section_b0
    return capture_a, capture_b


def test_sections_keep_their_own_endianness():
    capture_a, capture_b = build_captures()
    sections_a = iter_sections(io.BytesIO(capture_a))
    sections_b = iter_sections(io.BytesIO(capture_b))

    assert [section.endianness for section in sections_a] == ["<", "<"]
    assert sections_b[0].endianness == ">"
    assert [section.index for section in sections_a] == [0, 1]


def test_mixed_endianness_sections_are_decoded_independently():
    little_section = make_section("<", [PKT_SHARED])
    big_section = make_section(">", [PKT_ONLY_A])
    sections = iter_sections(io.BytesIO(little_section + big_section))

    assert [section.endianness for section in sections] == ["<", ">"]
    assert sections[0].packet_blocks()[0].packet_data == PKT_SHARED
    assert sections[1].packet_blocks()[0].packet_data == PKT_ONLY_A


def test_reconcile_emits_three_parallel_opinions():
    capture_a, capture_b = build_captures()
    result = reconcile_captures(
        io.BytesIO(capture_a), io.BytesIO(capture_b)
    )

    assert result.summary == {
        "true_overlap": 1,
        "only_in_a": 1,
        "only_in_b": 1,
        "cross_generation": 1,
    }

    record_a, record_b = result.true_overlap[0]
    assert record_a.packet_data == PKT_SHARED
    assert record_b.packet_data == PKT_SHARED
    assert record_a.generation == record_b.generation == 0
    assert record_a.identity.is_compatible(record_b.identity)

    assert result.only_in_a[0].packet_data == PKT_ONLY_A
    assert result.only_in_b[0].packet_data == PKT_ONLY_B

    cross_a, cross_b = result.cross_generation[0]
    assert cross_a.packet_data == cross_b.packet_data == PKT_CROSS
    assert cross_a.generation != cross_b.generation


def test_endianness_does_not_affect_comparison():
    # The same section built in both endiannesses must compare as overlap.
    little = make_section("<", [PKT_SHARED])
    big = make_section(">", [PKT_SHARED])
    result = reconcile_captures(io.BytesIO(little), io.BytesIO(big))
    assert result.summary["true_overlap"] == 1
    assert result.summary == {
        "true_overlap": 1,
        "only_in_a": 0,
        "only_in_b": 0,
        "cross_generation": 0,
    }


def test_resync_finds_section_after_garbage_prefix():
    capture_a, _ = build_captures()
    headless = b"\xde\xad\xbe\xef" * 7 + capture_a

    result = resync(io.BytesIO(headless))
    assert result.recovered
    assert result.skipped == 28
    assert find_section_header(headless) == 28

    loaded = load_capture(io.BytesIO(headless))
    assert loaded.skipped == 28
    assert loaded.generations == 2
    assert len(loaded.packet_blocks()) == 3


def test_resync_ignores_shb_magic_inside_packet_data():
    # The 4 magic bytes can appear in packet payloads; the length/byte-order
    # validation must skip such false positives and find the real SHB.
    real_section = make_section("<", [PKT_SHARED])
    fake_magic = b"\x0a\x0d\x0d\x0a" + b"\x00" * 12
    headless = fake_magic + real_section

    offset = find_section_header(headless)
    assert offset == len(fake_magic)
    loaded = load_capture(io.BytesIO(headless))
    assert loaded.skipped == len(fake_magic)
    assert loaded.generations == 1


def test_resync_reports_unrecoverable_stream():
    data = b"no section header here"
    result = resync(io.BytesIO(data))
    assert not result.recovered
    assert result.skipped == len(data)
    loaded = load_capture(io.BytesIO(b"still nothing at all"))
    assert loaded.sections == []


def test_credential_repairs_headless_capture_across_batches():
    capture_a, capture_b = build_captures()

    # The prefix (SHB + IDB) is the fragment needed to decode a capture that
    # lost its beginning.
    prefix = make_section("<", [])
    headless_a = capture_a[len(prefix):]
    assert not headless_a.startswith(b"\x0a\x0d\x0d\x0a")
    # Without the prefix, resync can only reach the restart section: the
    # first generation is permanently missing from the self-repaired view.
    bare = load_capture(io.BytesIO(headless_a))
    assert bare.generations == 1
    assert len(bare.packet_blocks()) == 1

    registry = FragmentRegistry()
    credential = registry.register_fragment(
        batch_number="batch-001",
        fragment=prefix,
        description="eth0 SHB/IDB prefix",
    )
    assert isinstance(credential, Credential)
    assert registry.describe(credential)["starts_with_section_header"] is True

    # A standard scanner cannot decode the headless capture directly.
    with pytest.raises(ValueError):
        list(FileScanner(io.BytesIO(headless_a)))

    # The handover batch changes, but the same credential still resolves the
    # previously stored fragment.
    assert registry.credentials_for_batch("batch-002") == []
    recovered_prefix = registry.retrieve_fragment(credential)
    assert recovered_prefix == prefix

    loaded = load_capture(io.BytesIO(headless_a), prefix=recovered_prefix)
    assert loaded.repaired_with_prefix
    assert loaded.generations == 2
    assert len(loaded.packet_blocks()) == 3

    # And reconciliation against the intact capture B still works.
    result = reconcile_captures(
        io.BytesIO(headless_a),
        io.BytesIO(capture_b),
        prefix_a=recovered_prefix,
    )
    assert result.summary == {
        "true_overlap": 1,
        "only_in_a": 1,
        "only_in_b": 1,
        "cross_generation": 1,
    }


def test_unknown_credential_and_bad_fragment_are_rejected():
    registry = FragmentRegistry()
    with pytest.raises(KeyError):
        registry.retrieve_fragment(Credential("nope"))
    with pytest.raises(TypeError):
        registry.retrieve_fragment("not-a-credential")
    with pytest.raises(ValueError):
        registry.register_fragment("batch", b"")
    with pytest.raises(TypeError):
        registry.register_fragment("batch", "not-bytes")


def test_interface_identity_compatibility():
    from pcapng.reconcile import InterfaceIdentity

    known = InterfaceIdentity(link_type=1, snaplen=65535, if_name="eth0")
    same = InterfaceIdentity(link_type=1, snaplen=65535, if_name="eth0")
    other = InterfaceIdentity(link_type=1, snaplen=96, if_name="eth1")
    unknown = InterfaceIdentity.unknown()

    assert known == same
    assert known.is_compatible(same)
    assert not known.is_compatible(other)
    # A lost IDB provides no contradicting evidence.
    assert unknown.is_compatible(known)
    assert known.is_compatible(unknown)
    assert unknown.evidence() == ()


def test_same_generation_different_interface_is_not_overlap():
    # Same wire bytes on different interfaces: evidence conflicts, so the
    # packets are uncovered rather than a true overlap or a restart pair.
    section_a = make_section(
        "<", [PKT_SHARED], interface_options={"if_name": "eth0"}
    )
    section_b = make_section(
        ">", [PKT_SHARED], interface_options={"if_name": "eth1"}
    )
    result = reconcile_captures(
        io.BytesIO(section_a), io.BytesIO(section_b)
    )
    assert result.summary == {
        "true_overlap": 0,
        "only_in_a": 1,
        "only_in_b": 1,
        "cross_generation": 0,
    }


def test_duplicate_packets_are_pairwise_matched():
    section_a = make_section("<", [PKT_SHARED, PKT_SHARED, PKT_ONLY_A])
    section_b = make_section(">", [PKT_SHARED])
    result = reconcile_captures(
        io.BytesIO(section_a), io.BytesIO(section_b)
    )
    assert result.summary == {
        "true_overlap": 1,
        "only_in_a": 2,
        "only_in_b": 0,
        "cross_generation": 0,
    }


def test_result_aliases():
    capture_a, capture_b = build_captures()
    result = pcapng.compare_captures(
        io.BytesIO(capture_a), io.BytesIO(capture_b)
    )
    assert result.overlapping is result.true_overlap
    assert result.uncovered_a is result.only_in_a
    assert result.uncovered_b is result.only_in_b


def test_load_capture_from_path(tmp_path):
    capture = make_section("<", [PKT_SHARED])
    path = tmp_path / "capture.pcapng"
    path.write_bytes(capture)
    loaded = load_capture(str(path))
    assert loaded.generations == 1
    assert len(loaded.packet_blocks()) == 1
    identity = loaded.sections[0].interfaces[0]
    assert identity.options["if_name"] == "eth0"


def test_reconcile_with_repaired_headless_unknown_identity_still_matches():
    capture_a, capture_b = build_captures()

    # A minimal SHB-only prefix carries no IDB: packet identities stay
    # unknown, which must not break overlap detection on compatible evidence.
    shb = blocks.SectionHeader(endianness="<")
    prefix_stream = io.BytesIO()
    shb._write(prefix_stream)
    prefix = prefix_stream.getvalue()

    # Drop the original SHB *and* IDB from capture A's first section.
    original_prefix = make_section("<", [])
    headless_a = capture_a[len(original_prefix):]
    result = reconcile_captures(
        io.BytesIO(headless_a),
        io.BytesIO(capture_b),
        prefix_a=prefix,
    )
    assert result.summary["true_overlap"] == 1
    unknown_records = [
        record
        for record in result.packets_a
        if record.identity.evidence() == ()
    ]
    assert unknown_records
