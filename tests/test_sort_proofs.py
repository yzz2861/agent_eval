import hashlib
import json
import os
from pathlib import Path

from Evtx.SortProof import build_sort_proofs, write_sort_proofs


def test_timestamp_proof_keeps_tie_order_and_excludes_missing_timestamp(data_path):
    physical_proof, timestamp_proof = build_sort_proofs(os.path.join(data_path, "dns_log_malformed.evtx"))

    physical_records = [entry for entry in physical_proof["entries"] if entry["entry_type"] == "record"]
    assert [entry["record_number"] for entry in physical_records] == [1, 2, 3, 4, 5]

    assert [entry["record_number"] for entry in timestamp_proof["entries"]] == [1, 2, 3, 4]
    assert [entry["tie_order"] for entry in timestamp_proof["entries"]] == [1, 2, 3, 4]
    assert {entry["tie_group_size"] for entry in timestamp_proof["entries"]} == {4}

    excluded = timestamp_proof["excluded_entries"]
    assert len(excluded) == 1
    assert excluded[0]["record_number"] == 5
    assert excluded[0]["status"] == "timestamp_missing"


def test_invalid_timestamp_is_excluded_without_joining_another_record(data_path, tmp_path):
    source = os.path.join(data_path, "dns_log_malformed.evtx")
    invalid_path = tmp_path / "invalid-filetime.evtx"
    data = bytearray(open(source, "rb").read())
    record_five_filetime_offset = 8888 + 0x10
    invalid_filetime = (1 << 64) - 1
    data[record_five_filetime_offset : record_five_filetime_offset + 8] = invalid_filetime.to_bytes(8, "little")
    invalid_path.write_bytes(data)

    physical_proof, timestamp_proof = build_sort_proofs(str(invalid_path))
    record_five = next(
        entry for entry in physical_proof["entries"] if entry["entry_type"] == "record" and entry["record_number"] == 5
    )
    assert record_five["status"] == "timestamp_invalid"

    excluded = timestamp_proof["excluded_entries"]
    assert len(excluded) == 1
    assert excluded[0]["record_number"] == 5
    assert excluded[0]["status"] == "timestamp_invalid"
    assert [entry["record_number"] for entry in timestamp_proof["entries"]] == [1, 2, 3, 4]


def test_corrupt_record_remains_a_gap_and_later_records_continue(data_path, tmp_path):
    source = os.path.join(data_path, "dns_log_malformed.evtx")
    corrupt_path = tmp_path / "corrupt.evtx"
    data = bytearray(open(source, "rb").read())
    record_three_offset = 8152
    data[record_three_offset : record_three_offset + 4] = b"NOPE"
    corrupt_path.write_bytes(data)

    physical_proof, timestamp_proof = build_sort_proofs(str(corrupt_path))
    physical_entries = physical_proof["entries"]

    assert [entry["entry_type"] for entry in physical_entries] == [
        "record",
        "record",
        "gap",
        "record",
        "record",
    ]
    assert [entry.get("record_number") for entry in physical_entries] == [1, 2, None, 4, 5]

    gap = physical_entries[2]
    assert gap["offset"] == record_three_offset
    assert gap["length"] == 384
    assert gap["end_offset"] == 8536
    assert gap["status"] == "corrupt"

    assert [entry["record_number"] for entry in timestamp_proof["entries"]] == [1, 2, 4]
    assert [entry["tie_order"] for entry in timestamp_proof["entries"]] == [1, 2, 3]
    excluded = {
        (entry["entry_type"], entry.get("record_number"), entry.get("status"))
        for entry in timestamp_proof["excluded_entries"]
    }
    assert ("gap", None, "corrupt") in excluded
    assert ("record", 5, "timestamp_missing") in excluded


def test_physical_entries_preserve_contiguous_byte_relationships(data_path, tmp_path):
    source = os.path.join(data_path, "dns_log_malformed.evtx")
    corrupt_path = tmp_path / "corrupt-contiguous.evtx"
    data = bytearray(open(source, "rb").read())
    record_three_offset = 8152
    data[record_three_offset : record_three_offset + 4] = b"NOPE"
    corrupt_path.write_bytes(data)

    physical_proof, _ = build_sort_proofs(str(corrupt_path))
    entries = physical_proof["entries"]
    for current, following in zip(entries, entries[1:]):
        if current["chunk_index"] == following["chunk_index"]:
            assert current["end_offset"] == following["offset"]

    first_offset = entries[0]["offset"]
    last_end = entries[-1]["end_offset"]
    assert sum(entry["length"] for entry in entries) == last_end - first_offset


def test_reviewer_can_rebuild_orders_and_verify_source_hash(data_path, tmp_path):
    source = os.path.join(data_path, "dns_log_malformed.evtx")
    physical_path, timestamp_path = write_sort_proofs(source, output_dir=str(tmp_path))

    physical_proof = json.loads(Path(physical_path).read_text())
    timestamp_proof = json.loads(Path(timestamp_path).read_text())
    digest = hashlib.sha256()
    with open(source, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    source_hash = digest.hexdigest()

    assert physical_proof["metadata"]["source_sha256"] == source_hash
    assert timestamp_proof["metadata"]["source_sha256"] == source_hash

    physical_entries = physical_proof["entries"]
    assert physical_entries == sorted(
        physical_entries,
        key=lambda entry: tuple(entry[field] for field in physical_proof["metadata"]["ordering_key"]),
    )

    selected = [
        entry
        for entry in physical_entries
        if entry["entry_type"] in timestamp_proof["metadata"]["selection"]["entry_type"]
        and entry["status"] in timestamp_proof["metadata"]["selection"]["included_status"]
    ]
    rebuilt = sorted(
        selected,
        key=lambda entry: tuple(entry[field] for field in timestamp_proof["metadata"]["tie_break_key"]),
    )
    assert [entry["record_number"] for entry in rebuilt] == [
        entry["record_number"] for entry in timestamp_proof["entries"]
    ]
    assert len(selected) == len(timestamp_proof["entries"])
    assert len(selected) + len(timestamp_proof["excluded_entries"]) == len(physical_entries)
