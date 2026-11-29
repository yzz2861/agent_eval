import struct
import unittest

from macholib.macho_ledger import analyze


MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_X86_64_ALL = 3
CPU_SUBTYPE_ARM64_ALL = 0

LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_FUNCTION_STARTS = 0x26

CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0


def segment_command(name, fileoff, filesize):
    payload = struct.pack(
        "<16sQQQQiiII",
        name.encode("ascii"),
        0,
        filesize,
        fileoff,
        filesize,
        7,
        5,
        0,
        0,
    )
    return struct.pack("<II", LC_SEGMENT_64, 8 + len(payload)) + payload


def linkedit_command(command, dataoff, datasize):
    return struct.pack("<IIII", command, 16, dataoff, datasize)


def signature_blob(
    code_limit,
    container_size=0x80,
    superblob_length=None,
    include_hash=True,
):
    hash_size = 32
    hash_payload = bytes(bytearray(range(hash_size))) if include_hash else b""
    code_directory_length = 44 + len(hash_payload)
    actual_superblob_length = 20 + code_directory_length
    if superblob_length is None:
        superblob_length = actual_superblob_length
    code_directory = struct.pack(
        ">IIIIIIIIIBBBBI",
        CSMAGIC_CODEDIRECTORY,
        code_directory_length,
        0x20001,
        0,
        44,
        0,
        0,
        1,
        code_limit,
        hash_size,
        2,
        0,
        12,
        0,
    )
    code_directory += hash_payload
    superblob = (
        struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, superblob_length, 1)
        + struct.pack(">II", 0, 20)
        + code_directory
    )
    if len(superblob) > container_size:
        raise ValueError("signature fixture does not fit")
    return superblob + (b"\x00" * (container_size - len(superblob)))


def macho_slice(
    code_limit=0x110,
    signature_size=0x70,
    declared_signature_size=None,
    superblob_length=None,
):
    if declared_signature_size is None:
        declared_signature_size = signature_size
    commands = [
        segment_command("__TEXT", 0, 0x100),
        segment_command("__LINKEDIT", 0x100, 0x80),
        linkedit_command(
            LC_CODE_SIGNATURE, 0x110, declared_signature_size
        ),
    ]
    command_bytes = b"".join(commands)
    header = struct.pack(
        "<IiiIIIII",
        MH_MAGIC_64,
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        2,
        len(commands),
        len(command_bytes),
        0,
        0,
    )
    data = bytearray(0x180)
    data[: len(header) + len(command_bytes)] = header + command_bytes
    signature = signature_blob(
        code_limit,
        container_size=signature_size,
        superblob_length=superblob_length,
    )
    data[0x110 : 0x110 + len(signature)] = signature
    return bytes(data)


def thin_macho(
    declared_signature_size=0x80,
    superblob_length=None,
    include_hash=True,
):
    commands = [
        segment_command("__TEXT", 0, 0x200),
        segment_command("__DATA", 0x200, 0x100),
        segment_command("__LINKEDIT", 0x300, 0x100),
        linkedit_command(LC_CODE_SIGNATURE, 0x340, declared_signature_size),
        linkedit_command(LC_FUNCTION_STARTS, 0x3C0, 0x20),
    ]
    command_bytes = b"".join(commands)
    header = struct.pack(
        "<IiiIIIII",
        MH_MAGIC_64,
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        2,
        len(commands),
        len(command_bytes),
        0,
        0,
    )
    data = bytearray(0x400)
    data[: len(header) + len(command_bytes)] = header + command_bytes
    signature = signature_blob(
        0x340,
        container_size=0x80,
        superblob_length=superblob_length,
        include_hash=include_hash,
    )
    data[0x340 : 0x340 + len(signature)] = signature
    return bytes(data)


def short_fat_macho():
    first = macho_slice()
    second = macho_slice(code_limit=0x110)
    first_offset = 0x38
    second_offset = first_offset + len(first)
    fat_header = struct.pack(">II", 0xCAFEBABE, 2)
    first_arch = struct.pack(
        ">iiIII",
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        first_offset,
        len(first),
        0,
    )
    second_arch = struct.pack(
        ">iiIII",
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        second_offset,
        len(second),
        0,
    )
    table = fat_header + first_arch + second_arch
    return table + (b"\x00" * 8) + first + second


class TestMachOLedger(unittest.TestCase):
    def assert_contiguous_partition(self, ledger):
        cursor = 0
        for interval in ledger.intervals:
            self.assertEqual(interval["file_start"], cursor)
            self.assertGreater(interval["file_end"], interval["file_start"])
            cursor = interval["file_end"]
            if interval["slice_index"] is not None:
                slice_ledger = ledger.slices[interval["slice_index"]]
                self.assertEqual(
                    interval["slice_start"],
                    interval["file_start"] - slice_ledger.file_offset,
                )
                self.assertEqual(
                    interval["slice_end"],
                    interval["file_end"] - slice_ledger.file_offset,
                )
        self.assertEqual(cursor, len(ledger.data))
        self.assertEqual(ledger.accounting["partition_bytes"], len(ledger.data))
        self.assertEqual(
            sum(ledger.accounting["by_category"].values()), len(ledger.data)
        )
        self.assertEqual(
            sum(ledger.accounting["by_slice"].values()), len(ledger.data)
        )
        self.assertTrue(ledger.accounting["each_byte_counted_once"])

    def test_thin_fixture_has_one_exclusive_owner_per_byte(self):
        ledger = analyze(thin_macho())

        self.assertFalse(ledger.issues)
        self.assert_contiguous_partition(ledger)
        self.assertEqual(
            ledger.accounting["by_category"],
            {
                "mach-header": 32,
                "load-command": 248,
                "segment": 584,
                "signature-container": 128,
                "linkedit-data": 32,
            },
        )
        self.assertEqual(ledger.accounting["by_slice"], {"slice-0": 0x400})

    def test_code_pages_are_coverage_not_physical_owners(self):
        ledger = analyze(thin_macho())

        self.assertEqual(ledger.coverage["code_page_candidate_bytes"], 0x340)
        self.assertEqual(
            ledger.accounting["covered_by_code_pages_bytes_from_partition"],
            0x340,
        )
        self.assertNotIn("code-page-candidate", ledger.accounting["by_category"])
        self.assertFalse(ledger.coverage["is_system_trust_authentication"])
        signature_claim = [
            claim
            for claim in ledger.claims
            if claim.kind == "code-signature"
        ][0]
        self.assertFalse(
            signature_claim.attributes["is_system_trust_authentication"]
        )

    def test_not_code_page_covered_is_not_just_the_signature(self):
        ledger = analyze(thin_macho())

        self.assertEqual(
            ledger.coverage["not_code_page_covered_ranges"],
            [
                {
                    "start": 0x340,
                    "end": 0x400,
                    "size": 0xC0,
                    "slice_parts": [
                        {
                            "slice_index": 0,
                            "file_start": 0x340,
                            "file_end": 0x400,
                            "slice_start": 0x340,
                            "slice_end": 0x400,
                        }
                    ],
                }
            ],
        )
        self.assertEqual(ledger.coverage["signature_container_bytes"], 0x80)
        self.assertGreater(
            ledger.coverage["not_code_page_covered_bytes"],
            ledger.coverage["signature_container_bytes"],
        )
        tail_categories = {}
        for interval in ledger.intervals:
            if interval["file_start"] >= 0x340:
                tail_categories[interval["category"]] = (
                    tail_categories.get(interval["category"], 0)
                    + interval["file_size"]
                )
        self.assertEqual(
            tail_categories,
            {
                "signature-container": 0x80,
                "linkedit-data": 0x20,
                "segment": 0x20,
            },
        )

    def test_slice_relative_and_complete_file_coordinates(self):
        thin = analyze(thin_macho())
        signature = [
            claim for claim in thin.claims if claim.kind == "code-signature"
        ][0]
        self.assertEqual(signature.file_start, 0x340)
        self.assertEqual(signature.file_end, 0x3C0)
        self.assertEqual(signature.slice_start, 0x340)
        self.assertEqual(signature.slice_end, 0x3C0)

        fat = analyze(short_fat_macho())
        self.assert_contiguous_partition(fat)
        second_signature = [
            claim
            for claim in fat.claims
            if claim.slice_index == 1 and claim.kind == "code-signature"
        ][0]
        self.assertEqual(second_signature.reported_slice_start, 0x110)
        self.assertEqual(second_signature.reported_slice_end, 0x180)
        self.assertEqual(second_signature.slice_start, 0x110)
        self.assertEqual(second_signature.slice_end, 0x180)
        self.assertEqual(second_signature.file_start, 0x38 + 0x180 + 0x110)
        self.assertEqual(second_signature.file_end, 0x38 + 0x180 + 0x180)

    def test_short_fat_ledger_counts_every_byte_once(self):
        ledger = analyze(short_fat_macho())

        self.assertFalse(ledger.issues)
        self.assert_contiguous_partition(ledger)
        self.assertEqual(ledger.format, "fat")
        self.assertEqual(len(ledger.slices), 2)
        self.assertEqual(
            ledger.accounting["by_slice"],
            {"outside-slices": 0x38, "slice-0": 0x180, "slice-1": 0x180},
        )
        self.assertEqual(ledger.accounting["by_category"]["fat-metadata"], 0x30)
        self.assertEqual(ledger.accounting["by_category"]["unclassified"], 0x8)
        self.assertEqual(
            ledger.unclassified_ranges(),
            [{"start": 0x30, "end": 0x38, "size": 0x8, "slice_parts": []}],
        )
        self.assertEqual(
            ledger.coverage["code_page_candidate_bytes"], 2 * 0x110
        )
        self.assertEqual(
            ledger.coverage["not_code_page_covered_bytes"],
            0x38 + 2 * 0x70,
        )
        not_covered = ledger.coverage["not_code_page_covered_ranges"]
        self.assertEqual(len(not_covered), 3)
        self.assertEqual(not_covered[0]["start"], 0)
        self.assertEqual(not_covered[0]["end"], 0x38)
        self.assertEqual(not_covered[1]["start"], 0x148)
        self.assertEqual(not_covered[1]["end"], 0x1B8)
        self.assertEqual(not_covered[2]["start"], 0x2C8)
        self.assertEqual(not_covered[2]["end"], 0x338)
        self.assertEqual(len(ledger.coverage["code_page_candidate_ranges"]), 2)
        first_page = ledger.coverage["code_page_candidate_ranges"][0]
        second_page = ledger.coverage["code_page_candidate_ranges"][1]
        self.assertEqual(first_page["slice_parts"][0]["file_start"], 0x38)
        self.assertEqual(first_page["slice_parts"][0]["slice_start"], 0)
        self.assertEqual(second_page["slice_parts"][0]["file_start"], 0x1B8)
        self.assertEqual(second_page["slice_parts"][0]["slice_start"], 0)

    def test_overlap_records_are_evidence_only(self):
        ledger = analyze(thin_macho())

        signature_overlap = [
            overlap
            for overlap in ledger.overlaps
            if set(overlap["claim_kinds"]) == {"code-signature", "segment"}
        ][0]
        self.assertEqual(signature_overlap["file_start"], 0x340)
        self.assertEqual(signature_overlap["file_end"], 0x3C0)
        self.assertEqual(signature_overlap["file_size"], 0x80)
        self.assertEqual(
            signature_overlap["owner_category"], "signature-container"
        )
        self.assertIn("not added to byte totals", signature_overlap["accounting"])
        self.assertTrue(
            ledger.accounting["overlap_evidence_bytes_are_not_in_totals"]
        )
        self.assertEqual(ledger.accounting["partition_bytes"], 0x400)

    def test_truncated_code_signature_is_marked_incomplete(self):
        ledger = analyze(
            thin_macho(
                declared_signature_size=0x100,
                superblob_length=0x100,
            )
        )

        codes = set(issue["code"] for issue in ledger.issues)
        self.assertIn("code-signature-range-outside-slice", codes)
        self.assertIn("truncated-code-signature-superblob", codes)
        signature_claim = [
            claim for claim in ledger.claims if claim.kind == "code-signature"
        ][0]
        self.assertFalse(signature_claim.complete)
        self.assertEqual(signature_claim.reported_file_start, 0x340)
        self.assertEqual(signature_claim.reported_file_end, 0x440)
        self.assertEqual(signature_claim.file_start, 0x340)
        self.assertEqual(signature_claim.file_end, 0x400)
        command = [
            item
            for item in ledger.slices[0].commands
            if item["cmd"] == LC_CODE_SIGNATURE
        ][0]
        self.assertFalse(command["complete"])
        self.assertTrue(command["incomplete"])
        self.assert_contiguous_partition(ledger)
        self.assertFalse(ledger.complete)

    def test_missing_page_hash_is_candidate_but_not_coverage(self):
        ledger = analyze(thin_macho(include_hash=False))

        codes = set(issue["code"] for issue in ledger.issues)
        self.assertIn("code-page-hash-table-truncated", codes)
        self.assertIn("code-page-hash-missing", codes)
        page_claim = [
            claim
            for claim in ledger.claims
            if claim.kind == "code-page-candidate"
        ][0]
        self.assertFalse(page_claim.complete)
        self.assertEqual(ledger.coverage["code_page_candidate_bytes"], 0x340)
        self.assertEqual(ledger.coverage["code_page_hash_covered_bytes"], 0)
        self.assertEqual(ledger.coverage["not_code_page_covered_bytes"], 0x400)
        self.assertEqual(
            ledger.accounting["code_page_candidate_bytes_from_partition"],
            0x340,
        )
        self.assertEqual(
            ledger.accounting["covered_by_code_pages_bytes_from_partition"],
            0,
        )
        self.assert_contiguous_partition(ledger)

    def test_invalid_command_size_is_marked_incomplete(self):
        commands = struct.pack("<II", LC_SEGMENT_64, 4)
        header = struct.pack(
            "<IiiIIIII",
            MH_MAGIC_64,
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            2,
            1,
            len(commands),
            0,
            0,
        )
        ledger = analyze(header + commands)

        self.assertIn(
            "invalid-command-size",
            set(issue["code"] for issue in ledger.issues),
        )
        command_claim = [
            claim
            for claim in ledger.claims
            if claim.kind == "load-command"
        ][0]
        self.assertFalse(command_claim.complete)
        self.assert_contiguous_partition(ledger)

if __name__ == "__main__":
    unittest.main()
