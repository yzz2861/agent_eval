import hashlib
import json
import struct
import sys

from macholib import macho_diff

if sys.version_info[:2] <= (2, 6):
    import unittest2 as unittest
else:
    import unittest


CPU_TYPE_ARM64 = 0x100000C
CPU_TYPE_X86_64 = 0x01000007
MH_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 0x2
CPU_SUBTYPE_ARM64_ALL = 0
CPU_SUBTYPE_X86_64_ALL = 3


def lc_uuid(value):
    return struct.pack(">II16s", 0x1B, 24, value)


def lc_build_version(platform, minos, sdk, tools=()):
    body = struct.pack(">IIII", platform, minos, sdk, len(tools))
    for tool, version in tools:
        body += struct.pack(">II", tool, version)
    return struct.pack(">II", 0x32, 8 + len(body)) + body


def lc_version_min(command, version, sdk):
    return struct.pack(">IIII", command, 16, version, sdk)


def thin_macho(cputype, cpusubtype, commands):
    sizeofcmds = sum(len(command) for command in commands)
    header = struct.pack(
        ">IIIIIIII",
        MH_MAGIC_64,
        cputype,
        cpusubtype,
        MH_EXECUTE,
        len(commands),
        sizeofcmds,
        0,
        0,
    )
    return header + b"".join(commands)


def fat_macho(slices):
    header_size = 8 + 20 * len(slices)
    entries = []
    body = b""
    cursor = header_size
    for cputype, cpusubtype, data in slices:
        padding = (4 - (cursor % 4)) % 4
        body += b"\x00" * padding
        cursor += padding
        entries.append((cputype, cpusubtype, cursor, len(data)))
        body += data
        cursor += len(data)
    header = struct.pack(">II", 0xCAFEBABE, len(entries))
    for cputype, cpusubtype, offset, size in entries:
        header += struct.pack(">iiIII", cputype, cpusubtype, offset, size, 2)
    return header + body


class TestMachODiff(unittest.TestCase):
    def setUp(self):
        self.sdk_14 = 0x000E0000
        self.macos_13 = 0x000D0000
        self.macos_14 = 0x000E0000
        self.uuid_a = struct.pack(">16B", *range(16))
        self.uuid_b = struct.pack(">16B", *range(16, 32))

    def test_offset_only_move_is_not_semantic(self):
        build = lc_build_version(1, self.macos_13, self.sdk_14)
        uuid = lc_uuid(self.uuid_a)
        before = thin_macho(CPU_TYPE_ARM64, 0, [uuid, build])
        after = thin_macho(CPU_TYPE_ARM64, 0, [build, uuid])

        report = macho_diff.compare_macho(before, after)

        self.assertEqual(report.semantic_changes, [])
        self.assertEqual(report.removed_basis, [])
        self.assertEqual(report.added_changes, [])
        self.assertEqual(len(report.offset_changes), 1)
        moved = report.offset_changes[0]
        self.assertTrue(moved.moved)
        self.assertEqual(moved.command_name, "LC_BUILD_VERSION")
        self.assertEqual(moved.before.sha256, moved.after.sha256)
        self.assertNotEqual(moved.before.index, moved.after.index)
        self.assertEqual(report.architectures[0].deployment_status, "same")

    def test_build_version_minos_change_is_semantic_and_localized(self):
        build_before = lc_build_version(1, self.macos_13, self.sdk_14)
        build_after = lc_build_version(1, self.macos_14, self.sdk_14)
        before = thin_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            [lc_uuid(self.uuid_a), build_before],
        )
        after = thin_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            [lc_uuid(self.uuid_a), build_after],
        )

        report = macho_diff.compare_macho(before, after)

        self.assertEqual(len(report.semantic_changes), 1)
        change = report.semantic_changes[0]
        self.assertEqual(change.role, "deployment")
        self.assertEqual(change.before.index, 1)
        self.assertEqual(change.before.file_offset, 0x20 + 24)
        self.assertEqual(change.before.sha256, hashlib.sha256(build_before).hexdigest())
        self.assertEqual(change.after.sha256, hashlib.sha256(build_after).hexdigest())

        fields = dict((field.name, field) for field in change.fields)
        self.assertEqual(fields["minos"].before_display, "13.0.0")
        self.assertEqual(fields["minos"].after_display, "14.0.0")
        self.assertNotEqual(fields["minos"].before_sha256, fields["minos"].after_sha256)
        self.assertEqual(fields["minos"].before_bytes_hex, "000d0000")
        self.assertEqual(fields["minos"].after_bytes_hex, "000e0000")
        self.assertEqual(report.architectures[0].deployment_status, "changed")

    def test_removed_build_version_keeps_original_instruction_location(self):
        build = lc_build_version(1, self.macos_13, self.sdk_14)
        before = thin_macho(
            CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, [lc_uuid(self.uuid_a), build]
        )
        after = thin_macho(
            CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, [lc_uuid(self.uuid_a)]
        )

        report = macho_diff.compare_macho(before, after)

        self.assertEqual(len(report.removed_basis), 1)
        change = report.removed_basis[0]
        self.assertEqual(change.role, "deployment")
        self.assertEqual(change.command_name, "LC_BUILD_VERSION")
        self.assertEqual(change.before.index, 1)
        self.assertEqual(change.before.file_offset, 0x20 + 24)
        self.assertEqual(change.before.sha256, hashlib.sha256(build).hexdigest())
        self.assertIsNone(change.after)
        self.assertIn("no comparable deployment basis", change.message)
        self.assertEqual(report.architectures[0].deployment_status, "removed")

    def test_fat_arch_removal_reports_removed_comparison_basis(self):
        arm64 = thin_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            [lc_build_version(1, self.macos_13, self.sdk_14)],
        )
        x86_64 = thin_macho(
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            [lc_build_version(1, self.macos_13, self.sdk_14)],
        )
        before = fat_macho(
            [
                (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64),
                (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, x86_64),
            ]
        )
        after = fat_macho([(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64)])

        report = macho_diff.compare_macho(before, after)

        removed = [
            change for change in report.removed_basis if change.role == "architecture"
        ]
        self.assertEqual(len(removed), 1)
        change = removed[0]
        self.assertEqual(change.arch.name, "x86_64")
        self.assertIsNone(change.after)
        self.assertIsNotNone(change.before.file_offset)
        self.assertEqual(len(change.before.sha256), 64)
        statuses = dict((arch.name, arch.status) for arch in report.architectures)
        self.assertEqual(statuses["x86_64"], "removed")
        self.assertEqual(statuses["ARM64"], "compared")

    def test_single_arch_deployment_change(self):
        arm64 = thin_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            [lc_build_version(1, self.macos_13, self.sdk_14)],
        )
        x86_before = thin_macho(
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            [lc_build_version(1, self.macos_13, self.sdk_14)],
        )
        x86_after = thin_macho(
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            [lc_build_version(1, self.macos_14, self.sdk_14)],
        )
        before = fat_macho(
            [
                (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64),
                (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, x86_before),
            ]
        )
        after = fat_macho(
            [
                (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64),
                (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, x86_after),
            ]
        )

        report = macho_diff.compare_macho(before, after)

        self.assertEqual(len(report.semantic_changes), 1)
        change = report.semantic_changes[0]
        self.assertEqual(change.arch.name, "x86_64")
        self.assertEqual(change.command_name, "LC_BUILD_VERSION")
        arch_status = dict(
            (arch.name, arch.deployment_status) for arch in report.architectures
        )
        self.assertEqual(arch_status["x86_64"], "changed")
        self.assertEqual(arch_status["ARM64"], "same")

    def test_legacy_version_min_change_is_deployment_semantic(self):
        before = thin_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            [lc_version_min(0x24, self.macos_13, self.sdk_14)],
        )
        after = thin_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            [lc_version_min(0x24, self.macos_14, self.sdk_14)],
        )

        report = macho_diff.compare_macho(before, after)

        self.assertEqual(len(report.semantic_changes), 1)
        change = report.semantic_changes[0]
        self.assertEqual(change.role, "deployment")
        self.assertEqual(change.command_name, "LC_VERSION_MIN_MACOSX")
        fields = dict((field.name, field) for field in change.fields)
        version = fields.get("minos", fields["version"])
        self.assertEqual(version.before_display, "13.0.0")
        self.assertEqual(version.after_display, "14.0.0")

    def test_build_and_version_min_representation_is_comparable(self):
        before = thin_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            [lc_build_version(1, self.macos_13, self.sdk_14)],
        )
        after = thin_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            [lc_version_min(0x24, self.macos_13, self.sdk_14)],
        )

        report = macho_diff.compare_macho(before, after)

        self.assertEqual(report.removed_basis, [])
        self.assertEqual(len(report.semantic_changes), 1)
        change = report.semantic_changes[0]
        self.assertEqual(change.role, "deployment")
        self.assertEqual([field.name for field in change.fields], ["source_command"])
        self.assertEqual(report.architectures[0].deployment_status, "representation")

    def test_two_changes_in_one_file_have_independent_evidence(self):
        build_before = lc_build_version(1, self.macos_13, self.sdk_14)
        build_after = lc_build_version(1, self.macos_14, 0x000F0000)
        uuid_before = lc_uuid(self.uuid_a)
        uuid_after = lc_uuid(self.uuid_b)

        before = thin_macho(
            CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, [build_before, uuid_before]
        )
        after = thin_macho(
            CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, [build_after, uuid_after]
        )
        report = macho_diff.compare_macho(before, after)

        self.assertEqual(len(report.semantic_changes), 2)
        self.assertEqual(len(set(report.fingerprints)), len(report.changes))
        for change in report.changes:
            self.assertTrue(change.fingerprint)
            self.assertTrue(change.evidence_sha256)
        self.assertFalse(hasattr(report, "file_digest"))

        build_change = [
            change
            for change in report.semantic_changes
            if change.command_name == "LC_BUILD_VERSION"
        ][0]
        build_fields = dict((field.name, field) for field in build_change.fields)
        self.assertEqual(set(build_fields), {"minos", "sdk"})
        self.assertNotEqual(
            build_fields["minos"].before_sha256,
            build_fields["sdk"].before_sha256,
        )
        self.assertEqual(
            len(set(build_change.field_fingerprints)),
            len(build_change.field_fingerprints),
        )

        before_only_build = thin_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            [build_before, lc_uuid(self.uuid_a)],
        )
        after_only_build = thin_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            [build_after, lc_uuid(self.uuid_a)],
        )
        separate = macho_diff.compare_macho(before_only_build, after_only_build)
        self.assertEqual(
            separate.semantic_changes[0].fingerprint, build_change.fingerprint
        )

    def test_report_json_contains_only_local_evidence(self):
        before = thin_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            [lc_build_version(1, self.macos_13, self.sdk_14)],
        )
        after = thin_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            [lc_build_version(1, self.macos_14, self.sdk_14)],
        )
        payload = macho_diff.compare_macho(before, after).to_dict()
        encoded = json.dumps(payload, sort_keys=True)
        self.assertIn("fingerprints", payload)
        self.assertIn("sha256", encoded)
        self.assertNotIn("file_digest", encoded)
        self.assertEqual(payload["summary"]["semantic"], 1)


if __name__ == "__main__":
    unittest.main()
