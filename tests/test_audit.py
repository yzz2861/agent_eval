import json
import unittest

from msoffcrypto.audit import (
    AuditTrail,
    MemoryEvidenceSource,
    SourceRange,
    SourceTraceError,
    build_voucher,
)


class AuditVoucherTest(unittest.TestCase):
    def setUp(self):
        self.data = bytes(range(40))
        self.source = MemoryEvidenceSource("memo/sample", self.data, [(0, 16), (16, 40)])
        self.trail = AuditTrail([self.source])

    def test_voucher_records_different_stream_positions_and_coverage(self):
        structural = self.trail.open_window("structural_read", "memo/sample", "directory")
        structural.read(8)
        structural.seek(16)
        structural.read(8)
        self.trail.record_operation("structural_read", 0, structural.position)

        content = self.trail.open_window("authorized_content_read", "memo/sample", "body")
        content.seek(12)
        content.read(16)
        self.trail.record_operation("authorized_content_read", 12, content.position)

        voucher = build_voucher(self.trail).as_dict()
        json.dumps(voucher)

        structural_record = voucher["records"][0]
        content_record = voucher["records"][1]
        self.assertEqual(structural_record["stream_position_before"], 0)
        self.assertEqual(structural_record["stream_position_after"], 24)
        self.assertEqual(content_record["stream_position_before"], 12)
        self.assertEqual(content_record["stream_position_after"], 28)

        self.assertEqual(
            voucher["operations"]["structural_read"]["coverage"]["memo/sample"],
            [
                {"start": 0, "end": 8, "length": 8},
                {"start": 16, "end": 24, "length": 8},
            ],
        )
        self.assertEqual(
            voucher["operations"]["authorized_content_read"]["coverage"]["memo/sample"],
            [{"start": 12, "end": 28, "length": 16}],
        )
        self.assertEqual(
            voucher["uncovered_bytes"]["structural_read"]["memo/sample"],
            [(8, 16), (24, 40)],
        )
        self.assertEqual(
            voucher["uncovered_bytes"]["authorized_content_read"]["memo/sample"],
            [(0, 12), (28, 40)],
        )
        self.assertEqual(
            voucher["cross_review"]["structural_read|authorized_content_read"]["memo/sample"],
            [(16, 24)],
        )

    def test_voucher_renders_audit_text_with_same_byte_coordinates(self):
        structural = self.trail.open_window("structural_read", "memo/sample", "directory")
        structural.read(8)
        self.trail.record_operation("structural_read", 0, 8)

        content = self.trail.open_window("authorized_content_read", "memo/sample", "body")
        content.seek(4)
        content.read(8)
        self.trail.record_operation("authorized_content_read", 4, 12)

        text = build_voucher(self.trail).render_text()
        self.assertIn("复核凭证", text)
        self.assertIn("读取 [4:12] body，原始位置 memo/sample:[0:16]", text)
        self.assertIn("structural_read|authorized_content_read / memo/sample: [4:8)", text)

    def test_each_read_keeps_original_source_position(self):
        window = self.trail.open_window("structural_read", "memo/sample", "directory")
        window.read(20)
        self.trail.record_operation("structural_read", 0, 20)
        ranges = self.trail.operations["structural_read"]

        self.assertEqual(ranges[0].source.start, 0)
        self.assertEqual(ranges[0].source.end, 16)
        self.assertEqual(ranges[1].source.start, 16)
        self.assertEqual(ranges[1].source.end, 40)

    def test_source_without_complete_original_position_cannot_be_completed(self):
        with self.assertRaisesRegex(SourceTraceError, "source ranges must be contiguous"):
            MemoryEvidenceSource("incomplete", self.data, [(0, 16), (20, 40)])

        with self.assertRaisesRegex(SourceTraceError, "source ranges must cover"):
            MemoryEvidenceSource("incomplete", self.data, [(0, 32)])

        source = object.__new__(MemoryEvidenceSource)
        source.source_id = "gap"
        source.data = self.data
        source.ranges = (SourceRange("gap", 0, 16), SourceRange("gap", 20, 40))

        with self.assertRaisesRegex(SourceTraceError, "source cannot be completed"):
            source.source_ranges_for_offset(16, 8)

    def test_operation_cannot_be_recorded_without_read_evidence(self):
        self.trail.register_operation("empty_operation")

        with self.assertRaisesRegex(SourceTraceError, "no evidenced reads"):
            self.trail.record_operation("empty_operation", 0, 0)

    def test_cross_source_range_must_have_known_source_trace(self):
        other = MemoryEvidenceSource("memo/other", b"abc", [(0, 3)])
        trail = AuditTrail([self.source, other])
        window = trail.open_window("structural_read", "memo/sample", "directory")
        window.read(4)
        trail.record_operation("structural_read", 0, 4)

        with self.assertRaisesRegex(SourceTraceError, "unknown evidence source"):
            trail.open_window("authorized_content_read", "memo/missing", "body")

    def test_voucher_requires_two_evidenced_operations(self):
        window = self.trail.open_window("structural_read", "memo/sample", "directory")
        window.read(4)
        self.trail.record_operation("structural_read", 0, 4)

        with self.assertRaisesRegex(SourceTraceError, "at least two operations"):
            build_voucher(self.trail)

    def test_operation_record_cannot_be_replaced_silently(self):
        window = self.trail.open_window("structural_read", "memo/sample", "directory")
        window.read(4)
        self.trail.record_operation("structural_read", 0, 4)

        with self.assertRaisesRegex(SourceTraceError, "already has a read record"):
            self.trail.record_operation("structural_read", 0, 4)

    def test_window_closes_with_observed_stream_positions(self):
        structural = self.trail.open_window("structural_read", "memo/sample", "directory")
        structural.read(4)
        structural.close()

        content = self.trail.open_window("authorized_content_read", "memo/sample", "body")
        content.seek(8)
        content.read(4)
        record = content.close()

        self.assertEqual(record.stream_position_before, 8)
        self.assertEqual(record.stream_position_after, 12)
        with self.assertRaisesRegex(SourceTraceError, "already closed"):
            content.read(1)


if __name__ == "__main__":
    unittest.main()
