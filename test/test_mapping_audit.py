# This file is a unit test for volatility3.framework.analysis.mappingaudit.

import unittest

from volatility3.framework import exceptions
from volatility3.framework.analysis import mappingaudit

PAGE_SIZE = 0x1000


class StandInLayer:
    """Minimal memory-layer double used to control page acquisition.

    Only the pages handed to the constructor are "captured"; every other
    address behaves like an unacquired (paged out / missing) page.
    """

    page_size = PAGE_SIZE

    def __init__(self, acquired_pages):
        self._acquired = set(acquired_pages)

    def is_valid(self, offset, length=1):
        return all(
            (addr - (addr % self.page_size)) in self._acquired
            for addr in range(offset, offset + length)
        )

    def read(self, offset, length, pad=False):
        if not self.is_valid(offset, length):
            raise exceptions.InvalidAddressException("standin", offset)
        return b"\xcc" * length


def _vad(start, end, protection, **kwargs):
    kwargs.setdefault("source", f"vad@0x{start:x}")
    return mappingaudit.VadRecord(start=start, end=end, protection=protection, **kwargs)


def _ranges(findings, risk):
    return sorted(
        (finding.start, finding.end) for finding in findings if finding.risk is risk
    )


class TestMappingAudit(unittest.TestCase):
    def test_module_spanning_multiple_vads(self):
        """A module declared across two VADs: only the RWX VAD is flagged."""
        modules = [mappingaudit.ModuleRange("ntdll.dll", 0x1000, 0x3FFF)]
        vads = [
            _vad(0x1000, 0x1FFF, "PAGE_EXECUTE_READ"),
            _vad(0x2000, 0x3FFF, "PAGE_EXECUTE_READWRITE"),
        ]
        layer = StandInLayer([0x1000, 0x2000, 0x3000])

        findings = mappingaudit.audit_mappings(vads, modules, layer)

        changes = [
            f
            for f in findings
            if f.risk is mappingaudit.MappingRisk.IN_IMAGE_PROTECTION_CHANGE
        ]
        self.assertEqual(len(changes), 1)
        self.assertEqual((changes[0].start, changes[0].end), (0x2000, 0x3FFF))
        self.assertEqual(changes[0].source, "module:ntdll.dll")
        self.assertEqual(changes[0].protection, "PAGE_EXECUTE_READWRITE")
        fact_sources = {fact.source for fact in changes[0].facts}
        self.assertIn("vad@0x2000", fact_sources)
        self.assertIn("module:ntdll.dll", fact_sources)
        self.assertEqual(
            _ranges(findings, mappingaudit.MappingRisk.PRIVATE_EXECUTABLE), []
        )
        self.assertEqual(
            _ranges(findings, mappingaudit.MappingRisk.INSUFFICIENT_EVIDENCE),
            [],
        )

    def test_partially_missing_pages_in_private_vad(self):
        """Only acquired pages of a private RWX VAD may be called private-exec."""
        vads = [
            _vad(
                0x500000,
                0x502FFF,
                "PAGE_EXECUTE_READWRITE",
                tag="VadS",
                private_memory=True,
            )
        ]
        layer = StandInLayer([0x501000])

        findings = mappingaudit.audit_mappings(vads, [], layer)

        self.assertEqual(
            _ranges(findings, mappingaudit.MappingRisk.PRIVATE_EXECUTABLE),
            [(0x501000, 0x501FFF)],
        )
        self.assertEqual(
            _ranges(findings, mappingaudit.MappingRisk.INSUFFICIENT_EVIDENCE),
            [(0x500000, 0x500FFF), (0x502000, 0x502FFF)],
        )
        for finding in findings:
            if finding.risk is mappingaudit.MappingRisk.INSUFFICIENT_EVIDENCE:
                self.assertIn("not acquired", finding.explanation)

    def test_unacquired_executable_vad_is_never_hidden_code(self):
        """A fully unacquired RWX VAD yields insufficient evidence only."""
        vads = [_vad(0x900000, 0x901FFF, "PAGE_EXECUTE_READWRITE")]

        findings = mappingaudit.audit_mappings(vads, [], layer=None)

        self.assertEqual(
            _ranges(findings, mappingaudit.MappingRisk.PRIVATE_EXECUTABLE), []
        )
        self.assertEqual(
            _ranges(findings, mappingaudit.MappingRisk.INSUFFICIENT_EVIDENCE),
            [(0x900000, 0x900FFF), (0x901000, 0x901FFF)],
        )

    def test_overlapping_module_declarations(self):
        """Overlapping modules each explain the shared range independently."""
        modules = [
            mappingaudit.ModuleRange("alpha.dll", 0x2000, 0x4FFF, True),
            mappingaudit.ModuleRange("beta.dll", 0x3000, 0x5FFF, False),
        ]
        vads = [_vad(0x2000, 0x5FFF, "PAGE_EXECUTE_READWRITE")]
        layer = StandInLayer([0x2000, 0x3000, 0x4000, 0x5000])

        findings = mappingaudit.audit_mappings(vads, modules, layer)

        changes = [
            f
            for f in findings
            if f.risk is mappingaudit.MappingRisk.IN_IMAGE_PROTECTION_CHANGE
        ]
        by_source = {}
        for finding in changes:
            by_source.setdefault(finding.source, []).append(
                (finding.start, finding.end)
            )
        # alpha.dll is flagged only because the mapping is writable+executable
        self.assertEqual(by_source["module:alpha.dll"], [(0x2000, 0x4FFF)])
        # beta.dll is flagged for writability and for being non-executable
        self.assertEqual(by_source["module:beta.dll"], [(0x3000, 0x5FFF)])
        beta = [f for f in changes if f.source == "module:beta.dll"][0]
        self.assertIn("non-executable", beta.explanation)
        # the shared range 0x3000-0x4FFF is explained by both sources
        shared = [f.source for f in changes if f.start <= 0x3000 and f.end >= 0x4FFF]
        self.assertEqual(sorted(shared), ["module:alpha.dll", "module:beta.dll"])
        # every part of the VAD is claimed by a module: no private findings
        self.assertEqual(
            _ranges(findings, mappingaudit.MappingRisk.PRIVATE_EXECUTABLE), []
        )

    def test_missing_pages_inside_module_reported_per_module(self):
        """Unacquired image pages are insufficient evidence, not tampering."""
        modules = [mappingaudit.ModuleRange("core.dll", 0x1000, 0x2FFF)]
        vads = [_vad(0x1000, 0x2FFF, "PAGE_EXECUTE_READ")]
        layer = StandInLayer([0x1000, 0x2000])

        findings = mappingaudit.audit_mappings(vads, modules, layer)
        self.assertEqual(findings, [])

        layer = StandInLayer([0x1000])
        findings = mappingaudit.audit_mappings(vads, modules, layer)
        self.assertEqual(
            _ranges(findings, mappingaudit.MappingRisk.INSUFFICIENT_EVIDENCE),
            [(0x2000, 0x2FFF)],
        )
        self.assertEqual(
            _ranges(findings, mappingaudit.MappingRisk.IN_IMAGE_PROTECTION_CHANGE),
            [],
        )

    def test_non_executable_vads_are_ignored(self):
        vads = [_vad(0x1000, 0x1FFF, "PAGE_READWRITE")]
        findings = mappingaudit.audit_mappings(vads, [], layer=None)
        self.assertEqual(findings, [])

    def test_review_output_explains_every_finding(self):
        """The review text must carry range, source, protection and facts."""
        modules = [mappingaudit.ModuleRange("beta.dll", 0x3000, 0x3FFF, False)]
        vads = [
            _vad(0x3000, 0x3FFF, "PAGE_EXECUTE_READWRITE"),
            _vad(0x800000, 0x800FFF, "PAGE_EXECUTE_READ"),
        ]
        layer = StandInLayer([0x3000])

        findings = mappingaudit.audit_mappings(vads, modules, layer)
        report = mappingaudit.review_findings(findings)

        for finding in findings:
            self.assertIn(finding.risk.value, report)
            self.assertIn(f"0x{finding.start:x}-0x{finding.end:x}", report)
            self.assertIn(f"source={finding.source}", report)
            self.assertIn(f"protection={finding.protection}", report)
            self.assertIn(finding.explanation, report)
            for fact in finding.facts:
                self.assertIn(f"fact({fact.source}): {fact.detail}", report)
        # the unacquired private page must read as insufficient evidence
        self.assertIn("insufficient-evidence", report)
        self.assertIn("0x800000-0x800fff", report)


if __name__ == "__main__":
    unittest.main()
