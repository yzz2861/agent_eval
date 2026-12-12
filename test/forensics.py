import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import pywasm
from pywasm import forensics


class MemoryObserver:
    def __init__(self) -> None:
        self.events = []

    def on_memory_event(self, memory, operation, begin, end, module, extra) -> None:
        self.events.append((operation, begin, end, extra))


class ForensicsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.wasm = forensics.build_probe_wasm()

    def test_shared_binding(self) -> None:
        result = forensics.run_pair(
            self.wasm,
            'shared',
            labels={'A': 'A', 'B': 'B'},
            load_ids={'A': 10, 'B': 20},
            marker_addr=0x180,
            marker_value=0x5A5A0102,
        )
        record = result.as_dict()
        self.assertEqual(record['relation']['verdict'], 'shared')
        self.assertEqual(record['relation']['basis'], 'actual_import_object')
        self.assertTrue(record['relation']['same_store'])
        self.assertTrue(record['relation']['same_address'])
        self.assertTrue(record['relation']['same_object'])
        self.assertTrue(record['marker']['found_in_b'])
        self.assertEqual(record['marker']['b_read_after_grow'], 0x5A5A0102)
        self.assertTrue(record['growth']['observed_in_b'])
        self.assertEqual(record['growth']['a_before_pages'], 1)
        self.assertEqual(record['growth']['a_after_pages'], 2)
        self.assertEqual(record['growth']['b_pages_after'], 2)
        self.assertEqual(record['growth']['extra_region'], [65536, 131072])
        write = [e for e in record['events'] if e['operation'] == 'write' and e['current_instance'] == 'A']
        read = [e for e in record['events'] if e['operation'] == 'read' and e['current_instance'] == 'B']
        grow = [e for e in record['events'] if e['operation'] == 'grow']
        self.assertEqual(write[-1]['interval'], [0x180, 0x184])
        self.assertEqual(read[-1]['interval'], [0x180, 0x184])
        self.assertEqual(grow[-1]['interval'], [65536, 131072])
        self.assertEqual(grow[-1]['before_pages'], 1)
        self.assertEqual(grow[-1]['after_pages'], 2)
        self.assertEqual(record['snapshots']['A']['digest'], record['snapshots']['B']['digest'])

    def test_isolated_binding(self) -> None:
        result = forensics.run_pair(self.wasm, 'isolated', marker_addr=0x240, marker_value=0x11223344)
        record = result.as_dict()
        self.assertEqual(record['relation']['verdict'], 'isolated')
        self.assertFalse(record['relation']['same_store'])
        self.assertFalse(record['relation']['same_object'])
        self.assertFalse(record['marker']['found_in_b'])
        self.assertEqual(record['marker']['b_read_after_grow'], 0)
        self.assertFalse(record['growth']['observed_in_b'])
        self.assertEqual(record['growth']['a_after_pages'], 2)
        self.assertEqual(record['growth']['b_pages_after'], 1)
        self.assertNotEqual(record['snapshots']['A']['digest'], record['snapshots']['B']['digest'])

    def test_duplicate_binding(self) -> None:
        result = forensics.run_pair(self.wasm, 'duplicate_binding', marker_addr=0x300, marker_value=0x0BADF00D)
        record = result.as_dict()
        self.assertEqual(record['relation']['verdict'], 'shared')
        self.assertEqual(record['relation']['via'], 'duplicate_binding')
        self.assertTrue(record['marker']['found_in_b'])
        self.assertTrue(record['growth']['observed_in_b'])
        self.assertNotEqual(record['a']['actual_import']['extern'], record['b']['actual_import']['extern'])
        self.assertEqual(record['a']['actual_import']['address'], record['b']['actual_import']['address'])

    def test_import_name_only_is_indeterminate(self) -> None:
        diagnosis = forensics.diagnose_import_names('host', 'buf', 'host', 'buf')
        self.assertEqual(diagnosis.verdict, 'indeterminate')
        self.assertEqual(diagnosis.basis, 'import_name_only')
        report = forensics.run_matrix(self.wasm, count=1)
        self.assertEqual(report['name_only_example']['verdict'], 'indeterminate')

    def test_matrix_256_and_report_budget(self) -> None:
        report = forensics.run_matrix(self.wasm, count=256, seed=1234)
        summary = report['summary']
        self.assertEqual(summary['pairs'], 256)
        self.assertLess(summary['report_ms'], 250.0)
        self.assertEqual(sum(summary['verdicts'].values()), 256)
        self.assertEqual(summary['verdicts']['indeterminate'], 0)
        for scenario in ('isolated', 'shared', 'duplicate_binding'):
            self.assertGreater(summary['scenarios'][scenario], 0)
        self.assertTrue(all(p['file_sha256'] == report['pairs'][0]['file_sha256'] for p in report['pairs']))
        self.assertTrue(all(p['relation']['verdict'] == 'shared' for p in report['pairs'] if p['scenario'] != 'isolated'))
        self.assertTrue(all(p['relation']['verdict'] == 'isolated' for p in report['pairs'] if p['scenario'] == 'isolated'))
        encoded = json.dumps(report, separators=(',', ':'))
        self.assertLess(len(encoded), 2_000_000)

    def test_evidence_contains_no_linear_memory_payload(self) -> None:
        report = forensics.run_matrix(self.wasm, count=3, seed=5)
        for pair in report['pairs']:
            for snapshot in pair['snapshots'].values():
                self.assertNotIn('data', snapshot)
                self.assertEqual(len(snapshot['digest']), 32)
                self.assertGreaterEqual(snapshot['byte_length'], 65536)
            for event in pair['events']:
                self.assertNotIn('data', event)
                self.assertLessEqual(event['length'], snapshot['byte_length'])
        json.dumps(report)

    def test_relabel_and_reload_order_keep_relation(self) -> None:
        for scenario in ('shared', 'isolated', 'duplicate_binding'):
            check = forensics.check_relabel_stability(self.wasm, scenario)
            self.assertTrue(check['relation_stable'], scenario)
            self.assertTrue(check['marker_stable'], scenario)
            self.assertTrue(check['growth_stable'], scenario)

    def test_same_digest_two_execution_modes(self) -> None:
        comparison = forensics.compare_execution_modes(self.wasm, count=256, seed=77)
        self.assertTrue(comparison['same_file_digest'])
        self.assertEqual(comparison['pairs'], 256)
        self.assertTrue(comparison['summary']['all_checks'])
        for item in comparison['items']:
            expected = item['mixed']['relation'] == 'shared'
            self.assertTrue(item['checks']['marker_only_when_shared'])
            self.assertTrue(item['checks']['extra_page_only_when_shared'])
            self.assertEqual(item['mixed']['marker_in_b'], expected)
            self.assertEqual(item['mixed']['extra_page_in_b'], expected)
            self.assertFalse(item['isolated']['marker_in_b'])
            self.assertFalse(item['isolated']['extra_page_in_b'])

    def test_same_digest_relabeled_executions(self) -> None:
        comparison = forensics.compare_relabeled_executions(self.wasm, count=256, seed=31)
        self.assertEqual(comparison['pairs'], 256)
        self.assertTrue(comparison['summary']['all_checks'])
        self.assertTrue(all(item['same_digest'] for item in comparison['items']))
        self.assertTrue(any(item['first_load_ids'] != item['second_load_ids'] for item in comparison['items']))
        self.assertTrue(all(item['relation_same'] for item in comparison['items']))

    def test_core_memory_hooks_record_intervals_and_growth(self) -> None:
        memory = pywasm.core.MemInst(pywasm.core.MemType(pywasm.core.Limits(1, 4)))
        observer = MemoryObserver()
        memory.observers.append(observer)
        memory.put_u32(0x40, 0xAABBCCDD)
        self.assertEqual(memory.get_u32(0x40), 0xAABBCCDD)
        memory.grow(1)
        self.assertEqual(memory.size, 2)
        self.assertEqual(observer.events[0][0:3], ('write', 0x40, 0x44))
        self.assertEqual(observer.events[1][0:3], ('read', 0x40, 0x44))
        self.assertEqual(observer.events[2][0:3], ('grow', 65536, 131072))
        self.assertEqual(observer.events[2][3]['before_pages'], 1)
        self.assertEqual(observer.events[2][3]['after_pages'], 2)

    def test_file_digest_is_shared(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'probe.wasm'
            path.write_bytes(self.wasm)
            report = forensics.run_matrix(path, count=4, seed=9)
            self.assertEqual(report['file']['bytes'], len(self.wasm))
            self.assertEqual(len(report['file']['sha256']), 64)
            self.assertTrue(all(p['file_sha256'] == report['file']['sha256'] for p in report['pairs']))


if __name__ == '__main__':
    unittest.main()
