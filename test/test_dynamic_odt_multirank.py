# SPDX-License-Identifier: BSD-2-Clause

import unittest

from migen import *
from litex.gen.sim import run_simulation

from litedram.core.controller import ControllerSettings
from litedram.core.multiplexer import (
    _DynamicODT,
    STEER_NOP,
    STEER_CMD,
    STEER_REQ,
)
from test.common import timeout_generator
from test.test_multiplexer import MultiplexerDUT
from test.test_steerer import SteererDUT


N_PHASES = 2
ODT_HOLD = 3


def active_rank_mask(cs_n, nranks):
    return sum(1 << rank for rank in range(nranks) if ((cs_n >> rank) & 1) == 0)


def expected_odt_windows(records, nranks, hold=ODT_HOLD, target_mask=None):
    ncycles = len(records)
    expected = [[0] * N_PHASES for _ in range(ncycles)]
    for cycle_index, cycle in enumerate(records):
        for phase_index, item in enumerate(cycle):
            write_mask = item["write"]
            dram_clock = cycle_index * N_PHASES + phase_index
            for rank in range(nranks):
                if not (write_mask & (1 << rank)):
                    continue
                if target_mask is not None and not (target_mask & (1 << rank)):
                    continue
                last_clock = min(dram_clock + hold, ncycles * N_PHASES)
                for clock in range(dram_clock, last_clock):
                    expected[clock // N_PHASES][clock % N_PHASES] |= 1 << rank
    if target_mask is not None:
        for cycle in expected:
            for phase_index in range(N_PHASES):
                cycle[phase_index] &= target_mask
    return expected


class DFIRecorder:
    def __init__(self, dut, nranks, hold=ODT_HOLD):
        self.dut     = dut
        self.nranks  = nranks
        self.hold    = hold
        self.records = []
        self.done    = False

    def generator(self):
        tail_cycles = 0
        while True:
            yield
            cycle = []
            for phase in self.dut.dfi.phases:
                odt   = (yield phase.odt)
                cs_n  = (yield phase.cs_n)
                ras_n = (yield phase.ras_n)
                cas_n = (yield phase.cas_n)
                we_n  = (yield phase.we_n)

                selected = active_rank_mask(cs_n, self.nranks)
                write = read = 0
                if ras_n == 1 and cas_n == 0:
                    if we_n == 0:
                        write = selected
                    elif we_n == 1:
                        read = selected
                cycle.append({"odt": odt, "write": write, "read": read})
            self.records.append(cycle)

            if self.done:
                tail_cycles += 1
                if tail_cycles >= self.hold + 2:
                    return


def run_recorded(dut, stimulus, nranks, hold=ODT_HOLD, timeout_cycles=20000):
    recorder = DFIRecorder(dut, nranks, hold=hold)
    run_simulation(dut, [
        recorder.generator(),
        stimulus(recorder),
        timeout_generator(timeout_cycles),
    ])
    return recorder


def wait_cycles(count):
    for _ in range(count):
        yield


def drive_command(driver, kind, bank):
    driver.bank = bank
    if kind == "write":
        yield from driver.write()
    elif kind == "read":
        yield from driver.read()
    else:
        yield from driver.nop()


def directed_stimulus(recorder, nranks):
    dut        = recorder.dut
    cmd        = dut.commands[STEER_CMD]
    req        = dut.commands[STEER_REQ]
    cmd_driver = dut.drivers[STEER_CMD]
    req_driver = dut.drivers[STEER_REQ]
    rankbits   = (nranks - 1).bit_length()

    def bank(rank):
        return rank << (3 - rankbits)

    yield cmd.ready.eq(1)
    yield req.ready.eq(1)

    # One write to rank 0 on DFI phase 0.
    yield dut.steerer.sel[0].eq(STEER_REQ)
    yield dut.steerer.sel[1].eq(STEER_NOP)
    yield from drive_command(req_driver, "write", bank(0))
    yield
    yield from drive_command(req_driver, "nop", bank(0))
    yield from wait_cycles(8)

    # One write to rank 1 on DFI phase 1 in another system cycle.
    yield dut.steerer.sel[0].eq(STEER_NOP)
    yield dut.steerer.sel[1].eq(STEER_REQ)
    yield from drive_command(req_driver, "write", bank(1 % nranks))
    yield
    yield from drive_command(req_driver, "nop", bank(1 % nranks))
    yield from wait_cycles(8)

    # Two writes in one system cycle: phase 0 selects rank 0 through CMD and phase 1
    # selects the last rank through REQ.
    yield dut.steerer.sel[0].eq(STEER_CMD)
    yield dut.steerer.sel[1].eq(STEER_REQ)
    yield from drive_command(cmd_driver, "write", bank(0))
    yield from drive_command(req_driver, "write", bank(nranks - 1))
    yield
    yield from drive_command(cmd_driver, "nop", bank(0))
    yield from drive_command(req_driver, "nop", bank(nranks - 1))
    yield from wait_cycles(12)

    # Two writes to the same rank on the two DFI phases of one system cycle: windows merge.
    yield dut.steerer.sel[0].eq(STEER_CMD)
    yield dut.steerer.sel[1].eq(STEER_REQ)
    yield from drive_command(cmd_driver, "write", bank(0))
    yield from drive_command(req_driver, "write", bank(0))
    yield
    yield from drive_command(cmd_driver, "nop", bank(0))
    yield from drive_command(req_driver, "nop", bank(0))
    yield from wait_cycles(12)

    # Reads on both phases must not create ODT windows.
    yield dut.steerer.sel[0].eq(STEER_CMD)
    yield dut.steerer.sel[1].eq(STEER_REQ)
    yield from drive_command(cmd_driver, "read", bank(0))
    yield from drive_command(req_driver, "read", bank(nranks - 1))
    yield
    yield from drive_command(cmd_driver, "nop", bank(0))
    yield from drive_command(req_driver, "nop", bank(nranks - 1))
    yield from wait_cycles(12)

    # A selected CS with inactive command opcodes is an invalid/NOP command for ODT.
    yield dut.steerer.sel[0].eq(STEER_REQ)
    yield dut.steerer.sel[1].eq(STEER_CMD)
    yield from drive_command(req_driver, "nop", bank(1 % nranks))
    yield from drive_command(cmd_driver, "nop", bank(0))
    yield
    yield from wait_cycles(12)

    recorder.done = True


def controller_stress_stimulus(recorder, groups=128):
    dut    = recorder.dut
    driver = dut.bm_drivers[0]

    for group in range(groups):
        rank = group % 2
        driver.bank = rank << 2  # ba[2] is the rank bit for two ranks.

        yield from driver.write()
        while not (yield dut.bank_machines[0].cmd.ready):
            yield
        yield dut.bank_machines[0].cmd.valid.eq(0)
        yield

        driver.bank = rank << 2
        yield from driver.read()
        while not (yield dut.bank_machines[0].cmd.ready):
            yield
        yield dut.bank_machines[0].cmd.valid.eq(0)
        yield

    recorder.done = True


class TestMultiRankDynamicODT(unittest.TestCase):
    def assert_waveform_matches(self, recorder, nranks, hold=ODT_HOLD, target_mask=None):
        records  = recorder.records
        actual   = [[item["odt"] for item in cycle] for cycle in records]
        expected = expected_odt_windows(records, nranks, hold=hold, target_mask=target_mask)
        if actual != expected:
            for cycle_index, (actual_cycle, expected_cycle) in enumerate(zip(actual, expected)):
                if actual_cycle != expected_cycle:
                    self.fail(
                        f"ODT mismatch at system cycle {cycle_index}: "
                        f"actual={[format(value, f'0{nranks}b') for value in actual_cycle]}, "
                        f"expected={[format(value, f'0{nranks}b') for value in expected_cycle]}"
                    )
        self.assertEqual(actual, expected)

    def test_two_and_four_ranks_hold_three_dram_clocks(self):
        for nranks in (2, 4):
            with self.subTest(nranks=nranks):
                dut = SteererDUT(nranks, 16, N_PHASES, odt_hold=ODT_HOLD)
                recorder = run_recorded(
                    dut,
                    lambda recorder, nranks=nranks: directed_stimulus(recorder, nranks),
                    nranks,
                )
                records = recorder.records
                self.assertGreater(len(records), 40)
                self.assert_waveform_matches(recorder, nranks)

                write_ranks = {
                    item["write"]
                    for cycle in records for item in cycle if item["write"]
                }
                self.assertIn(1, write_ranks)
                self.assertIn(1 << (nranks - 1), write_ranks)

                same_phase_cycle = [
                    cycle_index for cycle_index, cycle in enumerate(records)
                    if cycle[0]["write"] and cycle[1]["write"]
                ]
                self.assertTrue(same_phase_cycle)

                read_count = sum(1 for cycle in records for item in cycle if item["read"])
                self.assertGreaterEqual(read_count, 2)
                self.assertTrue(all(item["odt"] == 0 for cycle in records[-5:] for item in cycle))

    def test_configurable_target_mask(self):
        nranks     = 2
        target_mask = 0b01
        dut = SteererDUT(nranks, 16, N_PHASES,
                         odt_hold=ODT_HOLD, odt_ranks=target_mask)
        recorder = run_recorded(
            dut,
            lambda recorder: directed_stimulus(recorder, nranks),
            nranks,
        )
        self.assert_waveform_matches(recorder, nranks, target_mask=target_mask)
        for cycle in recorder.records:
            for item in cycle:
                self.assertEqual(item["odt"] & 0b10, 0)

    def test_target_configuration_validation(self):
        self.assertIsNone(_DynamicODT._normalize_ranks(None, 4))
        self.assertEqual(_DynamicODT._normalize_ranks(0b101, 4), 0b101)
        self.assertEqual(_DynamicODT._normalize_ranks([0, 2], 4), 0b101)
        with self.assertRaises(ValueError):
            _DynamicODT._normalize_ranks(0b100, 2)
        with self.assertRaises(TypeError):
            _DynamicODT._normalize_ranks("01", 2)

    def test_static_odt_still_drives_all_ranks(self):
        dut = SteererDUT(2, 16, N_PHASES)

        def check():
            yield
            for phase in dut.dfi.phases:
                self.assertEqual((yield phase.odt), 0b11)

        run_simulation(dut, [check()])

    def test_original_single_rank_odth8_window(self):
        dut = SteererDUT(1, 16, N_PHASES, odt_hold=6)
        recorder = run_recorded(
            dut,
            lambda recorder: directed_stimulus(recorder, 1),
            1,
            hold=6,
        )
        self.assertGreater(len(recorder.records), 40)
        self.assert_waveform_matches(recorder, 1, hold=6)
        self.assertTrue(any(item["write"] for cycle in recorder.records for item in cycle))

    def test_controller_settings_wire_multi_rank(self):
        settings = ControllerSettings(
            with_dynamic_odt=True,
            dynamic_odt_hold=ODT_HOLD,
            dynamic_odt_ranks=[0, 1],
        )
        self.assertEqual(settings.dynamic_odt_hold, ODT_HOLD)
        self.assertEqual(settings.dynamic_odt_ranks, [0, 1])

        dut = MultiplexerDUT(
            controller_settings={
                "read_time": 1,
                "write_time": 1,
                "with_bandwidth": False,
                "with_dynamic_odt": True,
                "dynamic_odt_hold": ODT_HOLD,
                "dynamic_odt_ranks": None,
            },
            phy_settings={"nranks": 2, "memtype": "DDR3"},
        )
        dynamic_odt = dut.multiplexer.steerer.dynamic_odt
        self.assertEqual(dynamic_odt.odt_hold, ODT_HOLD)
        self.assertIsNone(dynamic_odt.target_mask)

    def test_128_write_read_switches_keep_phase_cadence(self):
        dut = MultiplexerDUT(
            controller_settings={
                "read_time": 1,
                "write_time": 1,
                "with_bandwidth": False,
                "with_dynamic_odt": True,
                "dynamic_odt_hold": ODT_HOLD,
                "dynamic_odt_ranks": None,
            },
            phy_settings={"nranks": 2, "memtype": "DDR3"},
        )
        recorder = run_recorded(dut, controller_stress_stimulus, 2, timeout_cycles=30000)
        records = recorder.records

        writes = [(t, i, item["write"])
                  for t, cycle in enumerate(records) for i, item in enumerate(cycle)
                  if item["write"]]
        reads = [(t, i, item["read"])
                 for t, cycle in enumerate(records) for i, item in enumerate(cycle)
                 if item["read"]]

        self.assertGreaterEqual(len(writes), 128)
        self.assertGreaterEqual(len(reads), 128)
        self.assertEqual({phase for _, phase, _ in writes}, {dut.settings.phy.wrphase})
        self.assertEqual({phase for _, phase, _ in reads}, {dut.settings.phy.rdphase})
        self.assertEqual(
            {rank_mask for _, _, rank_mask in writes},
            {0b01, 0b10},
        )
        self.assert_waveform_matches(recorder, 2)


if __name__ == "__main__":
    unittest.main()
