#!/usr/bin/env python3
#
# Copyright (c) 2021 Hans Baier <hansfbaier@gmail.com>
# SPDX-License-Identifier: CERN-OHL-W-2.0
#
"""Encode a stream of bits to NRZI"""

import random

from amaranth import Elaboratable, Signal, Module, Mux

from ..test import GatewareTestCase, sync_test_case

class NRZIEncoder(Elaboratable):
    """
    Converts a synchronous stream of bits into a NRZI encoded stream.

    The output line only changes its level for input bits which are
    actually accepted (valid_in high). While valid_in is low (a gap or
    pause in the transmission) nrzi_out holds its level, no matter what
    data_in is, so the receiver keeps the phase and can reconstruct the
    data steps with the previous polarity once the transmission resumes.

    valid_in defaults to 1 and restart_in defaults to 0, so leaving them
    unconnected reproduces the legacy gapless encoding cycle for cycle.

    restart_in starts a new frame with a defined phase: on the next
    clock edge nrzi_out is forced to the frame start level (low). If a
    valid data bit arrives in the same cycle, it is applied relative to
    that fresh start level, i.e. a valid 1 toggles the line high and a
    valid 0 keeps it low.

    The output is registered, so the line state resulting from an input
    bit is determined by the next clock edge at the latest. Only a
    single state bit is stored; no frame buffering is needed.
    """

    def __init__(self):
        self.nrzi_out   = Signal()
        self.data_in    = Signal()
        self.valid_in   = Signal(reset=1)
        self.restart_in = Signal()

    def elaborate(self, platform) -> Module:
        """ build the module """
        m = Module()

        with m.If(self.restart_in):
            # re-phase to the frame start level (low); a coincident
            # valid bit is encoded relative to that fresh level
            m.d.sync += self.nrzi_out.eq(self.valid_in & self.data_in)
        with m.Elif(self.valid_in):
            m.d.sync += self.nrzi_out.eq(
                            Mux(self.data_in,
                                ~self.nrzi_out,
                                self.nrzi_out))

        return m


class NRZIEncoderTest(GatewareTestCase):
    FRAGMENT_UNDER_TEST = NRZIEncoder
    FRAGMENT_ARGUMENTS = {}

    def initialize_signals(self):
        yield self.dut.data_in.eq(0)

    @staticmethod
    def step(state, data, valid, restart):
        """ reference model: returns the line state after the next clock edge """
        if restart:
            return 1 if (valid and data) else 0
        if valid:
            return state ^ data
        return state

    @sync_test_case
    def test_gapless_matches_legacy(self):
        """ legacy use (valid_in/restart_in left unconnected) must be
            bit-identical to the old encoder, cycle for cycle """
        dut = self.dut
        rng = random.Random(0x1E6AC1)
        state = 0
        for _ in range(256):
            bit = rng.randint(0, 1)
            yield dut.data_in.eq(bit)
            yield
            state ^= bit # legacy model: toggle on 1, hold on 0
            self.assertEqual((yield dut.nrzi_out), state)

    @sync_test_case
    def test_gapped_vectors(self):
        """ 128 vectors with random gaps: every valid bit is accepted on
            its clock, the line state is determined one clock later and
            the receiver can reconstruct each bit from the held phase """
        dut = self.dut
        rng = random.Random(0xFEED)
        state = 0
        for _ in range(128):
            length = rng.randint(8, 24)
            bits   = [rng.randint(0, 1) for _ in range(length)]
            valids = [rng.randint(0, 1) for _ in range(length)]
            recovered = []
            for bit, valid in zip(bits, valids):
                yield dut.data_in.eq(bit)
                yield dut.valid_in.eq(valid)
                yield
                previous = state
                state = self.step(state, bit, valid, restart=0)
                self.assertEqual((yield dut.nrzi_out), state)
                if valid:
                    # receiver side: a level change decodes a 1, no change a 0
                    recovered.append(state ^ previous)
            # insert a gap between frames; the line must hold its level
            yield dut.valid_in.eq(0)
            yield dut.data_in.eq(1)
            for _ in range(rng.randint(1, 4)):
                yield
                self.assertEqual((yield dut.nrzi_out), state)
            self.assertEqual(recovered, [b for b, v in zip(bits, valids) if v])

    @sync_test_case
    def test_valid_one_then_invalid_ones(self):
        """ a valid 1 toggles once; a data line stuck at 1 during the
            following gap must not toggle the line again """
        dut = self.dut
        yield dut.data_in.eq(1)
        yield dut.valid_in.eq(1)
        yield
        self.assertEqual((yield dut.nrzi_out), 1)
        yield dut.valid_in.eq(0)
        yield dut.data_in.eq(1)
        for _ in range(8):
            yield
            self.assertEqual((yield dut.nrzi_out), 1)

    @sync_test_case
    def test_consecutive_valid_zeros(self):
        """ consecutive valid 0 bits hold the current level """
        dut = self.dut
        yield dut.data_in.eq(1)
        yield dut.valid_in.eq(1)
        yield
        self.assertEqual((yield dut.nrzi_out), 1)
        yield dut.data_in.eq(0)
        for _ in range(8):
            yield
            self.assertEqual((yield dut.nrzi_out), 1)

    @sync_test_case
    def test_restart_rephase_and_overlap(self):
        """ restart_in re-phases a new frame to the start level; a state
            change overlapping the restart is applied to the fresh phase """
        dut = self.dut
        # move the line high first
        yield dut.data_in.eq(1)
        yield dut.valid_in.eq(1)
        yield
        self.assertEqual((yield dut.nrzi_out), 1)
        # restart with no valid data: forced to the start level
        yield dut.restart_in.eq(1)
        yield dut.valid_in.eq(0)
        yield
        self.assertEqual((yield dut.nrzi_out), 0)
        # restart overlapping a valid 1: toggles from the fresh start level
        yield dut.data_in.eq(1)
        yield dut.valid_in.eq(1)
        yield
        self.assertEqual((yield dut.nrzi_out), 1)
        # restart overlapping a valid 0: stays at the start level
        yield dut.data_in.eq(0)
        yield
        self.assertEqual((yield dut.nrzi_out), 0)
        # after release, normal encoding resumes from the new phase
        yield dut.restart_in.eq(0)
        yield dut.data_in.eq(1)
        yield
        self.assertEqual((yield dut.nrzi_out), 1)

    @sync_test_case
    def test_hold_after_stop(self):
        """ once the transmission stops, the last level is held
            indefinitely, whatever data_in does """
        dut = self.dut
        yield dut.data_in.eq(1)
        yield dut.valid_in.eq(1)
        yield
        yield
        self.assertEqual((yield dut.nrzi_out), 0)
        yield dut.valid_in.eq(0)
        for bit in (1, 0, 1, 1, 0, 1):
            yield dut.data_in.eq(bit)
            yield
            self.assertEqual((yield dut.nrzi_out), 0)
