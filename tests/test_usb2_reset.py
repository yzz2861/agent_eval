#
# This file is part of LUNA.
#
# Copyright (c) 2024 Great Scott Gadgets <info@greatscottgadgets.com>
# SPDX-License-Identifier: BSD-3-Clause
from luna.gateware.test           import LunaGatewareTestCase, usb_domain_test_case

from luna.gateware.usb.usb2       import USBSpeed
from luna.gateware.usb.usb2.reset import USBResetSequencer
from luna.gateware.interface.utmi     import UTMIOperatingMode, UTMITerminationSelect

class USBResetSequencerTest(LunaGatewareTestCase):
    FRAGMENT_UNDER_TEST = USBResetSequencer

    SYNC_CLOCK_FREQUENCY = None
    USB_CLOCK_FREQUENCY  = 60e6

    def instantiate_dut(self):
        dut = super().instantiate_dut()

        # Test tweak: squish down our delays to speed up sim.
        dut._CYCLES_2P5_MICROSECONDS = 10
        dut._CYCLES_2_MILLISECONDS   = 40
        dut._CYCLES_3_MILLISECONDS   = 400

        return dut


    def initialize_signals(self):

        # Start with a non-reset line-state.
        yield self.dut.line_state.eq(0b01)

    @usb_domain_test_case
    def test_full_speed_reset(self):
        dut = self.dut

        yield from self.advance_cycles(10)

        # Before we detect a reset, we should be at normal FS,
        # and we should be in reset until VBUS is provided.
        self.assertEqual((yield dut.bus_reset),          1)
        self.assertEqual((yield dut.current_speed),      USBSpeed.FULL)
        self.assertEqual((yield dut.operating_mode),     UTMIOperatingMode.NORMAL)
        self.assertEqual((yield dut.termination_select), UTMITerminationSelect.LS_FS_NORMAL)

        # Once we apply VBUS, we should drop out of reset...
        yield dut.vbus_connected.eq(1)
        yield
        self.assertEqual((yield dut.bus_reset), 0)

        # ... and stay that way.
        yield from self.advance_cycles(dut._CYCLES_2P5_MICROSECONDS)
        self.assertEqual((yield dut.bus_reset), 0)

        yield dut.line_state.eq(0)

        # After assertion of SE0, we should remain out of reset for >2.5us, <3ms...
        yield
        self.assertEqual((yield dut.bus_reset), 0)

        # ... we choose to wait for 5us and then we should see a cycle of reset.
        yield from self.advance_cycles(dut._CYCLES_5_MICROSECONDS)
        self.assertEqual((yield dut.bus_reset), 1)

        yield from self.advance_cycles(10)
        yield dut.line_state.eq(0b01)
        yield

        # Finally, we should arrive in HS_DETECT, post-reset.
        self.assertEqual((yield dut.current_speed),      USBSpeed.HIGH)
        self.assertEqual((yield dut.operating_mode),     UTMIOperatingMode.CHIRP)
        self.assertEqual((yield dut.termination_select), UTMITerminationSelect.HS_CHIRP)


    def _enter_chirp(self):
        """ Applies VBUS and drives a bus reset, bringing the DUT into its device chirp. """
        dut = self.dut

        # Apply VBUS; we should drop out of reset.
        yield dut.vbus_connected.eq(1)
        yield
        self.assertEqual((yield dut.bus_reset), 0)

        # Drive SE0 long enough for it to be detected as a bus reset.
        yield dut.line_state.eq(0)
        yield from self.wait_until(dut.bus_reset, timeout=dut._CYCLES_5_MICROSECONDS + 10)

        # Release the bus; we should begin driving our chirp shortly.
        yield dut.line_state.eq(0b01)
        yield from self.wait_until(dut.tx.valid, timeout=20)

        # We should now be in chirp mode, driving our chirp K.
        self.assertEqual((yield dut.tx.valid),          1)
        self.assertEqual((yield dut.operating_mode),     UTMIOperatingMode.CHIRP)
        self.assertEqual((yield dut.termination_select), UTMITerminationSelect.HS_CHIRP)


    def _await_chirp_end(self):
        """ Waits for the device chirp to complete, returning once we're no longer transmitting. """
        for _ in range(self.dut._CYCLES_2_MILLISECONDS + 20):
            if (yield self.dut.tx.valid) == 0:
                return
            yield
        raise RuntimeError("Timeout waiting for device chirp to complete!")


    @usb_domain_test_case
    def test_vbus_lost_at_chirp_start(self):
        dut = self.dut

        yield from self._enter_chirp()

        # Briefly remove VBUS at the start of our chirp, as if the cable were bumped.
        yield dut.vbus_connected.eq(0)
        yield

        # Our transmit output must be released and our reset asserted immediately...
        self.assertEqual((yield dut.tx.valid),  0)
        self.assertEqual((yield dut.bus_reset), 1)

        # ... and our chirp-mode outputs must be cleared within two clocks.
        yield
        self.assertEqual((yield dut.operating_mode),     UTMIOperatingMode.NORMAL)
        self.assertEqual((yield dut.termination_select), UTMITerminationSelect.LS_FS_NORMAL)

        # Restore VBUS after the brief disconnect.
        yield dut.vbus_connected.eq(1)
        yield from self.advance_cycles(5)

        # The aborted session must not resume its stale chirp...
        self.assertEqual((yield dut.tx.valid),       0)
        self.assertEqual((yield dut.operating_mode), UTMIOperatingMode.NORMAL)

        # ... even well after the original chirp would have completed.
        yield from self.advance_cycles(dut._CYCLES_2_MILLISECONDS * 2)
        self.assertEqual((yield dut.tx.valid),          0)
        self.assertEqual((yield dut.operating_mode),     UTMIOperatingMode.NORMAL)
        self.assertEqual((yield dut.termination_select), UTMITerminationSelect.LS_FS_NORMAL)
        self.assertEqual((yield dut.bus_reset),          0)


    @usb_domain_test_case
    def test_vbus_lost_at_chirp_end(self):
        dut = self.dut

        yield from self._enter_chirp()

        # Wait for our device chirp to finish; we should now be awaiting the host's
        # chirp response, but still be in chirp mode.
        yield from self._await_chirp_end()
        self.assertEqual((yield dut.operating_mode),     UTMIOperatingMode.CHIRP)
        self.assertEqual((yield dut.termination_select), UTMITerminationSelect.HS_CHIRP)

        # Briefly remove VBUS at the end of the chirp handshake.
        yield dut.vbus_connected.eq(0)
        yield

        # Our reset must be asserted immediately...
        self.assertEqual((yield dut.bus_reset), 1)

        # ... and our chirp-mode outputs must be cleared within two clocks.
        yield
        self.assertEqual((yield dut.operating_mode),     UTMIOperatingMode.NORMAL)
        self.assertEqual((yield dut.termination_select), UTMITerminationSelect.LS_FS_NORMAL)

        # Restore VBUS; the aborted handshake must not continue.
        yield dut.vbus_connected.eq(1)
        yield from self.advance_cycles(dut._CYCLES_2_MILLISECONDS * 2)
        self.assertEqual((yield dut.tx.valid),          0)
        self.assertEqual((yield dut.operating_mode),     UTMIOperatingMode.NORMAL)
        self.assertEqual((yield dut.termination_select), UTMITerminationSelect.LS_FS_NORMAL)


    @usb_domain_test_case
    def test_vbus_repeated_replug(self):
        dut = self.dut

        # Repeatedly plug and unplug the device; each unplug must abort the session,
        # and each replug must start fresh rather than resuming a stale chirp.
        for _ in range(3):
            yield from self._enter_chirp()

            # Unplug; our transmit and chirp outputs must be dropped promptly.
            yield dut.vbus_connected.eq(0)
            yield
            self.assertEqual((yield dut.tx.valid),  0)
            self.assertEqual((yield dut.bus_reset), 1)
            yield
            self.assertEqual((yield dut.operating_mode),     UTMIOperatingMode.NORMAL)
            self.assertEqual((yield dut.termination_select), UTMITerminationSelect.LS_FS_NORMAL)

            # No stale chirp may continue while we're unplugged.
            yield from self.advance_cycles(dut._CYCLES_2_MILLISECONDS)
            self.assertEqual((yield dut.tx.valid), 0)

            # Replug; we must re-initialize, not resume the previous session.
            yield dut.vbus_connected.eq(1)
            yield from self.advance_cycles(dut._CYCLES_2_MILLISECONDS)
            self.assertEqual((yield dut.tx.valid),          0)
            self.assertEqual((yield dut.operating_mode),     UTMIOperatingMode.NORMAL)
            self.assertEqual((yield dut.termination_select), UTMITerminationSelect.LS_FS_NORMAL)

        # A fresh bus reset after the replugs should start a brand-new chirp.
        yield from self._enter_chirp()


    @usb_domain_test_case
    def test_vbus_lost_during_suspend(self):
        dut = self.dut

        # Apply VBUS and sit idle; after 3ms of idle we should enter suspend.
        yield dut.vbus_connected.eq(1)
        yield from self.wait_until(dut.suspended, timeout=dut._CYCLES_3_MILLISECONDS + 20)

        # Remove VBUS while suspended; we must leave suspend and assert reset.
        yield dut.vbus_connected.eq(0)
        yield
        self.assertEqual((yield dut.bus_reset), 1)
        yield
        self.assertEqual((yield dut.suspended), 0)

        # Restore VBUS; we should be back in our normal, initialized state.
        yield dut.vbus_connected.eq(1)
        yield from self.advance_cycles(10)
        self.assertEqual((yield dut.suspended),       0)
        self.assertEqual((yield dut.bus_reset),       0)
        self.assertEqual((yield dut.operating_mode),  UTMIOperatingMode.NORMAL)


    @usb_domain_test_case
    def test_vbus_unchanged_control(self):
        dut = self.dut

        # Control case: with VBUS continuously connected, our normal reset and
        # chirp timing must be unaffected -- no extra resets or wait windows.
        yield dut.vbus_connected.eq(1)
        yield
        self.assertEqual((yield dut.bus_reset), 0)

        # Drive SE0 and ensure we see exactly one reset strobe, on schedule.
        yield dut.line_state.eq(0)
        yield from self.wait_until(dut.bus_reset, timeout=dut._CYCLES_5_MICROSECONDS + 10)
        yield
        self.assertEqual((yield dut.bus_reset), 0)
        yield dut.line_state.eq(0b01)

        # Our chirp should begin promptly, with only the fixed prepare states in between.
        yield from self.wait_until(dut.tx.valid, timeout=20)

        # ... and it must persist, uninterrupted, for the full chirp window.
        yield from self.advance_cycles(dut._CYCLES_2_MILLISECONDS // 2)
        self.assertEqual((yield dut.tx.valid),          1)
        self.assertEqual((yield dut.operating_mode),     UTMIOperatingMode.CHIRP)
        self.assertEqual((yield dut.termination_select), UTMITerminationSelect.HS_CHIRP)
        self.assertEqual((yield dut.bus_reset),          0)

        # After the normal chirp window, our transmit output should release on its own.
        yield from self._await_chirp_end()
        self.assertEqual((yield dut.operating_mode), UTMIOperatingMode.CHIRP)


    #
    # It would be lovely to have tests that run through each of our reset/suspend
    # cases here; but currently the time it takes run through the relevant delays is
    # prohibitive. :(
    #
