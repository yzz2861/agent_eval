# Stall-safe 6:7 resampler

This directory contains a synthesizable Verilog implementation for the
224-sample, 12-bit alternating test vector. The core maps seven source
positions to six output positions using the rational phase k*7/6 and
floor-rounded linear interpolation. It emits exactly 192 signed 12-bit
outputs.

The output register follows a standard valid/ready handshake. While
m_valid is high and m_ready is low, m_data and m_valid remain unchanged
until the receiver accepts the word. The output index advances only on an
accepted handshake, so the periodic 67-cycle active / 21-cycle pause
schedule cannot change sample order or values.

The self-checking testbench instantiates one continuous receiver with
m_ready tied to 1 and one receiver driven by periodic_pause with
ACTIVE_CYCLES=67 and PAUSE_CYCLES=21. It compares all 192 outputs point by
point and checks the repeating expected pattern:

7FF, AAB, 2AA, 000, D55, 554, 801, 554, D55, 000, 2AA, AAB.

The eleventh output is 12'h2AA, which is +682.

Run the simulation with:

    cd verilog
    ./run_sim.sh

The test reports the measured cycle stamps. For the aligned schedule in the
testbench, the last of 192 outputs is accepted at cycle 479, below the
1400-cycle limit.

The RTL uses only clocked state and registered outputs; there are no
combinational incomplete assignments or inferred latches. Compile the RTL
alone with:

    iverilog -g2012 -Wall -o /dev/null resample_6_7.v periodic_pause.v
