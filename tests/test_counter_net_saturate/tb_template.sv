{% extends "lib/tb_base.sv" %}

{% block seq %}
    {% sv_line_anchor %}
    ##1;
    cb.rst <= '0;
    ##1;

    // 8-bit control: incr=10, decr=10, upper=250, lower=5
    cpuif.write('h0, 32'h05_FA_0A_0A);

    // Start at all ones, then let the live limit clamp it to 250.
    cb.hwif_in.counters.count8.hwset <= '1;
    @cb;
    cb.hwif_in.counters.count8.hwset <= '0;
    @cb;
    cpuif.assert_read('hC, 32'h00_00_00_FA, 32'h00_00_00_FF);

    // Move one count below the limit so the +10/-10 pair has an intermediate
    // clamp in the legacy implementation, but not in net mode.
    cpuif.write('h0, 32'h05_FA_01_0A); // decr step = 1
    cb.hwif_in.counters.count8.decr <= '1;
    @cb;
    cb.hwif_in.counters.count8.decr <= '0';
    @cb;
    cpuif.assert_read('hC, 32'h00_00_00_F9, 32'h00_00_00_FF);

    // Same-cycle +1 and -1 pulses: the value must not move.
    cpuif.write('h0, 32'h05_FA_01_01);
    cb.hwif_in.counters.count8.incr <= '1;
    cb.hwif_in.counters.count8.decr <= '1;
    @cb;
    cb.hwif_in.counters.count8.incr <= '0;
    cb.hwif_in.counters.count8.decr <= '0';
    @cb;
    cpuif.assert_read('hC, 32'h00_00_00_F9, 32'h00_00_00_FF);

    // Unequal pair: net +7 from 249 clamps to 250 (legacy would end at 247).
    cpuif.write('h0, 32'h05_FA_03_0A);
    cb.hwif_in.counters.count8.incr <= '1;
    cb.hwif_in.counters.count8.decr <= '1;
    $display("counter_net pulses incr=%0b decr=%0b incr_threshold=%0b decr_threshold=%0b rd=%h",
        cb.hwif_in.counters.count8.incr,
        cb.hwif_in.counters.count8.decr,
        cb.hwif_out.counters.count8.incrthreshold,
        cb.hwif_out.counters.count8.decrthreshold,
        32'h00_00_00_F9);
    @cb;
    cb.hwif_in.counters.count8.incr <= '0;
    cb.hwif_in.counters.count8.decr <= '0';
    @cb;
    cpuif.assert_read('hC, 32'h00_00_00_FA, 32'h00_00_00_FF);
    assert(cb.hwif_out.counters.count8.incrsaturate == 1'b1);
    assert(cb.hwif_out.counters.count8.incrthreshold == 1'b1);
    assert(cb.hwif_out.counters.count8.decrsaturate == 1'b0);
    assert(cb.hwif_out.counters.count8.decrthreshold == 1'b0);

    // Lower a live upper limit below the stored value. The idle counter realigns once.
    cpuif.write('h0, 32'h05_F0_03_0A);
    @cb;
    cpuif.assert_read('hC, 32'h00_00_00_F0, 32'h00_00_00_FF);

    // Restore the limit and test clear precedence over a simultaneous pair.
    cpuif.write('h0, 32'h05_FA_0A_0A);
    cb.hwif_in.counters.count8.incr <= '1;
    cb.hwif_in.counters.count8.decr <= '1;
    cb.hwif_in.counters.count8.hwclr <= '1;
    @cb;
    cb.hwif_in.counters.count8.incr <= '0;
    cb.hwif_in.counters.count8.decr <= '0;
    cb.hwif_in.counters.count8.hwclr <= '0';
    @cb;
    cpuif.assert_read('hC, 32'h00_00_00_00, 32'h00_00_00_FF);

    // 16-bit block: start at the upper limit and verify a cancelling pair.
    cpuif.write('h4, 32'h00_0A_00_0A);
    cpuif.write('h8, 32'h00_05_FF_FA);
    cb.hwif_in.counters.count16.hwset <= '1;
    @cb;
    cb.hwif_in.counters.count16.hwset <= '0;
    @cb;
    cpuif.assert_read('hC, 32'h00_FF_FA_00, 32'h00_FF_FF_FF);

    cb.hwif_in.counters.count16.incr <= '1;
    cb.hwif_in.counters.count16.decr <= '1;
    @cb;
    cb.hwif_in.counters.count16.incr <= '0;
    cb.hwif_in.counters.count16.decr <= '0';
    @cb;
    cpuif.assert_read('hC, 32'h00_FF_FA_00, 32'h00_FF_FF_FF);

    $display("counter_net: count8=%0d count16=%0d incr8_thr=%0b decr8_thr=%0b rd=%h",
        cb.hwif_out.counters.count8.value,
        cb.hwif_out.counters.count16.value,
        cb.hwif_out.counters.count8.incrthreshold,
        cb.hwif_out.counters.count8.decrthreshold,
        32'h00_FF_FA_00);
{% endblock %}
