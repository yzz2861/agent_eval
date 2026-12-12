`timescale 1ns/1ps
`default_nettype none

module tb_resample_6_7;

    localparam integer INPUT_COUNT  = 224;
    localparam integer OUTPUT_COUNT = 192;

    reg clk = 1'b0;
    always #5 clk = ~clk;

    reg        reset;
    reg        s_valid;
    reg [11:0] s_data;

    wire        cont_s_ready;
    wire        cont_valid;
    wire        cont_last;
    wire        cont_done;
    wire [11:0] cont_data;
    wire [7:0]  cont_input_accepted;
    wire [7:0]  cont_output_accepted;

    wire        stall_s_ready;
    wire        stall_valid;
    wire        stall_last;
    wire        stall_done;
    wire [11:0] stall_data;
    wire [7:0]  stall_input_accepted;
    wire [7:0]  stall_output_accepted;

    reg [31:0] beat;
    always @(posedge clk) begin
        if (reset)
            beat <= 32'd0;
        else
            beat <= beat + 32'd1;
    end

    wire stall_ready;
    periodic_pause #(
        .ACTIVE_CYCLES(67),
        .PAUSE_CYCLES(21)
    ) pause_scheduler (
        .clk(clk),
        .reset(reset),
        .read_enable(stall_ready)
    );

    resample_6_7 dut_continuous (
        .clk(clk),
        .reset(reset),
        .s_valid(s_valid),
        .s_ready(cont_s_ready),
        .s_data(s_data),
        .m_valid(cont_valid),
        .m_ready(1'b1),
        .m_data(cont_data),
        .m_last(cont_last),
        .done(cont_done),
        .input_accepted(cont_input_accepted),
        .output_accepted(cont_output_accepted)
    );

    resample_6_7 dut_stalled (
        .clk(clk),
        .reset(reset),
        .s_valid(s_valid),
        .s_ready(stall_s_ready),
        .s_data(s_data),
        .m_valid(stall_valid),
        .m_ready(stall_ready),
        .m_data(stall_data),
        .m_last(stall_last),
        .done(stall_done),
        .input_accepted(stall_input_accepted),
        .output_accepted(stall_output_accepted)
    );

    reg [11:0] stimulus [0:INPUT_COUNT-1];
    integer stimulus_index;
    initial begin
        for (stimulus_index = 0; stimulus_index < INPUT_COUNT;
             stimulus_index = stimulus_index + 1) begin
            stimulus[stimulus_index] =
                (stimulus_index % 2 == 0) ? 12'h7ff : 12'h801;
        end
    end

    reg [11:0] golden_output [0:OUTPUT_COUNT-1];
    reg [11:0] recovered_output [0:OUTPUT_COUNT-1];
    integer golden_count;
    integer recovered_count;
    integer error_count;
    integer check_index;

    reg [11:0] expected_pattern [0:11];
    initial begin
        expected_pattern[0]  = 12'h7ff;
        expected_pattern[1]  = 12'haab;
        expected_pattern[2]  = 12'h2aa;
        expected_pattern[3]  = 12'h000;
        expected_pattern[4]  = 12'hd55;
        expected_pattern[5]  = 12'h554;
        expected_pattern[6]  = 12'h801;
        expected_pattern[7]  = 12'h554;
        expected_pattern[8]  = 12'hd55;
        expected_pattern[9]  = 12'h000;
        expected_pattern[10] = 12'h2aa;
        expected_pattern[11] = 12'haab;

        golden_count    = 0;
        recovered_count = 0;
        error_count     = 0;

        reset   = 1'b1;
        s_valid = 1'b0;
        s_data  = 12'h000;

        repeat (3) @(posedge clk);
        @(negedge clk);
        reset = 1'b0;

        for (stimulus_index = 0; stimulus_index < INPUT_COUNT;
             stimulus_index = stimulus_index + 1) begin
            s_valid = 1'b1;
            s_data  = stimulus[stimulus_index];
            @(negedge clk);
        end

        s_valid = 1'b0;
    end

    always @(posedge clk) begin
        if (!reset) begin
            if (cont_valid) begin
                golden_output[golden_count] = cont_data;
                golden_count = golden_count + 1;
            end

            if (stall_valid && stall_ready) begin
                recovered_output[recovered_count] = stall_data;
                recovered_count = recovered_count + 1;
            end
        end
    end

    reg [31:0] first_input_cycle;
    reg [31:0] last_input_cycle;
    reg [31:0] last_output_cycle;
    initial begin
        first_input_cycle = 32'd0;
        last_input_cycle  = 32'd0;
        last_output_cycle = 32'd0;
    end

    always @(posedge clk) begin
        if (!reset && s_valid && stall_s_ready) begin
            if (stall_input_accepted == 8'd0)
                first_input_cycle <= beat;
            if (stall_input_accepted == 8'd223)
                last_input_cycle <= beat;
        end

        if (!reset && stall_valid && stall_ready &&
            stall_output_accepted == 8'd191) begin
            last_output_cycle <= beat;
        end
    end

    reg [11:0] held_data;
    reg        hold_captured;
    always @(posedge clk) begin
        if (reset) begin
            held_data     <= 12'h000;
            hold_captured <= 1'b0;
        end else if (stall_valid && !stall_ready) begin
            if (hold_captured && (stall_data !== held_data)) begin
                $error("stalled output changed before receiver accepted it");
                error_count = error_count + 1;
            end
            held_data     <= stall_data;
            hold_captured <= 1'b1;
        end else begin
            hold_captured <= 1'b0;
        end
    end

    initial begin
        wait (reset === 1'b0);
        wait (stall_done === 1'b1);
        #5;

        if (golden_count != OUTPUT_COUNT) begin
            $error("continuous receiver collected %0d outputs, expected 192",
                   golden_count);
            error_count = error_count + 1;
        end

        if (recovered_count != OUTPUT_COUNT) begin
            $error("stalled receiver collected %0d outputs, expected 192",
                   recovered_count);
            error_count = error_count + 1;
        end

        if (cont_output_accepted != 8'd192 ||
            stall_output_accepted != 8'd192) begin
            $error("DUT output counters are %0d/%0d",
                   cont_output_accepted, stall_output_accepted);
            error_count = error_count + 1;
        end

        if (stall_input_accepted != 8'd224) begin
            $error("stalled path accepted %0d inputs, expected 224",
                   stall_input_accepted);
            error_count = error_count + 1;
        end

        for (check_index = 0; check_index < OUTPUT_COUNT;
             check_index = check_index + 1) begin
            if (golden_output[check_index] !==
                expected_pattern[check_index % 12]) begin
                $error("continuous output %0d mismatch: got %h expected %h",
                       check_index, golden_output[check_index],
                       expected_pattern[check_index % 12]);
                error_count = error_count + 1;
            end

            if (recovered_output[check_index] !==
                expected_pattern[check_index % 12]) begin
                $error("stalled output %0d mismatch: got %h expected %h",
                       check_index, recovered_output[check_index],
                       expected_pattern[check_index % 12]);
                error_count = error_count + 1;
            end

            if (golden_output[check_index] !==
                recovered_output[check_index]) begin
                $error("point %0d differs between continuous and stalled runs",
                       check_index);
                error_count = error_count + 1;
            end
        end

        if (last_input_cycle > 32'd1400 ||
            (last_input_cycle - first_input_cycle + 32'd1) > 32'd1400) begin
            $error("224th input arrived at cycle %0d, limit 1400",
                   last_input_cycle);
            error_count = error_count + 1;
        end

        if (last_output_cycle >= 32'd1400) begin
            $error("transfer ended at output cycle %0d", last_output_cycle);
            error_count = error_count + 1;
        end

        $display("cycles: first_input=%0d last_input=%0d last_output=%0d beat=%0d",
                 first_input_cycle, last_input_cycle,
                 last_output_cycle, beat);
        $display("output #11 (1-based) = 0x%h", recovered_output[10]);

        if (error_count == 0) begin
            $display("PASS: 192/192 outputs match; 67/21 stall schedule verified");
            $finish;
        end else begin
            $display("FAIL: %0d check error(s)", error_count);
            $fatal(1);
        end
    end

    initial begin
        #20000;
        $display("FAIL: simulation watchdog timeout");
        $fatal(1);
    end

    initial begin
        $dumpfile("resample_6_7.vcd");
        $dumpvars(0, tb_resample_6_7);
    end

endmodule

`default_nettype wire
