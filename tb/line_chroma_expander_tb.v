`timescale 1ns/1ps

module line_chroma_expander_tb;

    localparam integer DATA_WIDTH = 8;
    localparam integer MAX_PIXELS = 1024;
    localparam integer PHASE_TP = 0;
    localparam integer PHASE_MIX = 1;
    localparam integer PHASE_EDGE = 2;

    reg clk = 1'b0;
    always #5 clk = ~clk;

    reg rst;
    reg s_valid;
    wire s_ready;
    reg [DATA_WIDTH-1:0] s_y;
    reg [DATA_WIDTH-1:0] s_c;
    reg s_cr_sel;
    reg s_first;
    reg s_last;

    wire m_valid;
    reg m_ready;
    wire [DATA_WIDTH-1:0] m_y;
    wire [DATA_WIDTH-1:0] m_cb;
    wire [DATA_WIDTH-1:0] m_cr;
    wire m_first;
    wire m_last;
    wire [1:0] buffered_pixels;

    line_chroma_expander #(
        .DATA_WIDTH(DATA_WIDTH)
    ) dut (
        .clk(clk),
        .rst(rst),
        .s_valid(s_valid),
        .s_ready(s_ready),
        .s_y(s_y),
        .s_c(s_c),
        .s_cr_sel(s_cr_sel),
        .s_first(s_first),
        .s_last(s_last),
        .m_valid(m_valid),
        .m_ready(m_ready),
        .m_y(m_y),
        .m_cb(m_cb),
        .m_cr(m_cr),
        .m_first(m_first),
        .m_last(m_last),
        .buffered_pixels(buffered_pixels)
    );

    integer csv_fd;
    integer stall_fd;
    integer errors;
    integer out_count;
    integer drive_index;
    integer input_stall_cycles;
    integer output_stall_cycles;
    integer max_buffer_level;
    integer tp_outputs;
    integer tp_gap_errors;
    integer last_tp_time;
    integer watchdog_time;

    reg [7:0] in_y [0:MAX_PIXELS-1];
    reg [7:0] in_c [0:MAX_PIXELS-1];
    reg       in_cr_sel [0:MAX_PIXELS-1];
    reg       in_first [0:MAX_PIXELS-1];
    reg       in_last [0:MAX_PIXELS-1];
    integer   in_gap [0:MAX_PIXELS-1];
    integer   in_phase [0:MAX_PIXELS-1];

    reg [7:0] exp_y [0:MAX_PIXELS-1];
    reg [7:0] exp_cb [0:MAX_PIXELS-1];
    reg [7:0] exp_cr [0:MAX_PIXELS-1];
    reg       exp_first [0:MAX_PIXELS-1];
    reg       exp_last [0:MAX_PIXELS-1];
    integer   exp_phase [0:MAX_PIXELS-1];
    integer   exp_row [0:MAX_PIXELS-1];
    integer   exp_col [0:MAX_PIXELS-1];
    integer vector_count;
    integer expected_count;

    reg [15:0] ready_lfsr;
    reg        stall_triggered;
    reg [7:0]  stall_left;

    function [7:0] chroma_value;
        input integer row_id;
        input integer col;
        begin
            if (col[0] == 1'b0)
                chroma_value = 8'h10 + ((row_id * 17 + col) & 8'h3f);
            else
                chroma_value = 8'ha0 + ((row_id * 17 + col) & 8'h3f);
        end
    endfunction

    task add_row;
        input integer phase;
        input integer row_id;
        input integer width;
        input integer special_cr_only;
        integer col;
        reg [7:0] y_value;
        reg [7:0] c_value;
        begin
            for (col = 0; col < width; col = col + 1) begin
                y_value = (8'h20 + row_id * 11 + col * 5) & 8'hff;

                in_y[vector_count]      = y_value;
                in_first[vector_count]   = (col == 0);
                in_last[vector_count]    = (col == width - 1);
                in_phase[vector_count]   = phase;
                in_gap[vector_count]     = (phase == PHASE_TP) ? 0 :
                                           ((col == width - 1) ? 2 : 0);

                if (special_cr_only && (width == 1)) begin
                    c_value                 = 8'h96;
                    in_c[vector_count]      = c_value;
                    in_cr_sel[vector_count] = 1'b1;
                end else begin
                    c_value = chroma_value(row_id, col);
                    in_c[vector_count] = c_value;
                    in_cr_sel[vector_count] = col[0];
                end

                exp_y[expected_count]      = y_value;
                exp_first[expected_count]  = (col == 0);
                exp_last[expected_count]   = (col == width - 1);
                exp_phase[expected_count]  = phase;
                exp_row[expected_count]    = row_id;
                exp_col[expected_count]    = col;

                if (special_cr_only && (width == 1)) begin
                    exp_cb[expected_count] = 8'h80;
                    exp_cr[expected_count] = c_value;
                end else if (col[0] == 1'b0) begin
                    exp_cb[expected_count] = c_value;
                    if (col + 1 < width) begin
                        exp_cr[expected_count] = chroma_value(row_id, col + 1);
                    end else if (col >= 2) begin
                        exp_cr[expected_count] = chroma_value(row_id, col - 1);
                    end else begin
                        exp_cr[expected_count] = 8'h80;
                    end
                end else begin
                    exp_cb[expected_count] = chroma_value(row_id, col - 1);
                    exp_cr[expected_count] = c_value;
                end

                vector_count   = vector_count + 1;
                expected_count = expected_count + 1;
            end
        end
    endtask

    task build_vectors;
        integer row_repeat;
        begin
            vector_count   = 0;
            expected_count = 0;

            // Exact 320-pixel regression: 64 independent 5-pixel lines.
            for (row_repeat = 0; row_repeat < 64; row_repeat = row_repeat + 1)
                add_row(PHASE_TP, row_repeat, 5, 0);

            // Adjacent variable widths 1, 5, 6, with line-boundary idle gaps.
            for (row_repeat = 0; row_repeat < 4; row_repeat = row_repeat + 1) begin
                add_row(PHASE_MIX, 100 + row_repeat * 3 + 0, 1, 0);
                add_row(PHASE_MIX, 100 + row_repeat * 3 + 1, 5, 0);
                add_row(PHASE_MIX, 100 + row_repeat * 3 + 2, 6, 0);
            end

            // Neutral chroma when a one-pixel line supplies only Cr.
            add_row(PHASE_EDGE, 200, 1, 1);
            add_row(PHASE_EDGE, 201, 5, 0);
            add_row(PHASE_EDGE, 202, 6, 0);
        end
    endtask

    initial begin
        csv_fd = $fopen("build/output_audit.csv", "w");
        if (csv_fd == 0) begin
            $display("TB_FAIL: cannot open build/output_audit.csv");
            $finish;
        end
        $fdisplay(csv_fd,
                 "time_ns,out_index,phase,row,col,y,cb,cr,first,last");
        stall_fd = $fopen("build/stall_events.csv", "w");
        if (stall_fd == 0) begin
            $display("TB_FAIL: cannot open build/stall_events.csv");
            $finish;
        end
        $fdisplay(stall_fd, "time_ns,kind,index,phase,row,col");
    end

    // Ready schedule: first 322 outputs are always accepted.  A long
    // downstream stop is then injected, followed by random backpressure.
    always @(posedge clk) begin
        if (rst) begin
            m_ready         <= 1'b0;
            ready_lfsr      <= 16'hACE1;
            stall_triggered <= 1'b0;
            stall_left      <= 8'd0;
        end else begin
            ready_lfsr <= {ready_lfsr[14:0],
                           ready_lfsr[15] ^ ready_lfsr[13] ^
                           ready_lfsr[12] ^ ready_lfsr[10]};

            if (stall_left != 8'd0) begin
                stall_left <= stall_left - 8'd1;
                m_ready    <= 1'b0;
            end else if (!stall_triggered && (out_count >= 322)) begin
                stall_triggered <= 1'b1;
                stall_left      <= 8'd28;
                m_ready         <= 1'b0;
            end else if (out_count < 322) begin
                m_ready <= 1'b1;
            end else begin
                m_ready <= (ready_lfsr[4:0] < 5'd11);
            end
        end
    end

    always @(posedge clk) begin
        if (!rst) begin
            if ((s_valid === 1'b1) && (s_ready === 1'b0))
                begin
                    input_stall_cycles = input_stall_cycles + 1;
                    $fdisplay(stall_fd, "%0d,input,%0d,%0d,%0d,%0d",
                              $time, drive_index, in_phase[drive_index],
                              exp_row[drive_index], exp_col[drive_index]);
                end
            if ((m_valid === 1'b1) && (m_ready === 1'b0))
                begin
                    output_stall_cycles = output_stall_cycles + 1;
                    $fdisplay(stall_fd, "%0d,output,%0d,%0d,%0d,%0d",
                              $time, out_count, exp_phase[out_count],
                              exp_row[out_count], exp_col[out_count]);
                end
            if (buffered_pixels > max_buffer_level)
                max_buffer_level = buffered_pixels;
        end
    end

    always @(posedge clk) begin
        if (!rst && (m_valid === 1'b1) && (m_ready === 1'b1)) begin
            if (out_count >= expected_count) begin
                $display("TB_FAIL: unexpected output %0d", out_count);
                errors = errors + 1;
            end else begin
                if ((m_y !== exp_y[out_count]) ||
                    (m_cb !== exp_cb[out_count]) ||
                    (m_cr !== exp_cr[out_count]) ||
                    (m_first !== exp_first[out_count]) ||
                    (m_last !== exp_last[out_count])) begin
                    $display("TB_MISMATCH idx=%0d time=%0t phase=%0d row=%0d col=%0d",
                             out_count, $time, exp_phase[out_count],
                             exp_row[out_count], exp_col[out_count]);
                    $display("  got  y=%02x cb=%02x cr=%02x first=%b last=%b",
                             m_y, m_cb, m_cr, m_first, m_last);
                    $display("  exp  y=%02x cb=%02x cr=%02x first=%b last=%b",
                             exp_y[out_count], exp_cb[out_count],
                             exp_cr[out_count], exp_first[out_count],
                             exp_last[out_count]);
                    errors = errors + 1;
                end

                $fdisplay(csv_fd,
                          "%0d,%0d,%0d,%0d,%0d,%02x,%02x,%02x,%0d,%0d",
                          $time, out_count, exp_phase[out_count],
                          exp_row[out_count], exp_col[out_count],
                          m_y, m_cb, m_cr, m_first, m_last);

                if (exp_phase[out_count] == PHASE_TP) begin
                    if (tp_outputs == 0) begin
                        last_tp_time = $time;
                    end else if (($time - last_tp_time) != 10) begin
                        tp_gap_errors = tp_gap_errors + 1;
                        $display("TB_TP_GAP idx=%0d dt=%0t",
                                 out_count, $time - last_tp_time);
                    end
                    last_tp_time = $time;
                    tp_outputs = tp_outputs + 1;
                end

                out_count = out_count + 1;
            end
        end
    end

    initial begin
        errors = 0;
        out_count = 0;
        input_stall_cycles = 0;
        output_stall_cycles = 0;
        max_buffer_level = 0;
        tp_outputs = 0;
        tp_gap_errors = 0;
        last_tp_time = 0;

        rst = 1'b1;
        s_valid = 1'b0;
        s_y = {DATA_WIDTH{1'b0}};
        s_c = {DATA_WIDTH{1'b0}};
        s_cr_sel = 1'b0;
        s_first = 1'b0;
        s_last = 1'b0;

        repeat (4) @(posedge clk);
        @(negedge clk);
        rst = 1'b0;

        build_vectors();
        if (vector_count != expected_count) begin
            $display("TB_FAIL: vector/expected count mismatch");
            $finish;
        end

        @(negedge clk);
        for (drive_index = 0;
             drive_index < vector_count;
             drive_index = drive_index + 1) begin
            s_valid  = 1'b1;
            s_y      = in_y[drive_index];
            s_c      = in_c[drive_index];
            s_cr_sel = in_cr_sel[drive_index];
            s_first  = in_first[drive_index];
            s_last   = in_last[drive_index];

            @(posedge clk);
            while (s_ready !== 1'b1)
                @(posedge clk);

            @(negedge clk);
            if (in_gap[drive_index] > 0) begin
                s_valid = 1'b0;
                repeat (in_gap[drive_index])
                    @(negedge clk);
            end
        end
        s_valid = 1'b0;

        wait (out_count == expected_count);
        repeat (40) @(posedge clk);

        $fclose(csv_fd);
        $fclose(stall_fd);
        $display("TB_SUMMARY vectors=%0d outputs=%0d expected=%0d errors=%0d",
                 vector_count, out_count, expected_count, errors);
        $display("TB_METRICS tp_outputs=%0d tp_gap_errors=%0d max_buffer=%0d input_stalls=%0d output_stalls=%0d",
                 tp_outputs, tp_gap_errors, max_buffer_level,
                 input_stall_cycles, output_stall_cycles);

        if ((errors == 0) && (out_count == expected_count) &&
            (tp_outputs == 320) && (tp_gap_errors == 0) &&
            (max_buffer_level <= 2) && (input_stall_cycles > 0)) begin
            $display("TB_PASS");
            $finish;
        end

        $display("TB_FAIL");
        $finish;
    end

    initial begin
        watchdog_time = 0;
        #1_000_000;
        $display("TB_TIMEOUT outputs=%0d expected=%0d", out_count, expected_count);
        if (csv_fd != 0)
            $fclose(csv_fd);
        if (stall_fd != 0)
            $fclose(stall_fd);
        $finish;
    end

endmodule
