`timescale 1ns/1ps
`default_nettype none

module resample_6_7 (
    input  wire                   clk,
    input  wire                   reset,
    input  wire                   s_valid,
    output wire                   s_ready,
    input  wire [11:0]            s_data,
    output reg                    m_valid,
    input  wire                   m_ready,
    output reg  [11:0]            m_data,
    output reg                    m_last,
    output wire                   done,
    output reg  [7:0]             input_accepted,
    output reg  [7:0]             output_accepted
);

    localparam [1:0] STATE_CAPTURE = 2'd0;
    localparam [1:0] STATE_PRODUCE = 2'd1;
    localparam [1:0] STATE_DONE    = 2'd2;

    localparam [7:0] INPUT_COUNT  = 8'd224;
    localparam [7:0] OUTPUT_COUNT = 8'd192;
    localparam [7:0] SOURCE_STEP  = 8'd7;
    localparam [7:0] OUTPUT_STEP  = 8'd6;

    reg [1:0]  state;
    reg [7:0]  input_index;
    reg [7:0]  output_index;

    reg signed [11:0] sample_memory [0:INPUT_COUNT-1];

    assign s_ready = (state == STATE_CAPTURE);
    assign done    = (state == STATE_DONE);

    function signed [11:0] interpolate;
        input [7:0] index;

        reg [10:0] position_number;
        reg [7:0]  base_index;
        reg [2:0]  phase;
        reg signed [12:0] x0;
        reg signed [12:0] x1;
        reg signed [13:0] delta;
        reg signed [17:0] numerator;
        reg signed [17:0] quotient;

        begin
            position_number = index * SOURCE_STEP;
            base_index      = position_number / OUTPUT_STEP;
            phase           = position_number % OUTPUT_STEP;

            x0    = sample_memory[base_index];
            x1    = sample_memory[base_index + 8'd1];
            delta = x1 - x0;

            numerator = ($signed({1'b0, OUTPUT_STEP}) * x0) +
                        ($signed({1'b0, phase}) * delta);
            quotient  = numerator / $signed({1'b0, OUTPUT_STEP});

            if ((numerator < 0) &&
                ((numerator % $signed({1'b0, OUTPUT_STEP})) != 0)) begin
                quotient = quotient - 18'sd1;
            end

            interpolate = quotient[11:0];
        end
    endfunction

    always @(posedge clk) begin
        if (reset) begin
            state            <= STATE_CAPTURE;
            input_index      <= 8'd0;
            output_index     <= 8'd0;
            input_accepted   <= 8'd0;
            output_accepted  <= 8'd0;
            m_valid          <= 1'b0;
            m_last           <= 1'b0;
            m_data           <= 12'd0;
        end else begin
            case (state)
                STATE_CAPTURE: begin
                    if (s_valid) begin
                        sample_memory[input_index] <= s_data;
                        input_accepted             <= input_accepted + 8'd1;

                        if (input_index == (INPUT_COUNT - 8'd1)) begin
                            state        <= STATE_PRODUCE;
                            input_index  <= 8'd0;
                            output_index <= 8'd0;
                            m_valid      <= 1'b0;
                            m_last       <= 1'b0;
                        end else begin
                            input_index <= input_index + 8'd1;
                        end
                    end
                end

                STATE_PRODUCE: begin
                    if (!m_valid) begin
                        m_data   <= interpolate(output_index);
                        m_valid  <= 1'b1;
                        m_last   <= (output_index == (OUTPUT_COUNT - 8'd1));
                    end else if (m_ready) begin
                        output_accepted <= output_accepted + 8'd1;

                        if (output_index == (OUTPUT_COUNT - 8'd1)) begin
                            m_valid <= 1'b0;
                            m_last  <= 1'b0;
                            state   <= STATE_DONE;
                        end else begin
                            output_index <= output_index + 8'd1;
                            m_data       <= interpolate(output_index + 8'd1);
                            m_last       <= (output_index + 8'd1) ==
                                            (OUTPUT_COUNT - 8'd1);
                        end
                    end
                end

                STATE_DONE: begin
                    m_valid <= 1'b0;
                    m_last  <= 1'b0;
                end

                default: begin
                    state <= STATE_CAPTURE;
                end
            endcase
        end
    end

endmodule

`default_nettype wire
