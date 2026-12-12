`timescale 1ns/1ps
`default_nettype none

module periodic_pause #(
    parameter integer ACTIVE_CYCLES = 67,
    parameter integer PAUSE_CYCLES  = 21
) (
    input  wire clk,
    input  wire reset,
    output reg  read_enable
);

    localparam integer PERIOD_CYCLES = ACTIVE_CYCLES + PAUSE_CYCLES;
    reg [31:0] cycle_count;

    always @(posedge clk) begin
        if (reset) begin
            cycle_count <= 32'd0;
            read_enable <= 1'b1;
        end else if (cycle_count < (ACTIVE_CYCLES - 1)) begin
            cycle_count <= cycle_count + 32'd1;
            read_enable <= 1'b1;
        end else if (cycle_count < (PERIOD_CYCLES - 1)) begin
            cycle_count <= cycle_count + 32'd1;
            read_enable <= 1'b0;
        end else begin
            cycle_count <= 32'd0;
            read_enable <= 1'b1;
        end
    end

endmodule

`default_nettype wire
