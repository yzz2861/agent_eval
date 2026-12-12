`timescale 1ns/1ps

// Line-aware YCbCr 4:2:2 to YCbCr 4:4:4 expander.
//
// Each line starts a fresh chroma pairing sequence.  Consecutive input
// chroma samples are paired for two luma pixels.  An odd final pixel keeps
// the component supplied by that pixel and reuses the latest opposite
// component from the same line; if the line has no such component, neutral
// chroma is used.  The two pixel slots are the only buffered pixel records.

module line_chroma_expander #(
    parameter integer DATA_WIDTH = 8,
    parameter [DATA_WIDTH-1:0] NEUTRAL_CHROMA = (1 << (DATA_WIDTH-1))
) (
    input  wire                       clk,
    input  wire                       rst,

    input  wire                       s_valid,
    output wire                       s_ready,
    input  wire [DATA_WIDTH-1:0]      s_y,
    input  wire [DATA_WIDTH-1:0]      s_c,
    input  wire                       s_cr_sel, // 0: s_c is Cb, 1: s_c is Cr
    input  wire                       s_first,
    input  wire                       s_last,

    output reg                        m_valid,
    input  wire                       m_ready,
    output reg  [DATA_WIDTH-1:0]      m_y,
    output reg  [DATA_WIDTH-1:0]      m_cb,
    output reg  [DATA_WIDTH-1:0]      m_cr,
    output reg                        m_first,
    output reg                        m_last,

    output wire [1:0]                 buffered_pixels
);

    localparam SLOT_EMPTY   = 1'b0;
    localparam SLOT_PENDING = 1'b1; // Work slot holds one unpaired input sample.

    reg                         w_valid;
    reg                         w_pair; // SLOT_PENDING or complete queued output.
    reg [DATA_WIDTH-1:0]        w_y;
    reg [DATA_WIDTH-1:0]        w_c;
    reg [DATA_WIDTH-1:0]        w_cb;
    reg [DATA_WIDTH-1:0]        w_cr;
    reg                         w_cr_sel;
    reg                         w_first;
    reg                         w_last;

    reg [DATA_WIDTH-1:0]        line_cb;
    reg [DATA_WIDTH-1:0]        line_cr;
    reg                         line_cb_valid;
    reg                         line_cr_valid;

    wire output_fire = m_valid && m_ready;
    wire input_fire  = s_valid && s_ready;

    // One slot is the output register and one is the rotating work slot.
    // When both are occupied, input is accepted only when the output slot is
    // consumed in the same cycle.
    assign s_ready = !m_valid || !w_valid || output_fire;
    assign buffered_pixels = {1'b0, m_valid} + {1'b0, w_valid};

    // Pair the pending first sample with the current second sample.  The
    // normal 4:2:2 order is Cb then Cr; explicit tags also make the mapping
    // unambiguous for directed edge cases.
    wire [DATA_WIDTH-1:0] pair_cb =
        (w_cr_sel == 1'b0) ? w_c :
        ((s_cr_sel == 1'b0) ? s_c : NEUTRAL_CHROMA);

    wire [DATA_WIDTH-1:0] pair_cr =
        (w_cr_sel == 1'b1) ? w_c :
        ((s_cr_sel == 1'b1) ? s_c : NEUTRAL_CHROMA);

    wire [DATA_WIDTH-1:0] previous_cb =
        (line_cb_valid && !s_first) ? line_cb : NEUTRAL_CHROMA;
    wire [DATA_WIDTH-1:0] previous_cr =
        (line_cr_valid && !s_first) ? line_cr : NEUTRAL_CHROMA;

    wire [DATA_WIDTH-1:0] tail_cb = s_cr_sel ? previous_cb : s_c;
    wire [DATA_WIDTH-1:0] tail_cr = s_cr_sel ? s_c : previous_cr;

    // Latest component values for the current line.  s_first invalidates the
    // previous line's history in the same cycle, before the reset registers
    // take effect.
    always @(posedge clk) begin
        if (rst) begin
            line_cb        <= NEUTRAL_CHROMA;
            line_cr        <= NEUTRAL_CHROMA;
            line_cb_valid  <= 1'b0;
            line_cr_valid  <= 1'b0;
        end else if (input_fire) begin
            if (s_first) begin
                line_cb       <= NEUTRAL_CHROMA;
                line_cr       <= NEUTRAL_CHROMA;
                line_cb_valid <= 1'b0;
                line_cr_valid <= 1'b0;
            end

            if (s_cr_sel == 1'b0) begin
                line_cb       <= s_c;
                line_cb_valid <= 1'b1;
            end else begin
                line_cr       <= s_c;
                line_cr_valid <= 1'b1;
            end
        end
    end

    // Two-slot rotating packet/pixel datapath.  All state is clocked; there
    // are no combinational state loops or inferred latches.
    always @(posedge clk) begin
        if (rst) begin
            m_valid  <= 1'b0;
            m_y      <= {DATA_WIDTH{1'b0}};
            m_cb     <= NEUTRAL_CHROMA;
            m_cr     <= NEUTRAL_CHROMA;
            m_first <= 1'b0;
            m_last   <= 1'b0;

            w_valid  <= 1'b0;
            w_pair   <= SLOT_EMPTY;
            w_y      <= {DATA_WIDTH{1'b0}};
            w_c      <= {DATA_WIDTH{1'b0}};
            w_cb     <= NEUTRAL_CHROMA;
            w_cr     <= NEUTRAL_CHROMA;
            w_cr_sel <= 1'b0;
            w_first  <= 1'b0;
            w_last   <= 1'b0;
        end else if (m_valid && m_ready) begin
            // Output slot is consumed this cycle.
            if (w_valid && !w_pair) begin
                // Work slot contains the next complete output pixel.
                m_valid  <= 1'b1;
                m_y      <= w_y;
                m_cb     <= w_cb;
                m_cr     <= w_cr;
                m_first <= w_first;
                m_last   <= w_last;

                if (input_fire) begin
                    if (s_last) begin
                        w_valid  <= 1'b1;
                        w_pair   <= SLOT_EMPTY;
                        w_y      <= s_y;
                        w_cb     <= tail_cb;
                        w_cr     <= tail_cr;
                        w_first <= s_first;
                        w_last   <= s_last;
                    end else begin
                        w_valid  <= 1'b1;
                        w_pair   <= SLOT_PENDING;
                        w_y      <= s_y;
                        w_c      <= s_c;
                        w_cr_sel <= s_cr_sel;
                        w_first <= s_first;
                        w_last   <= s_last;
                    end
                end else begin
                    w_valid <= 1'b0;
                end
            end else if (w_valid && w_pair) begin
                // Work slot holds the first sample of a pair; the current
                // input is the second sample and completes both pixels.
                if (input_fire) begin
                    m_valid  <= 1'b1;
                    m_y      <= w_y;
                    m_cb     <= pair_cb;
                    m_cr     <= pair_cr;
                    m_first <= w_first;
                    m_last   <= w_last;

                    w_valid  <= 1'b1;
                    w_pair   <= SLOT_EMPTY;
                    w_y      <= s_y;
                    w_cb     <= pair_cb;
                    w_cr     <= pair_cr;
                    w_first <= s_first;
                    w_last   <= s_last;
                end else begin
                    m_valid <= 1'b0;
                end
            end else begin
                // Work slot is empty.
                if (input_fire) begin
                    if (s_last) begin
                        m_valid  <= 1'b1;
                        m_y      <= s_y;
                        m_cb     <= tail_cb;
                        m_cr     <= tail_cr;
                        m_first <= s_first;
                        m_last   <= s_last;
                    end else begin
                        m_valid <= 1'b0;
                        w_valid  <= 1'b1;
                        w_pair   <= SLOT_PENDING;
                        w_y      <= s_y;
                        w_c      <= s_c;
                        w_cr_sel <= s_cr_sel;
                        w_first <= s_first;
                        w_last   <= s_last;
                    end
                end else begin
                    m_valid <= 1'b0;
                end
            end
        end else if (!m_valid) begin
            // Output slot is empty and can receive a completed pixel.
            if (w_valid && !w_pair) begin
                m_valid  <= 1'b1;
                m_y      <= w_y;
                m_cb     <= w_cb;
                m_cr     <= w_cr;
                m_first <= w_first;
                m_last   <= w_last;

                if (input_fire) begin
                    if (s_last) begin
                        w_valid  <= 1'b1;
                        w_pair   <= SLOT_EMPTY;
                        w_y      <= s_y;
                        w_cb     <= tail_cb;
                        w_cr     <= tail_cr;
                        w_first <= s_first;
                        w_last   <= s_last;
                    end else begin
                        w_valid  <= 1'b1;
                        w_pair   <= SLOT_PENDING;
                        w_y      <= s_y;
                        w_c      <= s_c;
                        w_cr_sel <= s_cr_sel;
                        w_first <= s_first;
                        w_last   <= s_last;
                    end
                end else begin
                    w_valid <= 1'b0;
                end
            end else if (w_valid && w_pair) begin
                if (input_fire) begin
                    m_valid  <= 1'b1;
                    m_y      <= w_y;
                    m_cb     <= pair_cb;
                    m_cr     <= pair_cr;
                    m_first <= w_first;
                    m_last   <= w_last;

                    w_valid  <= 1'b1;
                    w_pair   <= SLOT_EMPTY;
                    w_y      <= s_y;
                    w_cb     <= pair_cb;
                    w_cr     <= pair_cr;
                    w_first <= s_first;
                    w_last   <= s_last;
                end
            end else if (input_fire) begin
                if (s_last) begin
                    m_valid  <= 1'b1;
                    m_y      <= s_y;
                    m_cb     <= tail_cb;
                    m_cr     <= tail_cr;
                    m_first <= s_first;
                    m_last   <= s_last;
                end else begin
                    w_valid  <= 1'b1;
                    w_pair   <= SLOT_PENDING;
                    w_y      <= s_y;
                    w_c      <= s_c;
                    w_cr_sel <= s_cr_sel;
                    w_first <= s_first;
                    w_last   <= s_last;
                end
            end
        end else if (!w_valid && input_fire) begin
            // Output is stalled, but the empty work slot accepts one pixel.
            if (s_last) begin
                w_valid  <= 1'b1;
                w_pair   <= SLOT_EMPTY;
                w_y      <= s_y;
                w_cb     <= tail_cb;
                w_cr     <= tail_cr;
                w_first <= s_first;
                w_last   <= s_last;
            end else begin
                w_valid  <= 1'b1;
                w_pair   <= SLOT_PENDING;
                w_y      <= s_y;
                w_c      <= s_c;
                w_cr_sel <= s_cr_sel;
                w_first <= s_first;
                w_last   <= s_last;
            end
        end
    end

endmodule
