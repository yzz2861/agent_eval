# Line-aware YCbCr 4:2:2 to 4:4:4 Expander

New standalone RTL for the variable-line-width chroma expansion case:

- `rtl/line_chroma_expander.v` — synthesizable Verilog-2001-style RTL.
- `tb/line_chroma_expander_tb.v` — self-checking Icarus testbench and CSV logger.
- `tools/audit_output.py` — independent Python scoreboard and human-readable audit.
- `tools/check_latches.py` — clocking/latch structural audit plus optional Yosys gate.
- `synth/line_chroma_expander.ys` — Yosys synthesis, stat, check, and netlist write.

## Protocol

The slave side accepts one luma pixel and one multiplexed chroma sample per beat:

- `s_y`: luma.
- `s_c`: the chroma component supplied with this pixel.
- `s_cr_sel`: 0 means `s_c` is Cb; 1 means it is Cr.
- `s_first` / `s_last`: line start/end markers aligned with `s_y`.
- `s_valid` / `s_ready`: standard ready/valid handshake.

The master side outputs one complete 4:4:4 pixel per accepted output handshake:
`m_y`, `m_cb`, `m_cr`, `m_first`, and `m_last`,
with registered outputs and `m_valid` / `m_ready` backpressure.

## Required line semantics

- Pairing state is reset for every line at an accepted `s_first`.
- Consecutive chroma samples in a line are paired and duplicated to the two
  corresponding luma positions.
- For an odd final pixel, the component already supplied by that pixel is kept;
  the other component reuses the latest opposite component from the same line.
- If the line has no reusable opposite component, neutral chroma `8'h80` is used.
- Markers travel with their own luma pixel through the two-slot datapath.
- When the downstream stops, the output slot and one work slot retain the pixels;
  `s_ready` deasserts after those slots are occupied, so no pixel or marker is lost.

The regression vector uses 64 consecutive 5-pixel lines (320 pixels) with values
encoded by row and position. A model of the old global parity pairing produces
exactly the reported 192/320 mismatches; the line-reset RTL produces zero.

## Buffering and throughput

The datapath rotates two pixel records:

1. the registered output slot on `m_*`;
2. one work slot that either holds the first sample of a pair or the next complete
   output pixel.

Per-line last-Cb/last-Cr registers are pairing state, not a line frame buffer.
The testbench samples `buffered_pixels` and reports a maximum of 2.

With valid/ready continuously asserted, the 64x5 block has 320 output handshakes
at consecutive 10 ns clock intervals after the initial fill latency.

## Commands and results

Run the complete local flow from the repository root:

    make all

Useful individual targets:

    make lint
    make sim
    make audit
    make latch-check
    make synth   # requires yosys in PATH

Observed results in this workspace:

- Icarus Verilog 13.0 compiles RTL and testbench with `-g2012 -Wall`.
- Simulation: `vectors=380 outputs=380 expected=380 errors=0`, `TB_PASS`.
- Independent audit: `field mismatches=0`, `AUDIT_PASS`.
- Throughput block: `tp_outputs=320`, `tp_gap_errors=0`; every stable output gap is 10 ns.
- Legacy global-parity model: `192/320` mismatches, reproducing the issue.
- Maximum `buffered_pixels`: 2.
- Backpressure/line-change logging: `input_stall_cycles=141` and `output_stall_cycles=174`;
  input stalls occur on the adjacent width 1, 5, 6 rows and line boundaries.
- Latch audit: both `always` blocks are clocked by `posedge clk`; there is no
  `always @*` and no blocking assignment in a sequential block; `LATCH_AUDIT_PASS`.
- Additional sweep with 20 different random-ready LFSR seeds in disposable
  `$TMPDIR` testbench copies: all 20 simulations passed with zero mismatches and
  `max_buffer=2`.

Generated evidence is kept under `build/` (ignored by Git):
`output_audit.csv`, `stall_events.csv`, `audit_report.txt`,
`sim.log`, and `latch_audit.txt`.

The offline evaluation container has Icarus Verilog but no `yosys`/`verilator`
executable and no DNS/network access to install one. The Yosys script is therefore
provided and the synchronous design was checked structurally; running
`make synth` in a Yosys-enabled environment performs the requested synthesis and
`check` gate and writes `build/line_chroma_expander_synth.v`.
