.PHONY: all sim audit lint latch-check synth clean

IVERILOG ?= iverilog
VVP ?= vvp
PYTHON ?= python3
YOSYS ?= yosys

BUILD := build
RTL := rtl/line_chroma_expander.v
TB := tb/line_chroma_expander_tb.v
SIM := $(BUILD)/line_chroma_expander_tb

all: lint sim audit latch-check

$(BUILD):
	mkdir -p $(BUILD)

$(SIM): $(RTL) $(TB) | $(BUILD)
	$(IVERILOG) -g2012 -Wall -o $@ $(RTL) $(TB)

lint: | $(BUILD)
	$(IVERILOG) -g2012 -Wall -o $(BUILD)/lint_check.out $(RTL) $(TB)

sim: $(SIM)
	$(VVP) $(SIM) > $(BUILD)/sim.log 2>&1
	@grep -E "TB_SUMMARY|TB_METRICS|TB_PASS|TB_FAIL" $(BUILD)/sim.log

audit: sim
	$(PYTHON) tools/audit_output.py > $(BUILD)/audit_stdout.log 2>&1
	@tail -n 8 $(BUILD)/audit_stdout.log

latch-check:
	$(PYTHON) tools/check_latches.py

synth: latch-check
	$(YOSYS) -s synth/line_chroma_expander.ys 2>&1 | tee $(BUILD)/yosys_synth.log

clean:
	rm -rf $(BUILD)
