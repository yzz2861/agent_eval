HDLDIR = ../../../
PYTHON = python3

CMD = PYTHONPATH=$(HDLDIR) $(PYTHON)

core_tb:
	$(CMD) core_tb.py

fixed_timing_line_buffer_tb:
	$(CMD) fixed_timing_line_buffer_tb.py

fixed_timing_reference_sim:
	$(PYTHON) fixed_timing_reference_sim.py

clean:
	rm -rf *.vcd

.PHONY: clean core_tb fixed_timing_line_buffer_tb fixed_timing_reference_sim
