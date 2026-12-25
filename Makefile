# make            run every test with Verilator
# make run TEST=parser_random_test SEED=7
# make questa TEST=parser_random_test
#
# Verilator 5.054 or newer. It needs UVM_HOME: a checkout of https://github.com/chipsalliance/uvm-verilator
# Questa brings its own UVM library.

UVM_HOME ?= ../uvm-verilator
TEST     ?= parser_random_test
SEED     ?= 1
TESTS    := parser_random_test parser_length_test parser_vector_test parser_throughput_test \
            parser_backpressure_test parser_reset_test parser_long_test

RTL := rtl/packet_parser_pkg.sv rtl/axis_packet_parser.sv
TB  := tb/parser_if.sv tb/parser_test_pkg.sv tb/tb_top.sv
INC := $(wildcard tb/*.svh)

.PHONY: all run questa clean

all: obj_dir/sim
	@for t in $(TESTS); do $(MAKE) -s run TEST=$$t SEED=$(SEED) || exit 1; done

obj_dir/sim: $(RTL) $(TB) $(INC)
	verilator --binary --timing --assert -j 0 -Wno-fatal -Wno-lint -Wno-style \
	  +define+UVM_NO_DPI +incdir+$(UVM_HOME)/src +incdir+tb --timescale 1ns/1ps \
	  --top-module tb_top -o sim $(UVM_HOME)/src/uvm_pkg.sv $(RTL) $(TB)

run: obj_dir/sim
	@./obj_dir/sim +UVM_TESTNAME=$(TEST) +verilator+seed+$(SEED) > obj_dir/$(TEST).log 2>&1; \
	grep -E '^UVM_(INFO|ERROR).*\[(SCB|COV|VEC|TEST|MON)\]|^TEST|%Error' obj_dir/$(TEST).log | head -20; \
	grep -q '^TEST PASSED' obj_dir/$(TEST).log

questa:
	vlog -sv +incdir+tb $(RTL) $(TB)
	vsim -c tb_top +UVM_TESTNAME=$(TEST) -sv_seed $(SEED) -do "run -all; quit"

clean:
	rm -rf obj_dir work transcript *.wlf
