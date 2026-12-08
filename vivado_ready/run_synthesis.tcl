# ==============================================================================
# Vivado Synthesis & Implementation Script for AES-128
# Run from Vivado Tcl Console:
#   cd D:/IIIT-HardSecHackathon/vivado_ready
#   source run_synthesis.tcl
# Or from command line:
#   vivado -mode batch -source run_synthesis.tcl
# ==============================================================================

set SCRIPT_DIR [file normalize [file dirname [info script]]]
puts "==> Running AES-128 Out-of-Context Synthesis in: $SCRIPT_DIR"

# 1. Read Design Files
read_verilog -sv "$SCRIPT_DIR/aes128.sv"
set_property file_type SystemVerilog [get_files "$SCRIPT_DIR/aes128.sv"]
set_property include_dirs "$SCRIPT_DIR" [current_fileset]

# 2. Synthesize in Out-Of-Context Mode (prevents IO pin exhaustion on raw 389-bit bus)
# Target: Xilinx Artix-7 (CW305 / Basys 3 / Nexys 4 DDR)
synth_design -top aes128 -part xc7a35tcsg324-1 -mode out_of_context

# 3. Create Clock Constraint (100 MHz target: period = 10.0 ns)
create_clock -period 10.000 -name clk [get_ports clk]

# 4. Generate Reports
file mkdir "$SCRIPT_DIR/reports"
report_utilization -file "$SCRIPT_DIR/reports/utilization_synth.rpt"
report_timing_summary -file "$SCRIPT_DIR/reports/timing_summary.rpt"
report_power -file "$SCRIPT_DIR/reports/power_summary.rpt"

puts "==> Synthesis Complete! Reports generated in $SCRIPT_DIR/reports/"
