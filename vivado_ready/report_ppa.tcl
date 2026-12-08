# ==============================================================================
# Vivado Tcl Script: Complete Power, Performance, and Area (PPA) Reporting
#
# Run inside Vivado Tcl Console:
#   cd D:/IIIT-HardSecHackathon/vivado_ready
#   source report_ppa.tcl
# ==============================================================================

set SCRIPT_DIR [file normalize [file dirname [info script]]]
set RPT_DIR "$SCRIPT_DIR/reports"
file mkdir $RPT_DIR

puts "=================================================================="
puts "  STARTING AES-128 PPA GENERATION (AREA, TIMING, POWER)"
puts "=================================================================="

# 1. Check if a design is already open; if not, synthesize out-of-context
if {[catch {current_design} design_name]} {
    puts "--> No open design found. Synthesizing 'aes128' for Xilinx Artix-7..."
    read_verilog -sv "$SCRIPT_DIR/aes128.sv"
    set_property include_dirs "$SCRIPT_DIR" [current_fileset]
    synth_design -top aes128 -part xc7a35tcsg324-1 -mode out_of_context
} else {
    puts "--> Using currently open design: $design_name"
}

# 2. PERFORMANCE (Timing & Frequency Constraints)
puts "--> Defining Timing Clock (100 MHz = 10.0 ns)..."
create_clock -period 10.000 -name clk [get_ports clk]

# ==============================================================================
# 3. AREA REPORTING
# ==============================================================================
puts "--> Generating Area & Utilization Reports..."
# Standard summary utilization
report_utilization -file "$RPT_DIR/area_utilization.rpt"
# Hierarchical utilization (shows area breakdown of submodules/S-Boxes)
report_utilization -hierarchical -file "$RPT_DIR/area_hierarchical.rpt"

# ==============================================================================
# 4. PERFORMANCE & SPEED REPORTING
# ==============================================================================
puts "--> Generating Timing & Speed Reports..."
# Full timing summary (Setup, Hold, Slack, Pulse Width)
report_timing_summary -file "$RPT_DIR/performance_timing_summary.rpt"
# Top critical paths
report_timing -max_paths 10 -nworst 1 -file "$RPT_DIR/performance_critical_paths.rpt"

# ==============================================================================
# 5. POWER REPORTING
# ==============================================================================
puts "--> Generating Power Consumption Reports..."
# Set standard operating conditions for Artix-7
set_operating_conditions -grade commercial -ambient_temp 25.0
# Estimate power (Vectorless or activity-based)
report_power -file "$RPT_DIR/power_summary.rpt" -xpe "$RPT_DIR/power_xpe.xpe"

# ==============================================================================
# 6. EXTRACT & DISPLAY PPA SUMMARY TO CONSOLE
# ==============================================================================
puts "\n=================================================================="
puts "                AES-128 PPA SUMMARY RESULTS"
puts "=================================================================="

# Read Worst Negative Slack (WNS)
set wns [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
set target_period 10.000
set min_period [expr {$target_period - $wns}]
set fmax_mhz [expr {1000.0 / $min_period}]

# Calculate Throughput: 128 bits / (22 cycles * period_in_seconds)
# At Target 100 MHz (period = 10 ns):
set target_tput [expr {128.0 / (22.0 * 10e-9) / 1e6}]
# At Maximum Frequency (fmax):
set max_tput [expr {128.0 * ($fmax_mhz * 1e6 / 22.0) / 1e6}]

puts "--- 1. AREA (Resource Utilization) ---"
puts "  See full report : $RPT_DIR/area_utilization.rpt"
puts "  Hierarchical    : $RPT_DIR/area_hierarchical.rpt"

puts "\n--- 2. PERFORMANCE & SPEED ---"
puts [format "  Target Clock Period : %.3f ns (100.00 MHz)" $target_period]
puts [format "  Worst Setup Slack   : %.3f ns" $wns]
puts [format "  Minimum Clock Period: %.3f ns" $min_period]
puts [format "  Max Frequency (Fmax): %.2f MHz" $fmax_mhz]
puts "  Encryption Latency  : 22 clock cycles"
puts [format "  Throughput @ 100MHz : %.2f Mbps (%.3f Gbps)" $target_tput [expr {$target_tput / 1000.0}]]
puts [format "  Throughput @ Fmax   : %.2f Mbps (%.3f Gbps)" $max_tput [expr {$max_tput / 1000.0}]]

puts "\n--- 3. POWER CONSUMPTION ---"
puts "  See full report : $RPT_DIR/power_summary.rpt"
puts "  XPE Export      : $RPT_DIR/power_xpe.xpe"
puts "=================================================================="
puts "  Reports successfully saved to: $RPT_DIR/"
puts "=================================================================="
