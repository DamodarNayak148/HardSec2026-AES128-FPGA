# ==============================================================================
# Vivado Simulation Automation Script for AES-128 (FIPS 197)
# Run from Vivado Tcl Console:
#   cd D:/IIIT-HardSecHackathon/vivado_ready
#   source run_simulation.tcl
# Or from command line:
#   vivado -mode batch -source run_simulation.tcl
# ==============================================================================

set SCRIPT_DIR [file normalize [file dirname [info script]]]
puts "==> Running AES-128 Simulation in: $SCRIPT_DIR"

# 1. Create a lightweight temporary project
create_project -force -part xc7a35tcsg324-1 aes128_vivado_sim ./vivado_proj

# 2. Add Design and Testbench Files
add_files -fileset sources_1 "$SCRIPT_DIR/aes128.sv"
add_files -fileset sources_1 "$SCRIPT_DIR/aes_sbox.vh"

add_files -fileset sim_1 "$SCRIPT_DIR/aes128_tb.sv"
add_files -fileset sim_1 "$SCRIPT_DIR/aes_vectors.vh"

# 3. Configure SystemVerilog File Types and Include Directories
set_property file_type SystemVerilog [get_files "$SCRIPT_DIR/aes128.sv"]
set_property file_type "Verilog Header" [get_files "$SCRIPT_DIR/aes_sbox.vh"]

set_property file_type SystemVerilog [get_files "$SCRIPT_DIR/aes128_tb.sv"]
set_property file_type "Verilog Header" [get_files "$SCRIPT_DIR/aes_vectors.vh"]

set_property include_dirs "$SCRIPT_DIR" [get_filesets sources_1]
set_property include_dirs "$SCRIPT_DIR" [get_filesets sim_1]

# 4. Set Simulation Top Module and Options
set_property top aes128_tb [get_filesets sim_1]
set_property top_lib xil_defaultlib [get_filesets sim_1]

# Enable debug macro and 2012 SystemVerilog support
set_property -name {xsim.compile.xvlog.more_options} -value {-d AES128_DEBUG} -objects [get_filesets sim_1]
set_property -name {xsim.simulate.runtime} -value {all} -objects [get_filesets sim_1]

# 5. Launch Simulation
puts "==> Launching Vivado XSim..."
launch_simulation -simset sim_1 -mode behavioral

puts "==> Simulation Complete!"
