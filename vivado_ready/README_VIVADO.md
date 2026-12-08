# Vivado-Ready AES-128 Project Guide

This directory contains the converted, self-contained files optimized for **Xilinx Vivado (2018.x through 2024.x)**:

```
vivado_ready/
├── aes128.sv             # Hardware AES-128 Core (with auto-guards for Vivado)
├── aes_sbox.vh           # S-Box 256-byte ROM Lookup Table
├── aes128_tb.sv          # Self-checking SystemVerilog Testbench (2,065 vectors)
├── aes_vectors.vh        # NIST & FIPS-197 Test Vector Database
├── aes128_vivado_top.sv  # 32-bit Bus Top-Level Wrapper (for Physical FPGA boards)
├── run_simulation.tcl    # 1-Click Vivado Simulation Script
├── run_synthesis.tcl     # 1-Click Vivado Out-of-Context Synthesis & PPA Script
└── README_VIVADO.md      # This guide
```

---

## What was Converted for Vivado Compatibility?

1. **Auto-Detect Simulation vs. Synthesis Macro:**
   In raw Vivado, compiling `aes128.sv` without `-d AES128_DEBUG` stripped the verification observation ports, causing an `[VRFC 10-278] port dbg_round_valid cannot be found in aes128` error in `xelab`.
   We added an automatic dual guard:
   ```verilog
   `ifndef SYNTHESIS
       `ifndef AES128_DEBUG
           `define AES128_DEBUG
       `endif
   `endif
   ```
   - **During Simulation (XSim):** Automatically exposes `dbg_*` observation ports so all 2,065 KAT vectors and 63 FIPS-197 intermediate steps pass.
   - **During Synthesis:** Vivado defines `SYNTHESIS` automatically, turning off debug ports to yield a clean, lightweight hardware implementation.

2. **Self-Contained Header Inclusions:**
   All `.vh` and `.sv` files are staged together, eliminating Vivado `[VRFC 10-2063] Module <aes_sbox.vh> not found` include path errors.

3. **FPGA I/O Pin Exhaustion Wrapper (`aes128_vivado_top.sv`):**
   The raw AES core has 389 I/O pins, which exceeds the physical package pins of standard FPGA boards (e.g. Basys 3 has 106 I/O pins). We provided a 32-bit register-windowed wrapper (`aes128_vivado_top.sv`) that reduces the interface to ~72 pins.

---

## Method 1: Using Vivado Tcl Console (Fastest)

1. Open **Vivado**.
2. In the **Tcl Console** at the bottom, navigate to this directory:
   ```tcl
   cd D:/IIIT-HardSecHackathon/vivado_ready
   ```
3. To run Behavioral Simulation:
   ```tcl
   source run_simulation.tcl
   ```
   Vivado will compile, elaborate, and simulate all 2,065 vectors. The test summary table will print directly into your Vivado Tcl Console.

4. To run Out-of-Context FPGA Synthesis (Artix-7):
   ```tcl
   source run_synthesis.tcl
   ```
   Vivado will synthesize the core and generate Area, Timing, and Power reports in `vivado_ready/reports/`.

---

## Method 2: Using the Vivado GUI (Step-by-Step)

### Step A: Create Project
1. Open **Vivado** $\rightarrow$ Click **Create Project** $\rightarrow$ Name it `AES128_Vivado`.
2. Choose **RTL Project** (leave "Do not specify sources at this time" checked) $\rightarrow$ Next.
3. Select your Target FPGA Part (e.g., `xc7a35tcsg324-1` for Basys 3 / CW305, or any 7-Series chip). Click **Finish**.

### Step B: Add Design & Header Files
1. In the **Sources** pane $\rightarrow$ click the **`+` (Add Sources)** button.
2. Select **Add or create design sources** $\rightarrow$ Next $\rightarrow$ Click **Add Files**.
3. Browse to `D:/IIIT-HardSecHackathon/vivado_ready/`:
   - Select `aes128.sv`
   - Select `aes_sbox.vh`
4. Click **OK** $\rightarrow$ Finish.
5. In the **Sources** hierarchy, right-click `aes128.sv` $\rightarrow$ **Set File Type...** $\rightarrow$ Ensure it is set to **SystemVerilog**.

### Step C: Add Simulation Testbench Files
1. Click **`+` (Add Sources)** again.
2. Select **Add or create simulation sources** $\rightarrow$ Next $\rightarrow$ Click **Add Files**.
3. Browse to `D:/IIIT-HardSecHackathon/vivado_ready/`:
   - Select `aes128_tb.sv`
   - Select `aes_vectors.vh`
4. Click **OK** $\rightarrow$ Finish.
5. In the Sources hierarchy under **Simulation Sources**, right-click `aes128_tb.sv` $\rightarrow$ **Set as Top**.

### Step D: Run Behavioral Simulation
1. In the left **Flow Navigator** panel under *Simulation*, click **Run Simulation** $\rightarrow$ **Run Behavioral Simulation**.
2. Once the waveform window opens, click the **Run All** button (`F3` or the play button with `||`) on the top toolbar.
3. Check the **Tcl Console** tab at the bottom to view the real-time simulation output:
   - 2,065/2,065 vectors passing
   - FIPS-197 Appendix B 63 intermediate states match
   - 64.0-bit avalanche effect
   - Final `OVERALL: PASS - all checks passed`
