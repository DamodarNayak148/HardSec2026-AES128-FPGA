# HardSec 2026: AES-128 Hardware Design & Multi-Vector Side-Channel Hardening

[![Event](https://img.shields.io/badge/Event-HardSec%202026%20(IIIT%20Allahabad)-0A66C2)](#)
[![Standard](https://img.shields.io/badge/Cipher-AES--128%20(NIST%20FIPS--197)-2E7D32)](#)
[![FPGA](https://img.shields.io/badge/Target-Xilinx%20Artix--7%20(xc7a35t)-B71C1C)](#)
[![SCA](https://img.shields.io/badge/SCA-ChipWhisperer%20CPA%20%26%20NIST%20TVLA-6A1B9A)](#)

**Team VISC — Break-the-Cipher Hackathon (IEEE CASS Student Branch Chapter, IIIT Allahabad)**

A complete, hardware-verified **Stage 1 (Design & PPA Optimization)** and **Stage 2 (Multi-Vector Physical Break & 3-Layer Hardware Patch)** pipeline for **AES-128**, combining **Icarus Verilog** RTL simulation, **Xilinx Vivado** & **Yosys** 7-Series FPGA synthesis, and **ChipWhisperer** side-channel analysis.

---

## Highlights

- **Constant-Time 11-Cycle AES-128 Core (`stage1_design/`):** On-the-fly round-key expansion eliminates the $11 \times 128$-bit key schedule register file (**76.8% fewer Flip-Flops** than the reference design: `1,682` -> `390` FFs).
- **Parameterized S-Box Architecture:** Supports both 256-byte LUT (`194.9 MHz`, `2.27 Gbps`, `0.126 W` on Artix-7) and the **Boyar-Peralta (2010) Composite-Field $\text{GF}(((2^2)^2)^2)$ S-Box** (`115` logic gates/S-Box, **73.4% ASIC gate reduction**, zero BRAM, directly maskable).
- **Multi-Vector Physical Break on Stage 1 RTL:**
  - **Correlation Power Analysis (CPA):** Recovers **16/16 key bytes** in ~25 traces (`mean |ρ| = 0.9096`, **NIST TVLA** $\max|t| = 32.79 > 4.5$ FAIL).
  - **DFT Scan-Chain Attack:** Extracts **128/128 key bits** in 128 clock cycles after Round 0.
  - **Round-9 Differential Fault Analysis (DFA):** Injects single-byte glitches to emit exploitable faulty ciphertexts.
- **3-Layer Hardened AES-128 Core (`stage2_hardened/`):**
  - **First-Order Dual-Share Boolean Masking + 128-bit On-Chip PRNG:** Drops CPA recovery to **0/16 key bytes** (`mean |ρ| = 0.0782`, $11.6\times$ suppression) and achieves **NIST TVLA** $\max|t| = 1.71 \le 4.5$ (**PASS**).
  - **Concurrent Error Detection (CED) & Fault Zeroization:** Shadow verification datapath + inverse-encoded dual round counter (`round_cnt ^ round_cnt_inv == 4'hF`) blocks **100/100** fault injections (`fault_detected_o = 1`, `ciphertext_o = 0`).
  - **Secure DFT Scan-Chain Zeroization & Lock:** Immediately flushes all secret state and key registers to `0` and latches `scan_alarm_o = 1` (**0/128 bits leaked**).
  - **Zero Latency Penalty:** Maintains constant-time **11 clock cycles/block**.

---

## Architecture Overview

### Stage 1: Baseline Iterative AES-128 (`stage1_design/aes128_baseline.v`)
- **128-bit Iterative Round Datapath:** Round 0 (`AddRoundKey`) on Cycle 0, Rounds 1–9 (`SubBytes -> ShiftRows -> MixColumns -> AddRoundKey`) on Cycles 1–9, and Final Round 10 (omitting `MixColumns`) on Cycle 10.
- **On-the-Fly Key Expansion:** Computes the next 128-bit round key in parallel with each round using 4 S-Boxes, `RotWord`, and `Rcon`.
- **Selectable S-Box (`USE_COMPOSITE_SBOX`):**
  - `0` -> Standard 256-entry ROM/LUT (`aes128_sbox_lut.v`)
  - `1` -> Boyar-Peralta $\text{GF}(((2^2)^2)^2)$ combinational S-Box (`aes128_sbox_bp.v`, 32 AND + 83 XOR/XNOR = 115 gates)

### Stage 2: 3-Layer Hardened AES-128 (`stage2_hardened/aes128_hardened.v`)
1. **Patch 1 — Dual-Share First-Order Boolean Masking (`aes128_sbox_masked.v`):** Splits the 128-bit internal state into two randomized shares (`state_s0_reg ^ state_s1_reg == True_State`) refreshed every clock cycle by an on-chip 128-bit PRNG.
2. **Patch 2 — Concurrent Error Detection (CED) & Fault Zeroization:** Pairs a shadow verification datapath with dual-rail inverse-encoded round counters (`round_cnt ^ round_cnt_inv == 4'hF`). Any single/multi-byte glitch or clock-glitch round skip raises `fault_detected_o = 1` and forces `ciphertext_o = 0`.
3. **Patch 3 — Secure DFT Scan-Chain Zeroization & Lock:** Asserting `scan_en_i = 1` instantaneously wipes `state_s0_reg`, `state_s1_reg`, and `round_key_reg` and asserts `scan_alarm_o = 1`.

---

## Security Evaluation (Break vs. Patch)

Verified against **NIST FIPS-197 Appendix B & C.1** test vectors (plus **2,065/2,065** KAT vectors on the SystemVerilog golden reference model) with 200 cycle-accurate CMOS switching power traces captured directly from RTL simulation:

| Security Vector / Metric | Stage 1 Baseline (`aes128_baseline.v`) | Stage 2 Hardened (`aes128_hardened.v`) | Outcome |
| :--- | :--- | :--- | :--- |
| **NIST FIPS-197 Functional Verification** | **PASS** (`3925841d02dc09fb...`) | **PASS** (`3925841d02dc09fb...`) | 100% functional equivalence |
| **CPA Key Bytes Recovered ($N=200$)** | **16 / 16 Bytes Broken** (~25 traces) | **0 / 16 Bytes Leaked** | Protected against 1st-order CPA |
| **Mean True-Key CPA Correlation $\|\rho\|$** | **0.9096** (Clear peak) | **0.0782** (Buried in noise floor) | **11.6x** correlation suppression |
| **NIST TVLA Welch's $t$-Test** | $\max\|t\| = 32.79$ (**FAIL** $> 4.5$) | $\max\|t\| = 1.71$ (**PASS** $\le 4.5$) | Statistically indistinguishable leakage |
| **DFT Scan-Chain Extraction** | **128 / 128 Key Bits Leaked** | **0 / 128 Bits** (`scan_alarm_o = 1`) | Instant register wipe on scan entry |
| **Round-9 DFA Fault Injection** | **Vulnerable** (Emits faulty output) | **0 / 100 Faulty Outputs** (`fault_detected_o = 1`) | Suppresses DFA differential pairs |
| **Timing Side Channel** | Constant-Time (11 cycles) | Constant-Time (11 cycles) | Zero timing leakage |

---

## FPGA Synthesis & PPA Results

### Xilinx Vivado Out-of-Context PPA (`xc7a35tcsg324-1`, 100 MHz Constraint)

| Metric / Resource | Golden Reference (`aes128.sv`) | Stage 1 — LUT S-Box (`USE_COMPOSITE_SBOX=0`) | Stage 1 — GF Composite S-Box (`USE_COMPOSITE_SBOX=1`) | Stage 2 Hardened (`aes128_hardened.v`) |
| :--- | :---: | :---: | :---: | :---: |
| **Slice LUTs** (of 20,800) | 2,146 (10.32%) | **1,512 (7.27%)** | 2,204 (10.60%) | 4,571 (21.98%) |
| **Slice Registers / FFs** (of 41,600) | 1,682 (4.04%) | 406 (0.98%) | **390 (0.94%)** | 780 (1.88%) |
| **F7 / F8 Muxes** | 442 / 128 | 320 / 160 | **0 / 0** | **0 / 0** |
| **BRAM / DSP Tiles** | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| **WNS @ 100 MHz (10 ns)** | +3.717 ns (PASS) | **+4.870 ns (PASS)** | +3.675 ns (PASS) | -3.320 ns (13.32 ns path) |
| **Max Clock Frequency ($F_{\max}$)** | 159.2 MHz | **194.9 MHz** | 158.1 MHz | 75.1 MHz |
| **Throughput (11 cycles/blk)** | 1.85 Gbps | **2.27 Gbps** | 1.84 Gbps | 0.87 Gbps |
| **Dynamic Power** | 0.065 W | **0.058 W** | 0.063 W | 0.222 W |
| **Total On-Chip Power** | 0.136 W | **0.126 W** | 0.131 W | 0.291 W |

### Cross-Tool Verification — Yosys 0.33 (`synth_xilinx -family xc7`)

| Metric | Stage 1 Baseline (GF) | Stage 2 Hardened | Overhead Ratio |
| :--- | :---: | :---: | :---: |
| **Flip-Flops (`FDCE`/`FDPE`)** | 390 | 780 | 2.00x |
| **Slice LUTs (`LUT1..LUT6`)** | 1,414 | 4,582 | 3.24x |
| **MUXF7 / MUXF8 Cells** | 557 | 1,645 | 2.95x |
| **Total Synthesized Cells** | 3,147 | 8,441 | 2.68x |

---

## Visual Results & ChipWhisperer Plots

### 1. ChipWhisperer 11-Round Hardware Power Waveforms
![ChipWhisperer Power Traces](results/fig1_chipwhisperer_power_traces.png)

### 2. CPA Correlation Evolution vs. Number of Traces (Break vs. Patch)
![CPA Correlation vs Traces](results/fig2_cpa_correlation_vs_traces.png)

### 3. Full 16-Byte Key Recovery Spectrum & Partial Guessing Entropy (PGE)
![All 16 Key Bytes and PGE](results/fig3_all_16bytes_and_pge.png)

### 4. NIST TVLA (Welch's $t$-Test) & Multi-Vector Defense Summary
![TVLA and Multi-Vector Defense](results/fig4_tvla_and_multivector_defense.png)

### 5. Xilinx 7-Series Synthesis PPA & Composite-Field S-Box Optimization
![Xilinx 7-Series Synthesis PPA](results/fig5_xilinx_ppa_and_verification.png)

---

## Repository Structure

```text
.
├── stage1_design/                          # Stage 1: Iterative AES-128 RTL & Yosys reports
│   ├── aes128_baseline.v                   # Iterative 11-cycle AES-128 core (on-the-fly keygen)
│   ├── aes128_sbox_bp.v                    # Boyar-Peralta GF(((2^2)^2)^2) S-Box (115 gates)
│   ├── aes128_sbox_lut.v                   # Standard 256-entry ROM/LUT S-Box
│   ├── tb_aes128_stage1.v                  # NIST FIPS-197 testbench, DFT attack & 200-trace exporter
│   ├── stage1_rtl_power_traces.csv         # 200 cycle-accurate RTL power traces
│   ├── synth_xilinx_gf.rpt                 # Yosys Xilinx 7-Series report (Composite-Field)
│   └── synth_xilinx_lut.rpt                # Yosys Xilinx 7-Series report (LUT)
├── stage2_hardened/                        # Stage 2: 3-Layer Hardened AES-128 RTL
│   ├── aes128_hardened.v                   # Dual-Share Masking + CED Fault Detection + DFT Wipe
│   ├── aes128_sbox_masked.v                # First-order dual-share Boolean masked S-Box
│   ├── tb_aes128_stage2.v                  # Hardened verification, fault/scan tests & trace exporter
│   ├── stage2_rtl_power_traces.csv         # 200 cycle-accurate masked RTL power traces
│   └── synth_xilinx_hardened.rpt           # Yosys Xilinx 7-Series synthesis report
├── vivado_ready/                           # Self-contained Xilinx Vivado flow & Artix-7 PPA reports
│   ├── aes128.sv                           # Vivado-ready SystemVerilog AES-128 core
│   ├── aes128_vivado_top.sv                # 32-bit bus top-level FPGA wrapper
│   ├── aes128_tb.sv                        # 2,065-vector NIST/FIPS-197 testbench
│   ├── run_simulation.tcl                  # 1-click Vivado XSim behavioral simulation
│   ├── run_synthesis.tcl                   # 1-click Vivado Out-of-Context synthesis & PPA
│   ├── reports/                            # Area, timing, and power reports (xc7a35tcsg324-1)
│   └── README_VIVADO.md                    # Vivado GUI & Tcl walkthrough
├── explain_ts/                             # Golden reference SystemVerilog & Python verification model
│   ├── rtl/aes128.sv
│   ├── tb/aes128_tb.sv
│   └── test_aes128.py
├── results/                                # Publication plots & SCA summary metrics
│   ├── fig1_chipwhisperer_power_traces.png
│   ├── fig2_cpa_correlation_vs_traces.png
│   ├── fig3_all_16bytes_and_pge.png
│   ├── fig4_tvla_and_multivector_defense.png
│   ├── fig5_xilinx_ppa_and_verification.png
│   └── sca_results_summary.json
├── Stage2_ChipWhisperer_Break_and_Patch.ipynb  # Interactive ChipWhisperer SCA notebook
├── run_chipwhisperer_sca_pipeline.py       # Standalone CPA / TVLA / plotting pipeline
├── build_jupyter_and_report.py             # Notebook & report generator script
├── SUBMISSION_REPORT.md                    # Technical submission report
└── README.md
```

---

## Quick Start & Reproducibility

### Prerequisites
- **RTL Simulation:** [Icarus Verilog (`iverilog` / `vvp`)](https://steveicarus.github.io/iverilog/) 12.0+
- **Side-Channel Analysis:** Python 3.10+ with `numpy`, `matplotlib`, and `jupyter` (or ChipWhisperer `cwenv`)
- **FPGA Synthesis (Optional):** [Yosys](https://yosyshq.net/yosys/) 0.33+ and/or Xilinx Vivado (2018.x–2024.x)

### 1. Run Stage 1 RTL Simulation & Export Power Traces
```bash
cd stage1_design
iverilog -o sim_stage1 aes128_sbox_bp.v aes128_sbox_lut.v aes128_baseline.v tb_aes128_stage1.v
vvp sim_stage1
```
Verifies NIST FIPS-197 vectors, demonstrates the 128-cycle DFT scan-chain key extraction, and generates `stage1_rtl_power_traces.csv`.

### 2. Run Stage 2 Hardened RTL Simulation & Defense Verification
```bash
cd stage2_hardened
iverilog -o sim_stage2 ../stage1_design/aes128_sbox_bp.v aes128_sbox_masked.v aes128_hardened.v tb_aes128_stage2.v
vvp sim_stage2
```
Verifies functional equivalence, confirms DFT scan-chain zeroization (`scan_alarm_o = 1`), confirms Round-9 fault detection & output zeroization (`fault_detected_o = 1`), and generates `stage2_rtl_power_traces.csv`.

### 3. Run ChipWhisperer CPA & NIST TVLA Analysis Pipeline
```bash
python run_chipwhisperer_sca_pipeline.py
```
Recomputes full 16-byte CPA correlation, Partial Guessing Entropy (PGE), and NIST TVLA Welch's $t$-test statistics, writing `results/sca_results_summary.json` and regenerating Figures 1–5.

Or open the interactive notebook:
```bash
jupyter notebook Stage2_ChipWhisperer_Break_and_Patch.ipynb
```

### 4. Run Xilinx Vivado Simulation & Out-of-Context PPA Synthesis
In the Vivado Tcl Console:
```tcl
cd vivado_ready
source run_simulation.tcl
source run_synthesis.tcl
```
See [vivado_ready/README_VIVADO.md](vivado_ready/README_VIVADO.md) for full GUI and Tcl instructions.

### 5. Run Yosys Xilinx 7-Series Synthesis
```bash
yosys -p "read_verilog stage1_design/aes128_sbox_bp.v stage1_design/aes128_sbox_lut.v stage1_design/aes128_baseline.v; synth_xilinx -family xc7 -top aes128_baseline; stat"
yosys -p "read_verilog stage1_design/aes128_sbox_bp.v stage2_hardened/aes128_sbox_masked.v stage2_hardened/aes128_hardened.v; synth_xilinx -family xc7 -top aes128_hardened; stat"
```

---

## Team VISC

- [@DamodarNayak148](https://github.com/DamodarNayak148)
- [@Naguhegde](https://github.com/Naguhegde)
- [@RuthuparnaCS](https://github.com/RuthuparnaCS)
- [@Srujan101010](https://github.com/Srujan101010)

---

## References

1. **NIST FIPS 197:** *Advanced Encryption Standard (AES)*, National Institute of Standards and Technology, 2001. https://csrc.nist.gov/publications/detail/fips/197/final
2. **Boyar, J., & Peralta, R. (2010):** *A New Combinational Logic Minimization Technique with Applications to Cryptology*, SEA 2010, LNCS 6049 (115-gate composite-field AES S-Box). https://eprint.iacr.org/2009/191.pdf
3. **Brier, E., Clavier, C., & Olivier, F. (2004):** *Correlation Power Analysis with a Leakage Model*, CHES 2004, LNCS 3156.
4. **Yang, B., Wu, K., & Karri, R. (2004):** *Scan Based Side Channel Attack on Dedicated Hardware Implementations of Data Encryption Standard*, IEEE International Test Conference (ITC 2004).
5. **NewAE Technology Inc.:** *ChipWhisperer Jupyter Side-Channel & Fault Analysis Repository*. https://github.com/newaetech/chipwhisperer-jupyter
