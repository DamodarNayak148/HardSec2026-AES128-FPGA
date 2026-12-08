`timescale 1ns / 1ps
//////////////////////////////////////////////////////////////////////////////////
// Testbench: tb_aes128_stage1
// Description:
//   1. Verifies Stage 1 AES-128 RTL against official NIST FIPS-197 test vectors.
//   2. Dumps VCD waveforms (stage1_aes128.vcd) for hardware timing/wave inspection.
//   3. Executes the Slide 16 DFT Scan-Chain Attack on the unprotected scan chain.
//   4. Captures 200 multi-cycle RTL switching power traces (Hamming Distance of
//      state_reg + S-Box Hamming Weight per clock cycle) to CSV for ChipWhisperer
//      Correlation Power Analysis (CPA).
//////////////////////////////////////////////////////////////////////////////////
module tb_aes128_stage1;

    reg          clk;
    reg          rst_n;
    reg          start_i;
    reg  [127:0] plaintext_i;
    reg  [127:0] key_i;
    reg          scan_en_i;
    reg          scan_in_i;
    wire         scan_out_o;
    wire [127:0] ciphertext_gf_o;
    wire         valid_gf_o;
    wire         busy_gf_o;

    wire [127:0] ciphertext_lut_o;
    wire         valid_lut_o;
    wire         busy_lut_o;

    // Instantiate Composite-Field (Boyar-Peralta) AES-128 Core
    aes128_baseline #(
        .USE_COMPOSITE_SBOX(1)
    ) u_dut_gf (
        .clk          (clk),
        .rst_n        (rst_n),
        .start_i      (start_i),
        .plaintext_i  (plaintext_i),
        .key_i        (key_i),
        .scan_en_i    (scan_en_i),
        .scan_in_i    (scan_in_i),
        .scan_out_o   (scan_out_o),
        .ciphertext_o (ciphertext_gf_o),
        .valid_o      (valid_gf_o),
        .busy_o       (busy_gf_o)
    );

    // Instantiate Standard LUT S-Box AES-128 Core for verification parity
    aes128_baseline #(
        .USE_COMPOSITE_SBOX(0)
    ) u_dut_lut (
        .clk          (clk),
        .rst_n        (rst_n),
        .start_i      (start_i),
        .plaintext_i  (plaintext_i),
        .key_i        (key_i),
        .scan_en_i    (1'b0),
        .scan_in_i    (1'b0),
        .scan_out_o   (),
        .ciphertext_o (ciphertext_lut_o),
        .valid_o      (valid_lut_o),
        .busy_o       (busy_lut_o)
    );

    always #5 clk = ~clk; // 100 MHz simulation clock

    // Helper function: count 1-bits (Hamming Weight / Hamming Distance) in 128-bit bus
    function integer popcount128;
        input [127:0] v;
        integer k;
        begin
            popcount128 = 0;
            for (k = 0; k < 128; k = k + 1) begin
                popcount128 = popcount128 + v[k];
            end
        end
    endfunction

    function integer popcount8;
        input [7:0] v;
        integer k;
        begin
            popcount8 = 0;
            for (k = 0; k < 8; k = k + 1) begin
                popcount8 = popcount8 + v[k];
            end
        end
    endfunction

    reg [127:0] prev_state;
    reg [127:0] scanned_state;
    reg [127:0] recovered_dft_key;
    reg [31:0]  prng_seed;
    integer     trace_fd;
    integer     t_idx, c_idx, b_idx;
    integer     hd_total, hw_sbox_total;

    // Simple deterministic xorshift32 for reproducible random plaintexts in testbench
    function [31:0] next_rand32;
        input [31:0] s;
        reg [31:0] x;
        begin
            x = s;
            x = x ^ (x << 13);
            x = x ^ (x >> 17);
            x = x ^ (x << 5);
            next_rand32 = x;
        end
    endfunction

    initial begin
        $dumpfile("stage1_aes128.vcd");
        $dumpvars(0, tb_aes128_stage1);

        clk         = 1'b0;
        rst_n       = 1'b0;
        start_i     = 1'b0;
        plaintext_i = 128'd0;
        key_i       = 128'd0;
        scan_en_i   = 1'b0;
        scan_in_i   = 1'b0;
        prng_seed   = 32'hC0FFEE42;

        #20;
        rst_n = 1'b1;
        #10;

        $display("==================================================================");
        $display(" STAGE 1: NIST FIPS-197 AES-128 RTL FUNCTIONAL VERIFICATION");
        $display("==================================================================");

        // Test Vector 1: NIST FIPS-197 Appendix B
        plaintext_i = 128'h3243f6a8885a308d313198a2e0370734;
        key_i       = 128'h2b7e151628aed2a6abf7158809cf4f3c;
        @(posedge clk);
        start_i = 1'b1;
        @(posedge clk);
        start_i = 1'b0;

        wait (valid_gf_o == 1'b1);
        @(posedge clk);
        $display("[NIST Vector 1 - Appendix B]");
        $display("  Plaintext  : %032x", plaintext_i);
        $display("  Secret Key : %032x", key_i);
        $display("  GF  S-Box  : %032x", ciphertext_gf_o);
        $display("  LUT S-Box  : %032x", ciphertext_lut_o);
        if (ciphertext_gf_o  === 128'h3925841d02dc09fbdc118597196a0b32 &&
            ciphertext_lut_o === 128'h3925841d02dc09fbdc118597196a0b32) begin
            $display("  Result     : PASS (Matches NIST Expected 3925841d02dc09fbdc118597196a0b32)");
        end else begin
            $display("  Result     : FAIL!");
            $finish;
        end

        // Test Vector 2: NIST FIPS-197 Appendix C.1
        #10;
        plaintext_i = 128'h00112233445566778899aabbccddeeff;
        key_i       = 128'h000102030405060708090a0b0c0d0e0f;
        @(posedge clk);
        start_i = 1'b1;
        @(posedge clk);
        start_i = 1'b0;

        wait (valid_gf_o == 1'b1);
        @(posedge clk);
        $display("[NIST Vector 2 - Appendix C.1]");
        $display("  Plaintext  : %032x", plaintext_i);
        $display("  Secret Key : %032x", key_i);
        $display("  GF  S-Box  : %032x", ciphertext_gf_o);
        $display("  LUT S-Box  : %032x", ciphertext_lut_o);
        if (ciphertext_gf_o  === 128'h69c4e0d86a7b0430d8cdb78070b4c55a &&
            ciphertext_lut_o === 128'h69c4e0d86a7b0430d8cdb78070b4c55a) begin
            $display("  Result     : PASS (Matches NIST Expected 69c4e0d86a7b0430d8cdb78070b4c55a)");
        end else begin
            $display("  Result     : FAIL!");
            $finish;
        end

        $display("==================================================================");
        $display(" STAGE 2 (VECTOR A): DFT SCAN-CHAIN ATTACK ON UNPROTECTED RTL");
        $display("==================================================================");
        // Step 1: Load chosen plaintext and trigger Round 0 (state_reg <= P ^ K0)
        plaintext_i = 128'hA5A5A5A5_5A5A5A5A_F0F0F0F0_0F0F0F0F;
        key_i       = 128'h2b7e151628aed2a6abf7158809cf4f3c;
        @(negedge clk);
        start_i = 1'b1;
        @(negedge clk);
        start_i   = 1'b0;
        // Step 2: Switch to DFT Scan Mode immediately after Round 0 register latch
        scan_en_i = 1'b1;
        scanned_state = 128'd0;
        for (c_idx = 0; c_idx < 128; c_idx = c_idx + 1) begin
            scanned_state = {scanned_state[126:0], scan_out_o};
            @(negedge clk);
        end
        scan_en_i = 1'b0;
        recovered_dft_key = scanned_state ^ plaintext_i;
        $display("  Chosen Plaintext : %032x", plaintext_i);
        $display("  Scanned Out Reg  : %032x", scanned_state);
        $display("  Recovered Key K0 : %032x", recovered_dft_key);
        if (recovered_dft_key === key_i) begin
            $display("  Attack Outcome   : VULNERABLE! Full 128-bit Key Extracted via Scan-Out in 128 cycles.");
        end

        // Reset core before capturing power traces
        rst_n = 1'b0;
        #20;
        rst_n = 1'b1;
        #10;

        $display("==================================================================");
        $display(" STAGE 2 (VECTOR B): CAPTURING 200 RTL SWITCHING POWER TRACES");
        $display("==================================================================");
        $dumpoff;
        trace_fd = $fopen("stage1_rtl_power_traces.csv", "w");
        // CSV Format: trace_id,plaintext_hex,ciphertext_hex,c0..c10_total_hd,b0_sbox_hw..b15_sbox_hw
        $fwrite(trace_fd, "trace_id,plaintext_hex,ciphertext_hex");
        for (c_idx = 0; c_idx <= 10; c_idx = c_idx + 1)
            $fwrite(trace_fd, ",cycle%0d_hd", c_idx);
        for (b_idx = 0; b_idx < 16; b_idx = b_idx + 1)
            $fwrite(trace_fd, ",r1_sbox_hw_b%0d", b_idx);
        for (b_idx = 0; b_idx < 16; b_idx = b_idx + 1)
            $fwrite(trace_fd, ",r1_reg_hd_b%0d", b_idx);
        $fwrite(trace_fd, "\n");

        key_i = 128'h2b7e151628aed2a6abf7158809cf4f3c;

        for (t_idx = 0; t_idx < 200; t_idx = t_idx + 1) begin
            // Generate 128-bit pseudo-random plaintext
            prng_seed = next_rand32(prng_seed); plaintext_i[127:96] = prng_seed;
            prng_seed = next_rand32(prng_seed); plaintext_i[ 95:64] = prng_seed;
            prng_seed = next_rand32(prng_seed); plaintext_i[ 63:32] = prng_seed;
            prng_seed = next_rand32(prng_seed); plaintext_i[ 31: 0] = prng_seed;

            prev_state = u_dut_gf.state_reg;
            @(negedge clk);
            start_i = 1'b1;
            @(posedge clk);
            #1;
            start_i = 1'b0;

            // Cycle 0 (Round 0 AddRoundKey latched into state_reg)
            begin : capture_trace
                integer cycle_hd[0:10];
                integer r1_sbox_hw[0:15];
                integer r1_reg_hd[0:15];

                cycle_hd[0] = popcount128(prev_state ^ u_dut_gf.state_reg);
                // At end of Cycle 0, state_reg holds P ^ K0, and subbytes_out holds SBox(P ^ K0)
                for (b_idx = 0; b_idx < 16; b_idx = b_idx + 1) begin
                    r1_sbox_hw[b_idx] = popcount8(u_dut_gf.subbytes_out[(15-b_idx)*8 +: 8]);
                    r1_reg_hd[b_idx]  = popcount8(u_dut_gf.state_reg[(15-b_idx)*8 +: 8] ^
                                                  u_dut_gf.next_state[(15-b_idx)*8 +: 8]);
                end

                // Cycles 1..10 (Rounds 1..10)
                for (c_idx = 1; c_idx <= 10; c_idx = c_idx + 1) begin
                    prev_state = u_dut_gf.state_reg;
                    @(posedge clk);
                    #1;
                    cycle_hd[c_idx] = popcount128(prev_state ^ u_dut_gf.state_reg) +
                                      popcount128(u_dut_gf.subbytes_out);
                end

                $fwrite(trace_fd, "%0d,%032x,%032x", t_idx, plaintext_i, ciphertext_gf_o);
                for (c_idx = 0; c_idx <= 10; c_idx = c_idx + 1)
                    $fwrite(trace_fd, ",%0d", cycle_hd[c_idx]);
                for (b_idx = 0; b_idx < 16; b_idx = b_idx + 1)
                    $fwrite(trace_fd, ",%0d", r1_sbox_hw[b_idx]);
                for (b_idx = 0; b_idx < 16; b_idx = b_idx + 1)
                    $fwrite(trace_fd, ",%0d", r1_reg_hd[b_idx]);
                $fwrite(trace_fd, "\n");
            end
        end

        $fclose(trace_fd);
        $display("  Exported 200 cycle-accurate RTL power traces to stage1_rtl_power_traces.csv");
        $display("==================================================================");
        $finish;
    end

endmodule
