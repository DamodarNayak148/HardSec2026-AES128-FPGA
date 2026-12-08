`timescale 1ns / 1ps
//////////////////////////////////////////////////////////////////////////////////
// Module Name: aes128_baseline
// Description: Stage 1 Baseline Iterative AES-128 Hardware Accelerator Core
//              - Processes 128-bit blocks in 11 clock cycles (Round 0 + Rounds 1..10)
//              - On-the-fly 128-bit Round Key expansion (eliminates 11x128b key RAM)
//              - Parameterized S-Box selection:
//                  USE_COMPOSITE_SBOX = 1: Boyar-Peralta GF((2^4)^2) combinational logic
//                  USE_COMPOSITE_SBOX = 0: Standard 256x8 ROM/LUT table
//              - Includes standard unprotected DFT manufacturing scan chain on state_reg
//                (demonstrating Slide 16 DFT vulnerability alongside Round 1 CPA).
//////////////////////////////////////////////////////////////////////////////////
module aes128_baseline #(
    parameter USE_COMPOSITE_SBOX = 1
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start_i,
    input  wire [127:0] plaintext_i,
    input  wire [127:0] key_i,
    // Manufacturing DFT Scan-Chain interface (Unprotected in Stage 1)
    input  wire         scan_en_i,
    input  wire         scan_in_i,
    output wire         scan_out_o,
    // Outputs
    output reg  [127:0] ciphertext_o,
    output reg          valid_o,
    output reg          busy_o
);

    reg [127:0] state_reg;
    reg [127:0] round_key_reg;
    reg [3:0]   round_cnt;

    // Unprotected DFT scan-out exposes MSB of internal round state register
    assign scan_out_o = state_reg[127];

    // -------------------------------------------------------------------------
    // 1. SubBytes: 16 parallel S-Boxes (16 state bytes + 4 KeySchedule bytes)
    // -------------------------------------------------------------------------
    wire [127:0] subbytes_out;
    wire [31:0]  ks_subword_in  = {round_key_reg[23:0], round_key_reg[31:24]}; // RotWord
    wire [31:0]  ks_subword_out;

    genvar i;
    generate
        for (i = 0; i < 16; i = i + 1) begin : gen_state_sbox
            if (USE_COMPOSITE_SBOX) begin : gf_sbox
                aes128_sbox_bp u_sbox (
                    .U(state_reg[8*i +: 8]),
                    .S(subbytes_out[8*i +: 8])
                );
            end else begin : lut_sbox
                aes128_sbox_lut u_sbox (
                    .U(state_reg[8*i +: 8]),
                    .S(subbytes_out[8*i +: 8])
                );
            end
        end
        for (i = 0; i < 4; i = i + 1) begin : gen_ks_sbox
            if (USE_COMPOSITE_SBOX) begin : gf_ks_sbox
                aes128_sbox_bp u_ks_sbox (
                    .U(ks_subword_in[8*i +: 8]),
                    .S(ks_subword_out[8*i +: 8])
                );
            end else begin : lut_ks_sbox
                aes128_sbox_lut u_ks_sbox (
                    .U(ks_subword_in[8*i +: 8]),
                    .S(ks_subword_out[8*i +: 8])
                );
            end
        end
    endgenerate

    // -------------------------------------------------------------------------
    // 2. ShiftRows: Cyclic left shift across rows of the 4x4 state matrix
    // -------------------------------------------------------------------------
    wire [127:0] shiftrows_out;
    assign shiftrows_out = {
        subbytes_out[127:120], subbytes_out[ 87: 80], subbytes_out[ 47: 40], subbytes_out[  7:  0],
        subbytes_out[ 95: 88], subbytes_out[ 55: 48], subbytes_out[ 15:  8], subbytes_out[103: 96],
        subbytes_out[ 63: 56], subbytes_out[ 23: 16], subbytes_out[111:104], subbytes_out[ 71: 64],
        subbytes_out[ 31: 24], subbytes_out[119:112], subbytes_out[ 79: 72], subbytes_out[ 39: 32]
    };

    // -------------------------------------------------------------------------
    // 3. MixColumns: GF(2^8) polynomial matrix multiplication per 32-bit column
    // -------------------------------------------------------------------------
    function [7:0] xtime;
        input [7:0] b;
        begin
            xtime = {b[6:0], 1'b0} ^ (8'h1b & {8{b[7]}});
        end
    endfunction

    function [31:0] mix_col;
        input [31:0] col;
        reg [7:0] s0, s1, s2, s3;
        reg [7:0] sum;
        begin
            s0  = col[31:24];
            s1  = col[23:16];
            s2  = col[15:8];
            s3  = col[7:0];
            sum = s0 ^ s1 ^ s2 ^ s3;
            mix_col[31:24] = s0 ^ sum ^ xtime(s0 ^ s1);
            mix_col[23:16] = s1 ^ sum ^ xtime(s1 ^ s2);
            mix_col[15:8]  = s2 ^ sum ^ xtime(s2 ^ s3);
            mix_col[7:0]   = s3 ^ sum ^ xtime(s3 ^ s0);
        end
    endfunction

    wire [127:0] mixcols_out;
    assign mixcols_out = {
        mix_col(shiftrows_out[127:96]),
        mix_col(shiftrows_out[ 95:64]),
        mix_col(shiftrows_out[ 63:32]),
        mix_col(shiftrows_out[ 31: 0])
    };

    // -------------------------------------------------------------------------
    // 4. On-the-Fly Key Schedule Expansion (Rcon + 32-bit word XOR chain)
    // -------------------------------------------------------------------------
    function [7:0] rcon_val;
        input [3:0] r;
        begin
            case (r)
                4'd1:    rcon_val = 8'h01;
                4'd2:    rcon_val = 8'h02;
                4'd3:    rcon_val = 8'h04;
                4'd4:    rcon_val = 8'h08;
                4'd5:    rcon_val = 8'h10;
                4'd6:    rcon_val = 8'h20;
                4'd7:    rcon_val = 8'h40;
                4'd8:    rcon_val = 8'h80;
                4'd9:    rcon_val = 8'h1b;
                4'd10:   rcon_val = 8'h36;
                default: rcon_val = 8'h00;
            endcase
        end
    endfunction

    wire [31:0] w0_next = round_key_reg[127:96] ^ ks_subword_out ^ {rcon_val(round_cnt), 24'h0};
    wire [31:0] w1_next = round_key_reg[ 95:64] ^ w0_next;
    wire [31:0] w2_next = round_key_reg[ 63:32] ^ w1_next;
    wire [31:0] w3_next = round_key_reg[ 31: 0] ^ w2_next;
    wire [127:0] next_round_key = {w0_next, w1_next, w2_next, w3_next};

    // -------------------------------------------------------------------------
    // 5. Next Round State Selection & Sequential Datapath
    // -------------------------------------------------------------------------
    wire [127:0] round_datapath_out = (round_cnt == 4'd10) ? shiftrows_out : mixcols_out;
    wire [127:0] next_state         = round_datapath_out ^ next_round_key;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state_reg     <= 128'd0;
            round_key_reg <= 128'd0;
            round_cnt     <= 4'd0;
            ciphertext_o  <= 128'd0;
            valid_o       <= 1'b0;
            busy_o        <= 1'b0;
        end else if (scan_en_i) begin
            // Unprotected DFT Scan Mode: state_reg acts as a 128-bit shift register!
            // An attacker can run 1 round, assert scan_en_i, and shift out state_reg.
            state_reg <= {state_reg[126:0], scan_in_i};
        end else begin
            valid_o <= 1'b0;
            if (start_i && !busy_o) begin
                // Round 0: Initial AddRoundKey
                state_reg     <= plaintext_i ^ key_i;
                round_key_reg <= key_i;
                round_cnt     <= 4'd1;
                busy_o        <= 1'b1;
            end else if (busy_o) begin
                state_reg     <= next_state;
                round_key_reg <= next_round_key;
                if (round_cnt == 4'd10) begin
                    ciphertext_o <= next_state;
                    valid_o      <= 1'b1;
                    busy_o       <= 1'b0;
                    round_cnt    <= 4'd0;
                end else begin
                    round_cnt    <= round_cnt + 4'd1;
                end
            end
        end
    end

endmodule
