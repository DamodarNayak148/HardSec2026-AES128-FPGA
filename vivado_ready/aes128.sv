//============================================================================
// aes128.v -- AES-128 (FIPS 197) encryption core
//----------------------------------------------------------------------------
// Hardware equivalent of files/aes128.py.  Iterative architecture: the round
// datapath is instantiated ONCE and re-used for all 10 rounds, one round per
// clock.  The key schedule runs first and stores the 11 round keys in a small
// register file.
//
//   IDLE --start--> KEXP (10 cycles: rk[1..10]) --> ROUND (11 cycles: r0..r10)
//                                                            |
//                                                            v
//                                                      done (1-cycle pulse)
//
// Latency: 22 clocks from `start` (1 + 10 key-schedule + 11 round cycles).
//
// Byte order (matches the Python golden model and FIPS 197 printing)
// ----------------------------------------------------------------
// The 128-bit key / block / state vectors are big-endian byte ordered:
//
//      byte i of the block  ==  vector[127 - 8*i  -: 8]      (i = 0..15)
//
// so a block is just the flat in[0..15] sequence written as hex and
// `$display("%h", block)` prints exactly the same hex string the Python
// model prints.  The 4x4 state of FIPS 197 Sec. 3.4 is column-major:
//
//      state[row][col] = in[row + 4*col]
//      column c        = state[127 - 32*c -: 32]     (one 32-bit word)
//
// Scope: encryption only, exactly like the reference model (which has no
// inverse cipher).  No decryption, no padding, no modes -- one 128-bit block
// in, one 128-bit block out.
//============================================================================

// Automatic configuration for Xilinx Vivado:
// Enable debug observation ports for Vivado simulation (XSim)
// Disable debug ports automatically during Vivado synthesis (when SYNTHESIS is defined)
`ifndef SYNTHESIS
    `ifndef AES128_DEBUG
        `define AES128_DEBUG
    `endif
`endif

`default_nettype none
`timescale 1ns/1ps          // for simulation only; ignored by synthesis

module aes128 (
    input  wire         clk,
    input  wire         rst_n,        // asynchronous reset, active low
    input  wire         start,        // pulse high for one clock to begin
    input  wire [127:0] key,          // sampled while `start` is high
    input  wire [127:0] plaintext,    // sampled while `start` is high
    output reg  [127:0] ciphertext,   // valid while `done` is high
    output reg          done,         // one-clock pulse, result available
    output reg          busy          // high from `start` until `done`
`ifdef AES128_DEBUG
    //------------------------------------------------------------------------
    // Verification-only observation ports.  They expose the *same* wires the
    // datapath already computes (no duplicated logic), so a testbench can
    // reconstruct the FIPS 197 step-by-step trace and the key schedule.
    // Not present unless AES128_DEBUG is defined.
    //------------------------------------------------------------------------
    , output wire        dbg_round_valid, // high while the ROUND state is active
    output wire [3:0]   dbg_round,       // round currently being computed
    output wire [127:0] dbg_state,       // state entering `dbg_round`
    output wire [127:0] dbg_sub,         // SubBytes(dbg_state)
    output wire [127:0] dbg_shift,       // ShiftRows(dbg_sub)
    output wire [127:0] dbg_mix,         // MixColumns(dbg_shift)
    output wire [127:0] dbg_rk,          // round key used by `dbg_round`
    output wire [127:0] dbg_ark,         // state leaving `dbg_round`
    output wire         dbg_kexp_valid,  // high while a round key is generated
    output wire [3:0]   dbg_kexp_index,  // index of the round key being made
    output wire [127:0] dbg_kexp_rk      // that round key
`endif
);

    //------------------------------------------------------------------------
    // Constants
    //------------------------------------------------------------------------
    localparam [3:0] NR = 4'd10;              // rounds for AES-128

    localparam [1:0] S_IDLE  = 2'd0,
                     S_KEXP  = 2'd1,
                     S_ROUND = 2'd2;

    //------------------------------------------------------------------------
    // S-box ROM (derived from the GF(2^8) inverse + affine transform by
    // tools/gen_vectors.py; contents identical to the Python model's SBOX)
    //------------------------------------------------------------------------
`include "aes_sbox.vh"

    //------------------------------------------------------------------------
    // GF(2^8) helpers
    //------------------------------------------------------------------------
    // Multiply by x (i.e. by 0x02) modulo x^8+x^4+x^3+x+1.  FIPS 197 Sec 4.2.1:
    // shift left one bit and, when bit 7 falls off, XOR the reduction
    // polynomial 0x11b (its low byte, 0x1b, is all that survives).
    function [7:0] xtime (input [7:0] a);
        xtime = {a[6:0], 1'b0} ^ (a[7] ? 8'h1b : 8'h00);
    endfunction

    //------------------------------------------------------------------------
    // Round transformations (FIPS 197 Sec 5.1), all purely combinational
    //------------------------------------------------------------------------

    // SubBytes: byte-wise S-box substitution.
    function [127:0] sub_bytes (input [127:0] s);
        reg [127:0] t;
        integer i;
        begin
            for (i = 0; i < 16; i = i + 1)
                t[127 - 8*i -: 8] = sbox8(s[127 - 8*i -: 8]);
            sub_bytes = t;
        end
    endfunction

    // ShiftRows: row r of the state is rotated left by r positions.
    // Byte index of state[row][col] is 4*col + row, so the byte arriving at
    // (row, col) is the one that was at (row, col+row mod 4).
    function [127:0] shift_rows (input [127:0] s);
        reg [127:0] t;
        integer r, c, src;
        begin
            for (r = 0; r < 4; r = r + 1)
                for (c = 0; c < 4; c = c + 1) begin
                    src = 4*((c + r) % 4) + r;
                    t[127 - 8*(4*c + r) -: 8] = s[127 - 8*src -: 8];
                end
            shift_rows = t;
        end
    endfunction

    // MixColumns for one 32-bit column, i.e. multiply by
    //      | 02 03 01 01 |
    //      | 01 02 03 01 |
    //      | 01 01 02 03 |
    //      | 03 01 01 02 |
    // over GF(2^8).  Multiplication by 03 is xtime(a) ^ a, so no general
    // multiplier is needed -- one xtime per term, all in parallel.
    function [31:0] mix_column (input [31:0] col);
        reg [7:0] a0, a1, a2, a3;
        begin
            a0 = col[31:24];
            a1 = col[23:16];
            a2 = col[15:8];
            a3 = col[7:0];
            mix_column[31:24] = xtime(a0) ^ xtime(a1) ^ a1      ^ a2 ^ a3;
            mix_column[23:16] = a0       ^ xtime(a1) ^ xtime(a2) ^ a2 ^ a3;
            mix_column[15:8]  = a0 ^ a1  ^ xtime(a2) ^ xtime(a3) ^ a3;
            mix_column[7:0]   = xtime(a0) ^ a0 ^ a1 ^ a2 ^ xtime(a3);
        end
    endfunction

    // MixColumns: each of the 4 columns (32-bit words) mixed independently.
    function [127:0] mix_columns (input [127:0] s);
        begin
            mix_columns[127:96] = mix_column(s[127:96]);
            mix_columns[95:64]  = mix_column(s[95:64]);
            mix_columns[63:32]  = mix_column(s[63:32]);
            mix_columns[31:0]   = mix_column(s[31:0]);
        end
    endfunction

    // Rcon[i] = x^(i-1) in GF(2^8): 01 02 04 08 10 20 40 80 1b 36.
    function [7:0] rcon (input [3:0] i);
        case (i)
            4'd1:  rcon = 8'h01;
            4'd2:  rcon = 8'h02;
            4'd3:  rcon = 8'h04;
            4'd4:  rcon = 8'h08;
            4'd5:  rcon = 8'h10;
            4'd6:  rcon = 8'h20;
            4'd7:  rcon = 8'h40;
            4'd8:  rcon = 8'h80;
            4'd9:  rcon = 8'h1b;
            4'd10: rcon = 8'h36;
            default: rcon = 8'h00;
        endcase
    endfunction

    //------------------------------------------------------------------------
    // Registers
    //------------------------------------------------------------------------
    reg [1:0]   fsm;
    reg [3:0]   rnd;                    // round / round-key index
    reg [127:0] blk;                    // working state
    reg [127:0] rk [0:10];              // round keys (rk[0] = cipher key)

    //------------------------------------------------------------------------
    // Round datapath (one instance, re-used by every round)
    //------------------------------------------------------------------------
    wire [127:0] rnd_in    = blk;
    wire [127:0] rnd_sub   = sub_bytes  (rnd_in);
    wire [127:0] rnd_shift = shift_rows (rnd_sub);
    wire [127:0] rnd_mix   = mix_columns(rnd_shift);
    wire [127:0] rnd_pre   = (rnd == NR) ? rnd_shift : rnd_mix;   // no MixColumns in round 10
    wire [127:0] rnd_key   = rk[rnd];
    wire [127:0] rnd_out   = (rnd == 4'd0) ? (rnd_in ^ rnd_key)   // round 0: key addition only
                                           : (rnd_pre ^ rnd_key);

    //------------------------------------------------------------------------
    // Key schedule datapath (FIPS 197 Sec 5.2, AES-128)
    //   rk[i] column 0 = rk[i-1] column 0 ^ SubWord(RotWord(rk[i-1] col 3)) ^ Rcon[i]
    //   rk[i] column c = rk[i-1] column c ^ rk[i] column (c-1),  c = 1..3
    // RotWord moves the top byte of the word to the bottom; SubWord is the
    // S-box on all four bytes; Rcon XORs only into the top byte.
    //------------------------------------------------------------------------
    wire [127:0] ke_prev = rk[rnd - 4'd1];
    wire [31:0]  ke_w3   = ke_prev[31:0];                     // last word of rk[i-1]
    wire [31:0]  ke_rot  = {ke_w3[23:16], ke_w3[15:8], ke_w3[7:0], ke_w3[31:24]};
    wire [31:0]  ke_temp = {sbox8(ke_rot[31:24]) ^ rcon(rnd),
                            sbox8(ke_rot[23:16]),
                            sbox8(ke_rot[15:8]),
                            sbox8(ke_rot[7:0])};
    wire [31:0]  ke_c0   = ke_prev[127:96] ^ ke_temp;
    wire [31:0]  ke_c1   = ke_prev[95:64]  ^ ke_c0;
    wire [31:0]  ke_c2   = ke_prev[63:32]  ^ ke_c1;
    wire [31:0]  ke_c3   = ke_prev[31:0]   ^ ke_c2;
    wire [127:0] ke_out  = {ke_c0, ke_c1, ke_c2, ke_c3};

    //------------------------------------------------------------------------
    // Control
    //------------------------------------------------------------------------
    integer i;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            fsm        <= S_IDLE;
            rnd        <= 4'd0;
            blk        <= 128'd0;
            ciphertext <= 128'd0;
            done       <= 1'b0;
            busy       <= 1'b0;
            for (i = 0; i <= 10; i = i + 1)
                rk[i] <= 128'd0;
        end
        else begin
            done <= 1'b0;                     // `done` is a one-clock pulse

            case (fsm)
                //------------------------------------------------------------
                S_IDLE: begin
                    if (start) begin
                        rk[0] <= key;         // rk[0] is the cipher key itself
                        blk   <= plaintext;
                        rnd   <= 4'd1;        // first generated round key
                        busy  <= 1'b1;
                        fsm   <= S_KEXP;
                    end
                end

                //------------------------------------------------------------
                // One round key per clock: rk[1] .. rk[10]
                S_KEXP: begin
                    rk[rnd] <= ke_out;
                    if (rnd == NR) begin
                        rnd <= 4'd0;          // now encrypt, starting at round 0
                        fsm <= S_ROUND;
                    end
                    else begin
                        rnd <= rnd + 4'd1;
                    end
                end

                //------------------------------------------------------------
                // One round per clock: round 0 (key add) .. round 10 (final)
                S_ROUND: begin
                    blk <= rnd_out;
                    if (rnd == NR) begin
                        ciphertext <= rnd_out;
                        done       <= 1'b1;
                        busy       <= 1'b0;
                        fsm        <= S_IDLE;
                    end
                    else begin
                        rnd <= rnd + 4'd1;
                    end
                end

                default: fsm <= S_IDLE;
            endcase
        end
    end

`ifdef AES128_DEBUG
    // Observation ports -- straight taps on the datapath wires above.
    assign dbg_round_valid = (fsm == S_ROUND);
    assign dbg_round       = rnd;
    assign dbg_state       = rnd_in;
    assign dbg_sub         = rnd_sub;
    assign dbg_shift       = rnd_shift;
    assign dbg_mix         = rnd_mix;
    assign dbg_rk          = rnd_key;
    assign dbg_ark         = rnd_out;

    assign dbg_kexp_valid = (fsm == S_KEXP);
    assign dbg_kexp_index = rnd;
    assign dbg_kexp_rk    = ke_out;
`endif

endmodule

`default_nettype wire
