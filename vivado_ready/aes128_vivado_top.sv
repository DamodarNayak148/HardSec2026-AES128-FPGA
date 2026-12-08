//============================================================================
// aes128_vivado_top.sv -- FPGA Top-Level Register Wrapper for Xilinx Vivado
//----------------------------------------------------------------------------
// Solves Vivado's physical I/O pin exhaustion issue:
// The raw core needs 389 I/O pins (128-bit key + 128-bit PT + 128-bit CT + ctrl),
// which exceeds the package pin capacity of standard FPGA boards (Basys3, Nexys,
// Pynq, CW305).
//
// This wrapper exposes a standard 32-bit memory-mapped register interface
// requiring only ~72 pins:
//
//   Address Map (Word-aligned: addr[3:0]):
//     0x00..0x03 : KEY_REG[0..3]        (128-bit Key: 4 x 32-bit words)
//     0x04..0x07 : PT_REG[0..3]         (128-bit Plaintext: 4 x 32-bit words)
//     0x08..0x0B : CT_REG[0..3] (RO)    (128-bit Ciphertext: 4 x 32-bit words)
//     0x0C       : CTRL_STATUS_REG      [0] = start (W1P), [1] = busy (RO), [2] = done (RO)
//============================================================================

`timescale 1ns/1ps

module aes128_vivado_top (
    input  wire        clk,
    input  wire        rst_n,
    input  wire [3:0]  addr,       // 4-bit register address (16 words)
    input  wire        we,         // write enable
    input  wire [31:0] wdata,      // 32-bit write data bus
    output reg  [31:0] rdata,      // 32-bit read data bus
    output wire        irq_done    // interrupt / status pin
);

    reg  [127:0] reg_key;
    reg  [127:0] reg_pt;
    reg          reg_start;
    wire [127:0] wire_ct;
    wire         wire_done;
    wire         wire_busy;

    // Instantiate AES-128 Hardware Core
    aes128 u_aes128_core (
        .clk        (clk),
        .rst_n      (rst_n),
        .start      (reg_start),
        .key        (reg_key),
        .plaintext  (reg_pt),
        .ciphertext (wire_ct),
        .done       (wire_done),
        .busy       (wire_busy)
    );

    assign irq_done = wire_done;

    // 32-bit Bus Write Logic
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            reg_key   <= 128'd0;
            reg_pt    <= 128'd0;
            reg_start <= 1'b0;
        end else begin
            reg_start <= 1'b0; // start is self-clearing single pulse
            if (we) begin
                case (addr)
                    4'h0: reg_key[127:96] <= wdata;
                    4'h1: reg_key[95:64]  <= wdata;
                    4'h2: reg_key[63:32]  <= wdata;
                    4'h3: reg_key[31:0]   <= wdata;
                    4'h4: reg_pt[127:96]  <= wdata;
                    4'h5: reg_pt[95:64]   <= wdata;
                    4'h6: reg_pt[63:32]   <= wdata;
                    4'h7: reg_pt[31:0]    <= wdata;
                    4'hC: reg_start       <= wdata[0];
                    default: ;
                endcase
            end
        end
    end

    // 32-bit Bus Read Logic
    always @(*) begin
        case (addr)
            4'h0: rdata = reg_key[127:96];
            4'h1: rdata = reg_key[95:64];
            4'h2: rdata = reg_key[63:32];
            4'h3: rdata = reg_key[31:0];
            4'h4: rdata = reg_pt[127:96];
            4'h5: rdata = reg_pt[95:64];
            4'h6: rdata = reg_pt[63:32];
            4'h7: rdata = reg_pt[31:0];
            4'h8: rdata = wire_ct[127:96];
            4'h9: rdata = wire_ct[95:64];
            4'hA: rdata = wire_ct[63:32];
            4'hB: rdata = wire_ct[31:0];
            4'hC: rdata = {29'd0, wire_done, wire_busy, reg_start};
            default: rdata = 32'd0;
        endcase
    end

endmodule
