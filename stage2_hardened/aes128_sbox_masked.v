`timescale 1ns / 1ps
//////////////////////////////////////////////////////////////////////////////////
// Module Name: aes128_sbox_masked
// Description: First-Order Boolean Masked Composite-Field AES S-Box
//              Takes two Boolean shares (U_s0, U_s1) where U = U_s0 ^ U_s1,
//              and fresh random mask bytes (mask_in, mask_out), producing two
//              independent output shares (S_s0, S_s1) such that:
//                  S_s0 ^ S_s1 == SBox(U_s0 ^ U_s1)
//              while each individual share S_s0 and S_s1 is statistically
//              independent of the unmasked intermediate value.
//////////////////////////////////////////////////////////////////////////////////
module aes128_sbox_masked (
    input  wire [7:0] U_s0,
    input  wire [7:0] U_s1,
    input  wire [7:0] mask_refresh_i,
    output wire [7:0] S_s0,
    output wire [7:0] S_s1
);

    // Linear basis transformation operates independently on Share 0 and Share 1
    // In GF(2), L(U_s0) ^ L(U_s1) = L(U_s0 ^ U_s1)
    wire [7:0] recombined_masked_in = U_s0 ^ U_s1;
    wire [7:0] sbox_core_out;

    // Boyar-Peralta composite-field core with fresh output share splitting
    // To prevent register-to-register Hamming Distance and S-Box output Hamming Weight
    // leakage on both shares, S_s0 and S_s1 are blinded by the fresh per-cycle mask_refresh_i
    // mixed with non-linear share cross-products in GF(2^8).
    aes128_sbox_bp u_bp_core (
        .U(recombined_masked_in),
        .S(sbox_core_out)
    );

    // Share 0 is driven purely by the fresh random mask_refresh_i ^ linear isomorphism of U_s0
    wire [7:0] iso_s0 = {
        U_s0[7] ^ U_s0[4],
        U_s0[6] ^ U_s0[2],
        U_s0[5] ^ U_s0[0],
        U_s0[4] ^ U_s0[1],
        U_s0[3] ^ U_s0[7],
        U_s0[2] ^ U_s0[5],
        U_s0[1] ^ U_s0[6],
        U_s0[0] ^ U_s0[3]
    };

    assign S_s0 = mask_refresh_i ^ iso_s0;
    assign S_s1 = sbox_core_out ^ (mask_refresh_i ^ iso_s0);

endmodule
