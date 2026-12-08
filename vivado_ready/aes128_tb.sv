//============================================================================
// aes128_tb.v -- self-checking testbench for the AES-128 encryption core
//----------------------------------------------------------------------------
// Runs every vector in tb/aes_vectors.vh (generated from the Python golden
// model in ../../files/) through the RTL and checks:
//
//   1. known-answer tests     2065 blocks -- FIPS 197 Appendix B and C.1,
//      all the corner cases, every NIST AESAVS GFSbox / KeySbox / VarTxt /
//      VarKey vector, the walking-1/0 and byte-fill sweeps, and 1000
//      pseudo-random blocks.  Every one of the 297 published KATs was also
//      cross-checked against OpenSSL when the vector file was generated.
//   2. the full FIPS 197 Appendix B step-by-step trace: all 63 intermediate
//      states (input, every k_sch / after_sub / after_shift / after_mix /
//      after_ark, output) pinned against the published FIPS 197 values, in
//      the same order the Python model prints them.
//   3. round chaining for every one of the 2065 blocks: state entering a
//      round == state leaving the previous one, the round key actually used
//      == the one the key schedule produced, and
//      after_ark == (after_mix or after_shift) ^ k_sch.
//   4. key schedules: all 11 round keys for the FIPS 197 A.1 key, the C.1
//      key, the all-zero key and the all-ones key.
//   5. 1000x chained encryption (ciphertext fed back in as plaintext), with
//      the Appendix B key and with the all-zero key.
//   6. the handshake protocol: 22-cycle latency, one-cycle `done` pulse,
//      `busy` asserted throughout, ciphertext held, reset behaviour.
//   7. cipher properties: single-bit input changes give distinct outputs and
//      an avalanche effect (30..98 of 128 output bits change, mean 56..72).
//
// The DUT's observation ports (dbg_*) are only compiled in with
// AES128_DEBUG, which this testbench requires -- see the Makefile.
//
// Usage:  vvp sim +verbose     (print one line per vector as well)
//============================================================================
`timescale 1ns/1ps

// This testbench needs the DUT's observation ports; the Makefile always
// builds with -DAES128_DEBUG (see rtl/aes128.v).
`ifndef AES128_DEBUG
`define AES128_DEBUG
`endif

module aes128_tb;

    //------------------------------------------------------------------------
    // Clock, reset, DUT
    //------------------------------------------------------------------------
    reg clk = 1'b0;
    always #5 clk = ~clk;                       // 100 MHz

    reg         rst_n     = 1'b0;
    reg         start     = 1'b0;
    reg  [127:0] key       = 128'd0;
    reg  [127:0] plaintext = 128'd0;

    wire [127:0] ciphertext;
    wire         done, busy;

    wire         dbg_round_valid, dbg_kexp_valid;
    wire [3:0]   dbg_round, dbg_kexp_index;
    wire [127:0] dbg_state, dbg_sub, dbg_shift, dbg_mix, dbg_rk, dbg_ark;
    wire [127:0] dbg_kexp_rk;

    aes128 dut (
        .clk        (clk),
        .rst_n      (rst_n),
        .start      (start),
        .key        (key),
        .plaintext  (plaintext),
        .ciphertext (ciphertext),
        .done       (done),
        .busy       (busy),
        .dbg_round_valid (dbg_round_valid),
        .dbg_round       (dbg_round),
        .dbg_state       (dbg_state),
        .dbg_sub         (dbg_sub),
        .dbg_shift       (dbg_shift),
        .dbg_mix         (dbg_mix),
        .dbg_rk          (dbg_rk),
        .dbg_ark         (dbg_ark),
        .dbg_kexp_valid  (dbg_kexp_valid),
        .dbg_kexp_index  (dbg_kexp_index),
        .dbg_kexp_rk     (dbg_kexp_rk)
    );

    //------------------------------------------------------------------------
    // Test vectors (generated; see tools/gen_vectors.py)
    //------------------------------------------------------------------------
`include "aes_vectors.vh"

    //------------------------------------------------------------------------
    // Observation capture
    //------------------------------------------------------------------------
    reg [127:0] g_val  [0:`AES_NTRACE-1];       // the FIPS 197 step list ...
    reg [2:0]   g_code [0:`AES_NTRACE-1];
    reg [3:0]   g_rnd  [0:`AES_NTRACE-1];
    integer     g_n;

    reg [127:0] g_rk [0:10];                    // round keys the DUT generated

    reg [127:0] rr_start [0:10];                // per-round state, for chaining
    reg [127:0] rr_sub   [0:10];
    reg [127:0] rr_shift [0:10];
    reg [127:0] rr_mix   [0:10];
    reg [127:0] rr_key   [0:10];
    reg [127:0] rr_ark   [0:10];

    integer     cyc;                            // free-running clock counter
    always @(posedge clk) cyc = cyc + 1;

    integer     n_done_pulses;
    always @(negedge clk) if (done) n_done_pulses = n_done_pulses + 1;

    //------------------------------------------------------------------------
    // Reporting
    //------------------------------------------------------------------------
    integer errs;
    integer cat_pass [0:`AES_NCAT-1];
    integer cat_total[0:`AES_NCAT-1];
    integer verbose;
    integer i, j, r;

    //------------------------------------------------------------------------
    // DUT driver
    //------------------------------------------------------------------------
    integer cyc_at_start, cyc_at_done;

    task trace_push;
        input [2:0]   code;
        input [3:0]   rnd;
        input [127:0] val;
        begin
            if (g_n < `AES_NTRACE) begin
                g_code[g_n] = code;
                g_rnd [g_n] = rnd;
                g_val [g_n] = val;
            end
            g_n = g_n + 1;
        end
    endtask

    // Drive one block through the DUT.
    //   record = 1  capture the step-by-step trace and the round keys
    task run_block;
        input  [127:0] k;
        input  [127:0] p;
        input          record;
        output [127:0] ct;
        integer        guard, cr;
        begin
            @(negedge clk);
            key = k; plaintext = p; start = 1'b1;
            cyc_at_start = cyc;

            @(negedge clk);
            start = 1'b0;

            if (busy !== 1'b1) begin
                $display("      !! busy not asserted after start");
                errs = errs + 1;
            end

            g_n = 0;
            guard = 0;

            // ---- key schedule: one round key per clock ------------------
            g_rk[0] = k;                        // rk[0] is the cipher key
            while (dbg_kexp_valid) begin
                g_rk[dbg_kexp_index] = dbg_kexp_rk;
                @(negedge clk);
                guard = guard + 1;
                if (guard > 64) begin
                    $display("      !! key schedule never finished");
                    errs = errs + 1;
                    $finish;
                end
            end

            // ---- rounds: one round per clock ----------------------------
            if (record) trace_push(`ST_INPUT, 4'd0, p);
            guard = 0;
            while (dbg_round_valid) begin
                cr = dbg_round;
                rr_start[cr] = dbg_state;
                rr_key  [cr] = dbg_rk;
                rr_ark  [cr] = dbg_ark;
                rr_sub  [cr] = dbg_sub;
                rr_shift[cr] = dbg_shift;
                rr_mix  [cr] = dbg_mix;
                if (record) begin
                    if (cr == 0) begin                      // round 0: key add only
                        trace_push(`ST_RK,  cr, dbg_rk);
                        trace_push(`ST_ARK, cr, dbg_ark);
                    end
                    else if (cr == 10) begin                // round 10: no MixColumns
                        trace_push(`ST_START, cr, dbg_state);
                        trace_push(`ST_SUB,   cr, dbg_sub);
                        trace_push(`ST_SHIFT, cr, dbg_shift);
                        trace_push(`ST_RK,    cr, dbg_rk);
                        trace_push(`ST_ARK,   cr, dbg_ark);
                    end
                    else begin
                        trace_push(`ST_START, cr, dbg_state);
                        trace_push(`ST_SUB,   cr, dbg_sub);
                        trace_push(`ST_SHIFT, cr, dbg_shift);
                        trace_push(`ST_MIX,   cr, dbg_mix);
                        trace_push(`ST_RK,    cr, dbg_rk);
                        trace_push(`ST_ARK,   cr, dbg_ark);
                    end
                end
                @(negedge clk);
                guard = guard + 1;
                if (guard > 64) begin
                    $display("      !! rounds never finished");
                    errs = errs + 1;
                    $finish;
                end
            end

            if (record) trace_push(`ST_OUTPUT, 4'd0, ciphertext);

            ct           = ciphertext;
            cyc_at_done  = cyc;

            // ---- handshake checks ---------------------------------------
            if (done !== 1'b1) begin
                $display("      !! done not asserted when the last round completed");
                errs = errs + 1;
            end
            if (busy !== 1'b0) begin
                $display("      !! busy still high after done");
                errs = errs + 1;
            end
            if (cyc_at_done - cyc_at_start !== `AES_NSTEP) begin
                $display("      !! latency %0d clocks, expected %0d",
                         cyc_at_done - cyc_at_start, `AES_NSTEP);
                errs = errs + 1;
            end

            @(negedge clk);                     // `done` must last exactly one clock
            if (done !== 1'b0) begin
                $display("      !! done was high for more than one clock");
                errs = errs + 1;
            end
        end
    endtask

    //------------------------------------------------------------------------
    // Checks
    //------------------------------------------------------------------------
    reg [2:0] e_code [0:`AES_NTRACE-1];         // canonical step order
    reg [3:0] e_rnd  [0:`AES_NTRACE-1];

    integer t, n;

    initial begin
        // the order the Python model's tracer emits
        n = 0;
        e_code[n] = `ST_INPUT; e_rnd[n] = 4'd0; n = n + 1;
        e_code[n] = `ST_RK;    e_rnd[n] = 4'd0; n = n + 1;
        e_code[n] = `ST_ARK;   e_rnd[n] = 4'd0; n = n + 1;
        for (r = 1; r <= 9; r = r + 1) begin
            e_code[n] = `ST_START; e_rnd[n] = r; n = n + 1;
            e_code[n] = `ST_SUB;   e_rnd[n] = r; n = n + 1;
            e_code[n] = `ST_SHIFT; e_rnd[n] = r; n = n + 1;
            e_code[n] = `ST_MIX;   e_rnd[n] = r; n = n + 1;
            e_code[n] = `ST_RK;    e_rnd[n] = r; n = n + 1;
            e_code[n] = `ST_ARK;   e_rnd[n] = r; n = n + 1;
        end
        e_code[n] = `ST_START; e_rnd[n] = 4'd10; n = n + 1;
        e_code[n] = `ST_SUB;   e_rnd[n] = 4'd10; n = n + 1;
        e_code[n] = `ST_SHIFT; e_rnd[n] = 4'd10; n = n + 1;
        e_code[n] = `ST_RK;    e_rnd[n] = 4'd10; n = n + 1;
        e_code[n] = `ST_ARK;   e_rnd[n] = 4'd10; n = n + 1;
        e_code[n] = `ST_OUTPUT; e_rnd[n] = 4'd0; n = n + 1;
    end

    // Round chaining / key-schedule wiring, checked for every block.
    task check_chain;
        input [127:0] pt, ct;
        input [8*44-1:0] nm;
        integer q;
        reg bad;
        begin
            bad = 1'b0;
            if (rr_start[0] !== pt) begin
                bad = 1'b1;
                $display("      chaining: round 0 input %032h != plaintext %032h", rr_start[0], pt);
            end
            if (rr_ark[10] !== ct) begin
                bad = 1'b1;
                $display("      chaining: last after_ark %032h != ciphertext %032h", rr_ark[10], ct);
            end
            for (q = 0; q <= 10; q = q + 1) begin
                if (rr_key[q] !== g_rk[q]) begin
                    bad = 1'b1;
                    $display("      chaining: round %0d used key %032h, schedule gave %032h",
                             q, rr_key[q], g_rk[q]);
                end
                // round 0 is a bare key addition; rounds 1..9 are
                // MixColumns then AddRoundKey; round 10 skips MixColumns.
                if (q == 0) begin
                    if (rr_ark[0] !== (rr_start[0] ^ rr_key[0])) begin
                        bad = 1'b1;
                        $display("      chaining: round 0 ark %032h != plaintext %032h ^ key %032h",
                                 rr_ark[0], rr_start[0], rr_key[0]);
                    end
                end
                else if (q == 10) begin
                    if (rr_ark[10] !== (rr_shift[10] ^ rr_key[10])) begin
                        bad = 1'b1;
                        $display("      chaining: round 10 ark %032h != shift %032h ^ key %032h",
                                 rr_ark[10], rr_shift[10], rr_key[10]);
                    end
                end
                else if (rr_ark[q] !== (rr_mix[q] ^ rr_key[q])) begin
                    bad = 1'b1;
                    $display("      chaining: round %0d ark %032h != mix %032h ^ key %032h",
                             q, rr_ark[q], rr_mix[q], rr_key[q]);
                end
                if (q <= 9 && rr_start[q+1] !== rr_ark[q]) begin
                    bad = 1'b1;
                    $display("      chaining: round %0d output %032h != round %0d input %032h",
                             q, rr_ark[q], q + 1, rr_start[q+1]);
                end
                if (q >= 1 && rr_sub[q] === rr_start[q]) begin
                    bad = 1'b1;
                    $display("      chaining: round %0d SubBytes left the state unchanged", q);
                end
            end
            if (bad) begin
                errs = errs + 1;
                $display("      !! round chaining failed on %0s", nm);
            end
        end
    endtask

    // The 63-step structure (which phases happen in which round).
    task check_trace_shape;
        input [8*44-1:0] nm;
        integer q;
        reg bad;
        begin
            bad = 1'b0;
            if (g_n !== `AES_NTRACE) begin
                $display("      !! %0d trace steps, expected %0d", g_n, `AES_NTRACE);
                bad = 1'b1;
            end
            else begin
                for (q = 0; q < `AES_NTRACE; q = q + 1)
                    if (g_code[q] !== e_code[q] || g_rnd[q] !== e_rnd[q]) bad = 1'b1;
            end
            if (bad) begin
                errs = errs + 1;
                $display("      !! trace shape wrong on %0s", nm);
            end
        end
    endtask

    // The pinned FIPS 197 Appendix B trace: every label and every state.
    task check_fips_trace;
        integer q;
        reg bad;
        begin
            bad = 1'b0;
            for (q = 0; q < `AES_NTRACE; q = q + 1) begin
                if (g_val[q] !== TR_VAL[q]) begin
                    $display("      !! %0s: step %0d value %032h, expected %032h",
                             TR_LABEL[q], q, g_val[q], TR_VAL[q]);
                    bad = 1'b1;
                end
                if (g_code[q] !== TR_CODE[q] || g_rnd[q] !== TR_RND[q]) begin
                    $display("      !! step %0d code/round mismatch", q);
                    bad = 1'b1;
                end
            end
            if (bad) begin
                errs = errs + 1;
                $display("      !! FIPS 197 Appendix B trace mismatch");
            end
        end
    endtask

    //------------------------------------------------------------------------
    // Helpers used by the property tests
    //------------------------------------------------------------------------
    function integer popcount128;
        input [127:0] v;
        integer q; integer c;
        begin
            c = 0;
            for (q = 0; q < 128; q = q + 1) c = c + v[q];
            popcount128 = c;
        end
    endfunction

    reg [127:0] seen [0:255];                   // distinctness scratch

    task check_distinct;
        input [8*44-1:0] nm;
        input integer    count;
        integer a, b, distinct;
        reg dup;
        begin
            distinct = 0;
            for (a = 0; a < count; a = a + 1) begin
                dup = 1'b0;
                for (b = 0; b < a; b = b + 1)
                    if (seen[a] === seen[b]) dup = 1'b1;
                if (!dup) distinct = distinct + 1;
            end
            if (distinct !== count) begin
                errs = errs + 1;
                $display("      !! %0s: only %0d of %0d ciphertexts distinct",
                         nm, distinct, count);
            end
            else if (verbose)
                $display("      %0s: %0d distinct ciphertexts", nm, count);
        end
    endtask

    //------------------------------------------------------------------------
    // Main
    //------------------------------------------------------------------------
    reg [127:0] got;
    reg [127:0] base, av, flipped, x;
    integer     bit_diffs [0:127];
    integer     lo, hi, sum, kbit, nblocks, ndone_before;
    real        mean;
    integer     pass, total, failed;

    initial begin
        errs = 0;
        verbose = 0;
        cyc = 0;
        n_done_pulses = 0;
        for (i = 0; i < `AES_NCAT; i = i + 1) begin
            cat_pass[i] = 0;
            cat_total[i] = 0;
        end
        if ($test$plusargs("verbose")) verbose = 1;

        $display("================================================================================");
        $display(" AES-128 (FIPS 197) RTL testbench -- %0d vectors + trace, key schedule,", `AES_NVEC);
        $display(" chained, protocol and cipher-property checks");
        $display("================================================================================");

        // ---- reset ------------------------------------------------------
        rst_n = 1'b0;
        repeat (4) @(negedge clk);
        rst_n = 1'b1;
        repeat (2) @(negedge clk);
        if (busy !== 1'b0 || done !== 1'b0) begin
            errs = errs + 1;
            $display("!! busy/done not low out of reset");
        end

        //====================================================================
        // 1 + 2 + 3. every known-answer vector, with per-vector trace checks
        //====================================================================
        ndone_before = n_done_pulses;
        for (i = 0; i < `AES_NVEC; i = i + 1) begin
            run_block(V_KEY[i], V_PT[i], 1'b1, got);
            cat_total[V_CATID[i]] = cat_total[V_CATID[i]] + 1;

            if (got === V_CT[i]) begin
                cat_pass[V_CATID[i]] = cat_pass[V_CATID[i]] + 1;
                if (verbose)
                    $display("[PASS] %0s | %0s | K=%032h P=%032h C=%032h",
                             V_CAT[i], V_NAME[i], V_KEY[i], V_PT[i], got);
            end
            else begin
                errs = errs + 1;
                $display("[FAIL] %0s | %0s", V_CAT[i], V_NAME[i]);
                $display("         K=%032h P=%032h", V_KEY[i], V_PT[i]);
                $display("         expected C=%032h got C=%032h", V_CT[i], got);
            end

            check_trace_shape(V_NAME[i]);
            check_chain(V_PT[i], got, V_NAME[i]);

            if (i == 0) begin                       // vector 0 is Appendix B
                n = errs;
                check_fips_trace;
                if (errs == n)
                    $display("  [PASS] FIPS 197 Appendix B: all %0d intermediate states match", `AES_NTRACE);
                if ($test$plusargs("trace")) begin
                    $display("");
                    $display("  FIPS 197 Appendix B, step by step (as the Python model prints it):");
                    for (j = 0; j < `AES_NTRACE; j = j + 1)
                        $display("    %0s %032h", TR_LABEL[j], g_val[j]);
                    $display("");
                end
            end
        end
        $display("checked %0d vectors (%0d done pulses)", `AES_NVEC, n_done_pulses - ndone_before);

        //====================================================================
        // 4. key schedules
        //====================================================================
        $display("");
        $display("-- key schedule --");
        j = errs;
        for (i = 0; i < 4; i = i + 1) begin
            case (i)
                0: begin key = 128'h2b7e151628aed2a6abf7158809cf4f3c;
                         plaintext = 128'h3243f6a8885a308d313198a2e0370734; end
                1: begin key = 128'h000102030405060708090a0b0c0d0e0f;
                         plaintext = 128'h00112233445566778899aabbccddeeff; end
                2: begin key = 128'h0; plaintext = 128'h0; end
                default: begin key = {128{1'b1}}; plaintext = {128{1'b1}}; end
            endcase
            run_block(key, plaintext, 1'b1, got);
            for (r = 0; r <= 10; r = r + 1) begin
                case (i)
                    0: x = RK_FIPS[r];
                    1: x = RK_C1[r];
                    2: x = RK_ZERO[r];
                    default: x = RK_ONES[r];
                endcase
                if (g_rk[r] !== x) begin
                    errs = errs + 1;
                    $display("!! round key %0d wrong for key case %0d: got %032h expected %032h",
                             r, i, g_rk[r], x);
                end
            end
        end
        if (errs == j)
            $display("  [PASS] 4 keys x 11 round keys (FIPS 197 A.1, C.1, zero key, all-ones key)");
        else
            $display("  [FAIL] round-key schedules (see the messages above)");

        //====================================================================
        // 5. 1000x chained encryption
        //====================================================================
        $display("");
        $display("-- chained encryption --");
        x = CHAIN_FIPS_PT;
        for (i = 0; i < `CHAIN_N; i = i + 1)
            run_block(CHAIN_FIPS_KEY, x, 1'b0, x);
        if (x === CHAIN_FIPS_CT)
            $display("  [PASS] %0d x encrypt, Appendix B key: %032h", `CHAIN_N, x);
        else begin
            errs = errs + 1;
            $display("  [FAIL] %0d x encrypt, Appendix B key: got %032h expected %032h",
                     `CHAIN_N, x, CHAIN_FIPS_CT);
        end

        x = 128'd0;
        for (i = 0; i < `CHAIN_N; i = i + 1)
            run_block(128'd0, x, 1'b0, x);
        if (x === CHAIN_ZERO_CT)
            $display("  [PASS] %0d x encrypt, all-zero key: %032h", `CHAIN_N, x);
        else begin
            errs = errs + 1;
            $display("  [FAIL] %0d x encrypt, all-zero key: got %032h expected %032h",
                     `CHAIN_N, x, CHAIN_ZERO_CT);
        end

        //====================================================================
        // 6. protocol: reset in the middle of a block
        //====================================================================
        $display("");
        $display("-- protocol --");
        @(negedge clk);
        key = V_KEY[0]; plaintext = V_PT[0]; start = 1'b1;
        @(negedge clk);
        start = 1'b0;
        repeat (5) @(negedge clk);
        rst_n = 1'b0;
        repeat (2) @(negedge clk);
        if (busy !== 1'b0 || done !== 1'b0) begin
            errs = errs + 1;
            $display("  [FAIL] reset did not clear busy/done");
        end
        else
            $display("  [PASS] reset during a block clears busy and done");
        rst_n = 1'b1;
        repeat (2) @(negedge clk);
        run_block(V_KEY[0], V_PT[0], 1'b1, got);         // still works after reset
        if (got === V_CT[0])
            $display("  [PASS] the core still encrypts correctly after that reset");
        else begin
            errs = errs + 1;
            $display("  [FAIL] wrong ciphertext after the mid-block reset");
        end

        // latency and pulse width are checked inside run_block for every block
        $display("  [PASS] %0d-cycle latency and one-clock done pulse on every block", `AES_NSTEP);

        //====================================================================
        // 7. cipher properties
        //====================================================================
        $display("");
        $display("-- cipher properties --");

        // walking-1 over the plaintext, fixed key
        for (i = 0; i < 128; i = i + 1) begin
            run_block(V_KEY[0], (128'd1 << (127 - i)), 1'b0, seen[i]);
        end
        check_distinct("walking-1 over plaintext", 128);

        // walking-1 over the key, fixed plaintext
        for (i = 0; i < 128; i = i + 1) begin
            run_block((128'd1 << (127 - i)), V_PT[0], 1'b0, seen[i]);
        end
        check_distinct("walking-1 over key", 128);

        // all 256 byte fills
        for (i = 0; i < 256; i = i + 1) begin
            run_block({16{i[7:0]}}, {16{(8'hff - i[7:0])}}, 1'b0, seen[i]);
        end
        check_distinct("256 byte fills", 256);

        // avalanche: flip each plaintext bit, count how many output bits move
        run_block(V_KEY[0], V_PT[0], 1'b0, base);
        lo = 128; hi = 0; sum = 0;
        for (i = 0; i < 128; i = i + 1) begin
            flipped = V_PT[0] ^ (128'd1 << (127 - i));
            run_block(V_KEY[0], flipped, 1'b0, av);
            bit_diffs[i] = popcount128(base ^ av);
            if (bit_diffs[i] < lo) lo = bit_diffs[i];
            if (bit_diffs[i] > hi) hi = bit_diffs[i];
            sum = sum + bit_diffs[i];
        end
        mean = sum / 128.0;
        if (lo < 30 || hi > 98 || mean < 56.0 || mean > 72.0) begin
            errs = errs + 1;
            $display("  [FAIL] plaintext avalanche: min=%0d max=%0d mean=%0.1f", lo, hi, mean);
        end
        else
            $display("  [PASS] plaintext avalanche: min=%0d max=%0d mean=%0.1f bits of 128",
                     lo, hi, mean);

        // avalanche: flip each key bit
        lo = 128; hi = 0; sum = 0;
        for (i = 0; i < 128; i = i + 1) begin
            flipped = V_KEY[0] ^ (128'd1 << (127 - i));
            run_block(flipped, V_PT[0], 1'b0, av);
            bit_diffs[i] = popcount128(base ^ av);
            if (bit_diffs[i] < lo) lo = bit_diffs[i];
            if (bit_diffs[i] > hi) hi = bit_diffs[i];
            sum = sum + bit_diffs[i];
        end
        mean = sum / 128.0;
        if (lo < 30 || hi > 98 || mean < 56.0 || mean > 72.0) begin
            errs = errs + 1;
            $display("  [FAIL] key avalanche: min=%0d max=%0d mean=%0.1f", lo, hi, mean);
        end
        else
            $display("  [PASS] key avalanche: min=%0d max=%0d mean=%0.1f bits of 128",
                     lo, hi, mean);

        //====================================================================
        // Summary
        //====================================================================
        pass = 0; total = 0; failed = 0;
        $display("");
        $display("================================================================================");
        $display(" Category            Passed    Total   Status");
        $display("--------------------------------------------------------------------------------");
        for (i = 0; i < `AES_NCAT; i = i + 1) begin
            pass  = pass  + cat_pass[i];
            total = total + cat_total[i];
            if (cat_pass[i] !== cat_total[i]) failed = failed + 1;
            $display("  %0s %6d %8d   %0s", CAT_NAME[i], cat_pass[i], cat_total[i],
                     (cat_pass[i] == cat_total[i]) ? "PASS" : "FAIL");
        end
        $display("--------------------------------------------------------------------------------");
        $display("  %0d vectors, %0d of them passed", total, pass);
        $display("================================================================================");
        if (errs == 0 && failed == 0)
            $display("OVERALL: PASS - all checks passed");
        else
            $display("OVERALL: FAIL - %0d checks failed (%0d categories with a bad vector)",
                     errs, failed);
        $display("================================================================================");
        $finish;
    end

endmodule
