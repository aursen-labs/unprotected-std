# Minimal SPL Token mock (Transfer disc 3, CloseAccount disc 9) deployed at
# TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA in Mollusk escrow tests.
# Enforces authority signer, token owner match, mint match, balance checks,
# and zero-balance requirement before close.

.use std.input : ACCT_KEY, ACCT_DATA, STD_ACCTS_LOAD
.use std.error : STD_ERR_INVALID_INSTRUCTION_DATA, STD_ERR_MISSING_REQUIRED_SIGNATURES, STD_ERR_ILLEGAL_OWNER, STD_ERR_INVALID_ACCOUNT_DATA, STD_ERR_INSUFFICIENT_FUNDS, STD_ERR_ARITHMETIC_OVERFLOW, STD_ERR_INVALID_ARGUMENT
.use std.assert : STD_FAIL, STD_REQUIRE_SIGNER, STD_REQUIRE_MEM_EQ32, STD_REQUIRE_IX_DATA_LEN
.use std.math : STD_CHECKED_SUB, STD_CHECKED_ADD
.use std.spl : SPL_ACCT_MINT, SPL_ACCT_OWNER, SPL_ACCT_AMOUNT, SPL_IX_TRANSFER, SPL_IX_CLOSE_ACCOUNT
.use std.account : STD_ACCT_CLOSE

.equ TK_MINT_AT,   ACCT_DATA + SPL_ACCT_MINT
.equ TK_OWNER_AT,  ACCT_DATA + SPL_ACCT_OWNER
.equ TK_AMOUNT_AT, ACCT_DATA + SPL_ACCT_AMOUNT

.globl entrypoint
entrypoint:
  ldxdw r4, [r2 - 8]
  jeq r4, 0, tok_bad_ix
  mov64 r5, r2
  add64 r5, r4
  mov64 r3, r5
  add64 r3, 39
  and64 r3, -8
  ldxb r4, [r2 + 0]
  jeq r4, SPL_IX_TRANSFER, tok_transfer
  jeq r4, SPL_IX_CLOSE_ACCOUNT, tok_close

tok_bad_ix:
  STD_FAIL STD_ERR_INVALID_INSTRUCTION_DATA

# Transfer: [0] src, [1] dst, [2] auth; data = [3, amount:u64]
tok_transfer:
  STD_REQUIRE_IX_DATA_LEN r2, 9, STD_ERR_INVALID_INSTRUCTION_DATA
  STD_ACCTS_LOAD r3, r6, r7, r8
  STD_REQUIRE_SIGNER r8, STD_ERR_MISSING_REQUIRED_SIGNATURES
  mov64 r4, r8
  add64 r4, ACCT_KEY
  STD_REQUIRE_MEM_EQ32 r6, TK_OWNER_AT, r4, STD_ERR_ILLEGAL_OWNER, r1
  mov64 r4, r7
  add64 r4, TK_MINT_AT
  STD_REQUIRE_MEM_EQ32 r6, TK_MINT_AT, r4, STD_ERR_INVALID_ACCOUNT_DATA, r1

  ldxdw r9, [r2 + 1]
  ldxdw r4, [r6 + TK_AMOUNT_AT]
  STD_CHECKED_SUB r4, r9, STD_ERR_INSUFFICIENT_FUNDS
  stxdw [r6 + TK_AMOUNT_AT], r4
  ldxdw r4, [r7 + TK_AMOUNT_AT]
  STD_CHECKED_ADD r4, r9, STD_ERR_ARITHMETIC_OVERFLOW
  stxdw [r7 + TK_AMOUNT_AT], r4
  mov64 r0, 0
  exit

# CloseAccount: [0] acct, [1] dst, [2] auth; data = [9]
tok_close:
  STD_REQUIRE_IX_DATA_LEN r2, 1, STD_ERR_INVALID_INSTRUCTION_DATA
  STD_ACCTS_LOAD r3, r6, r7, r8
  STD_REQUIRE_SIGNER r8, STD_ERR_MISSING_REQUIRED_SIGNATURES
  mov64 r4, r8
  add64 r4, ACCT_KEY
  STD_REQUIRE_MEM_EQ32 r6, TK_OWNER_AT, r4, STD_ERR_ILLEGAL_OWNER, r1
  ldxdw r0, [r6 + TK_AMOUNT_AT]
  jeq r0, 0, tok_close_empty
  STD_FAIL STD_ERR_INVALID_ACCOUNT_DATA
tok_close_empty:
  STD_ACCT_CLOSE r6, r7, STD_ERR_INVALID_ARGUMENT
  mov64 r0, 0
  exit
