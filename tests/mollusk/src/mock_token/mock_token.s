# Minimal SPL Token mock (Transfer disc 3, CloseAccount disc 9) deployed at
# TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA in Mollusk escrow tests.
# Enforces authority signer, token owner match, mint match, balance checks,
# and zero-balance requirement before close.

.use std.lib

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
  STD_REQUIRE_MEM_EQ32 r6, ACCT_DATA + SPL_ACCT_OWNER, r8, ACCT_KEY, STD_ERR_ILLEGAL_OWNER, r1
  STD_REQUIRE_MEM_EQ32 r6, ACCT_DATA + SPL_ACCT_MINT, r7, ACCT_DATA + SPL_ACCT_MINT, STD_ERR_INVALID_ACCOUNT_DATA, r1

  ldxdw r9, [r2 + 1]
  ldxdw r4, [r6 + ACCT_DATA + SPL_ACCT_AMOUNT]
  STD_CHECKED_SUB r4, r9, STD_ERR_INSUFFICIENT_FUNDS
  stxdw [r6 + ACCT_DATA + SPL_ACCT_AMOUNT], r4
  ldxdw r4, [r7 + ACCT_DATA + SPL_ACCT_AMOUNT]
  STD_CHECKED_ADD r4, r9, STD_ERR_ARITHMETIC_OVERFLOW
  stxdw [r7 + ACCT_DATA + SPL_ACCT_AMOUNT], r4
  mov64 r0, 0
  exit

# CloseAccount: [0] acct, [1] dst, [2] auth; data = [9]
tok_close:
  STD_REQUIRE_IX_DATA_LEN r2, 1, STD_ERR_INVALID_INSTRUCTION_DATA
  STD_ACCTS_LOAD r3, r6, r7, r8
  STD_REQUIRE_SIGNER r8, STD_ERR_MISSING_REQUIRED_SIGNATURES
  STD_REQUIRE_MEM_EQ32 r6, ACCT_DATA + SPL_ACCT_OWNER, r8, ACCT_KEY, STD_ERR_ILLEGAL_OWNER, r1
  ldxdw r0, [r6 + ACCT_DATA + SPL_ACCT_AMOUNT]
  STD_REQUIRE_EQ r0, 0, STD_ERR_INVALID_ACCOUNT_DATA
  STD_ACCT_CLOSE r6, r7, STD_ERR_INVALID_ARGUMENT
  mov64 r0, 0
  exit
