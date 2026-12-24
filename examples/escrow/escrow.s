# SPL Token Escrow example on charybdis std: Make, Take, and Refund.
#
# PDA seeds: ["escrow", maker.key (32), seed (8 LE), bump (1)]
#
# Instructions (1-byte discriminator):
#   0  Make   [0, seed:u64, deposit:u64, receive:u64] (25 bytes)
#             Accounts: [0] maker (w,s), [1] escrow (w,PDA), [2] mint_a,
#                       [3] mint_b, [4] maker_ata_a (w), [5] vault (w),
#                       [6] system_program, [7] token_program
#   1  Take   [1, expected_deposit:u64, expected_receive:u64] (17 bytes)
#             Accounts: [0] taker (w,s), [1] maker (w), [2] escrow (w,PDA),
#                       [3] mint_a, [4] mint_b, [5] vault (w),
#                       [6] taker_ata_a (w), [7] taker_ata_b (w),
#                       [8] maker_ata_b (w), [9] token_program
#   2  Refund [2] (1 byte)
#             Accounts: [0] maker (w,s), [1] escrow (w,PDA), [2] mint_a,
#                       [3] vault (w), [4] maker_ata_a (w), [5] token_program

.use std.lib

# Escrow state layout (146 bytes, relative to ACCT_DATA)
STD_STRUCT_BEGIN
  STD_FIELD ESCROW_DISC,    1
  STD_FIELD ESCROW_SEED,    8
  STD_FIELD ESCROW_MAKER,   32
  STD_FIELD ESCROW_MINT_A,  32
  STD_FIELD ESCROW_MINT_B,  32
  STD_FIELD ESCROW_VAULT,   32
  STD_FIELD ESCROW_RECEIVE, 8
  STD_FIELD ESCROW_BUMP,    1
STD_STRUCT_END ESCROW_SIZE

.equ ESCROW_DISC_VAL, 1
# "escrow" little-endian (6 bytes)
.equ ESCROW_SEED_LIT, 0x776f72637365

.globl entrypoint
entrypoint:
  DISPATCH ix_make, ix_take, ix_refund

# ===========================================================================
# 0: Make — create escrow PDA (prefund-safe) and deposit Mint A into vault
# ===========================================================================
ix_make:
  STD_STACK_RESET
  STD_STACK_ALLOC MK_TBL,     8
  STD_STACK_ALLOC MK_PID,     8
  STD_STACK_ALLOC MK_SEED,    8
  STD_STACK_ALLOC MK_DEPOSIT, 8
  STD_STACK_ALLOC MK_RECEIVE, 8
  STD_STACK_ALLOC MK_TOPUP,   8

  STD_REQUIRE_NUM_ACCOUNTS r1, 8, STD_ERR_NOT_ENOUGH_ACCOUNT_KEYS
  STD_REQUIRE_IX_DATA_LEN r2, 25, STD_ERR_INVALID_INSTRUCTION_DATA

  stxdw [r10 - MK_TBL], r3
  stxdw [r10 - MK_PID], r5

  # Parse and validate non-zero deposit & receive amounts
  ldxdw r0, [r2 + 1]
  stxdw [r10 - MK_SEED], r0
  ldxdw r0, [r2 + 9]
  STD_REQUIRE_NE r0, 0, STD_ERR_INVALID_ARGUMENT
  stxdw [r10 - MK_DEPOSIT], r0
  ldxdw r0, [r2 + 17]
  STD_REQUIRE_NE r0, 0, STD_ERR_INVALID_ARGUMENT
  stxdw [r10 - MK_RECEIVE], r0

  # r6=maker, r7=escrow, r8=mint_a, r9=mint_b
  STD_ACCTS_LOAD r3, r6, r7, r8, r9
  STD_REQUIRE_SIGNER r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  STD_REQUIRE_WRITABLE r6, STD_ERR_INVALID_ARGUMENT
  STD_REQUIRE_WRITABLE r7, STD_ERR_INVALID_ARGUMENT
  STD_REQUIRE_SYSTEM_OWNER r7, STD_ERR_ACCOUNT_ALREADY_INITIALIZED, r4
  STD_REQUIRE_DATA_LEN r7, 0, STD_ERR_ACCOUNT_ALREADY_INITIALIZED
  STD_REQUIRE_KEY_NEQ r8, r9, STD_ERR_INVALID_ARGUMENT, r4

  # Validate system_program [6], token_program [7], maker_ata_a [4], vault [5]
  STD_ACCT_AT r2, r3, 6
  STD_REQUIRE_SYSTEM_PROGRAM r2, STD_ERR_INCORRECT_PROGRAM_ID, r4
  STD_ACCT_AT r4, r3, 7
  STD_REQUIRE_TOKEN_PROGRAM r4, STD_ERR_INCORRECT_PROGRAM_ID, r2

  STD_ACCT_AT r1, r3, 4
  STD_ACCT_AT r5, r3, 5
  STD_REQUIRE_WRITABLE r1, STD_ERR_INVALID_ARGUMENT
  STD_REQUIRE_WRITABLE r5, STD_ERR_INVALID_ARGUMENT
  STD_REQUIRE_KEY_NEQ r1, r5, STD_ERR_INVALID_ARGUMENT, r2

  # Vault must be an Initialized Token-owned 165-byte account with mint == mint_a,
  # owner == escrow, no delegate, and no close_authority.
  STD_REQUIRE_OWNER_ACCT r5, r4, STD_ERR_ILLEGAL_OWNER, r2
  STD_REQUIRE_DATA_LEN r5, SPL_ACCT_SIZE, STD_ERR_INVALID_ACCOUNT_DATA
  ldxb r0, [r5 + ACCT_DATA + SPL_ACCT_STATE]
  STD_REQUIRE_EQ r0, SPL_STATE_INITIALIZED, STD_ERR_INVALID_ACCOUNT_DATA
  ldxw r0, [r5 + ACCT_DATA + SPL_ACCT_DELEGATE_OPT]
  STD_REQUIRE_EQ r0, 0, STD_ERR_INVALID_ACCOUNT_DATA
  ldxw r0, [r5 + ACCT_DATA + SPL_ACCT_CLOSE_AUTH_OPT]
  STD_REQUIRE_EQ r0, 0, STD_ERR_INVALID_ACCOUNT_DATA
  STD_REQUIRE_MEM_EQ32 r5, ACCT_DATA + SPL_ACCT_MINT, r8, ACCT_KEY, STD_ERR_INVALID_ACCOUNT_DATA, r2
  STD_REQUIRE_MEM_EQ32 r5, ACCT_DATA + SPL_ACCT_OWNER, r7, ACCT_KEY, STD_ERR_ILLEGAL_OWNER, r2

  # Find canonical PDA for ["escrow", maker.key, seed]
  ldxdw r9, [r10 - MK_PID]
  STD_PDA_BEGIN r1, r2
  STD_PDA_STAGE8 r2, 0, ESCROW_SEED_LIT, r0
  STD_PDA_SEED_STAGED r1, 0, r2, 0, 6, r0
  STD_PDA_SEED_KEY r1, 16, r6, r0
  ldxdw r0, [r10 - MK_SEED]
  stxdw [r2 + 8], r0
  STD_PDA_SEED_STAGED r1, 32, r2, 8, 8, r0
  STD_PDA_FIND r1, 3, r9, r7, STD_ERR_INVALID_SEEDS, STD_ERR_INVALID_SEEDS

  # Compute exact rent top-up = max(0, rent_min - escrow.lamports) so a
  # pre-funded PDA succeeds via CreateAccountAllowPrefund without overpaying.
  STD_SYSVAR_RENT MK_RENT
  STD_RENT_MIN_BALANCE r3, ESCROW_SIZE, MK_RENT, STD_ERR_ARITHMETIC_OVERFLOW
  ldxdw r4, [r7 + ACCT_LAMPORTS]
  jge r4, r3, mk_no_topup
  sub64 r3, r4
  ja mk_save_topup
mk_no_topup:
  mov64 r3, 0
mk_save_topup:
  stxdw [r10 - MK_TOPUP], r3

  # Append bump seed and PDA-sign System CreateAccountAllowPrefund
  STD_PDA_BUMP r5
  STD_PDA_BEGIN r1, r2
  STD_PDA_SEED_BUMP r1, 48, r2, 16, r5, r0
  ldxdw r4, [r10 - MK_TBL]
  STD_ACCT_AT r8, r4, 6
  ldxdw r0, [r10 - MK_TOPUP]
  STD_SYS_CREATE_ACCOUNT_ALLOW_PREFUND r6, r7, r8, r0, ESCROW_SIZE, r9, r1, 4

  # Initialize Escrow account state (including bound vault pubkey)
  stb [r7 + ACCT_DATA + ESCROW_DISC], ESCROW_DISC_VAL
  ldxdw r3, [r10 - MK_SEED]
  stxdw [r7 + ACCT_DATA + ESCROW_SEED], r3
  STD_MEMCPY32 r7, ACCT_DATA + ESCROW_MAKER, r6, ACCT_KEY, r3
  ldxdw r4, [r10 - MK_TBL]
  STD_ACCT_AT r8, r4, 2
  STD_ACCT_AT r9, r4, 3
  STD_MEMCPY32 r7, ACCT_DATA + ESCROW_MINT_A, r8, ACCT_KEY, r3
  STD_MEMCPY32 r7, ACCT_DATA + ESCROW_MINT_B, r9, ACCT_KEY, r3
  STD_ACCT_AT r8, r4, 5
  STD_MEMCPY32 r7, ACCT_DATA + ESCROW_VAULT, r8, ACCT_KEY, r3
  ldxdw r3, [r10 - MK_RECEIVE]
  stxdw [r7 + ACCT_DATA + ESCROW_RECEIVE], r3
  STD_PDA_BUMP r3
  stxb [r7 + ACCT_DATA + ESCROW_BUMP], r3

  # Transfer deposit of Mint A from maker_ata_a [4] to vault [5], signed by maker [0]
  STD_ACCT_AT r7, r4, 4
  STD_ACCT_AT r9, r4, 7
  ldxdw r5, [r10 - MK_DEPOSIT]
  STD_SPL_TRANSFER r7, r8, r6, r9, r5, 0, 0

  mov64 r0, 0
  exit

# ===========================================================================
# 1: Take — verify expected price, pay Mint B, claim Mint A, close vault & escrow
# ===========================================================================
ix_take:
  STD_STACK_RESET
  STD_STACK_ALLOC TK_TBL,     8
  STD_STACK_ALLOC TK_PID,     8
  STD_STACK_ALLOC TK_RECEIVE, 8
  STD_STACK_ALLOC TK_DEPOSIT, 8

  STD_REQUIRE_NUM_ACCOUNTS r1, 10, STD_ERR_NOT_ENOUGH_ACCOUNT_KEYS
  STD_REQUIRE_IX_DATA_LEN r2, 17, STD_ERR_INVALID_INSTRUCTION_DATA

  stxdw [r10 - TK_TBL], r3
  stxdw [r10 - TK_PID], r5

  # Expected terms signed by the taker (prevents maker Refund+Make front-running)
  ldxdw r0, [r2 + 1]
  stxdw [r10 - TK_DEPOSIT], r0
  ldxdw r0, [r2 + 9]
  stxdw [r10 - TK_RECEIVE], r0

  # r6=taker, r7=maker, r8=escrow, r9=token_program
  STD_ACCTS_LOAD r3, r6, r7, r8
  STD_ACCT_AT r9, r3, 9

  STD_REQUIRE_SIGNER r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  STD_REQUIRE_WRITABLE r7, STD_ERR_INVALID_ARGUMENT
  STD_REQUIRE_WRITABLE r8, STD_ERR_INVALID_ARGUMENT
  STD_REQUIRE_TOKEN_PROGRAM r9, STD_ERR_INCORRECT_PROGRAM_ID, r4

  # Validate escrow ownership, size, discriminator, stored pubkeys, and receive price
  STD_REQUIRE_OWNER r8, r5, STD_ERR_ILLEGAL_OWNER, r4
  STD_REQUIRE_DATA_LEN r8, ESCROW_SIZE, STD_ERR_INVALID_ACCOUNT_DATA
  STD_REQUIRE_DISC1 r8, ESCROW_DISC_VAL, STD_ERR_INVALID_ACCOUNT_DATA

  ldxdw r0, [r8 + ACCT_DATA + ESCROW_RECEIVE]
  ldxdw r1, [r10 - TK_RECEIVE]
  STD_REQUIRE_EQ r0, r1, STD_ERR_INVALID_ARGUMENT

  STD_REQUIRE_MEM_EQ32 r8, ACCT_DATA + ESCROW_MAKER, r7, ACCT_KEY, STD_ERR_INVALID_ACCOUNT_DATA, r1

  STD_ACCT_AT r2, r3, 3
  STD_REQUIRE_MEM_EQ32 r8, ACCT_DATA + ESCROW_MINT_A, r2, ACCT_KEY, STD_ERR_INVALID_ACCOUNT_DATA, r1

  STD_ACCT_AT r2, r3, 4
  STD_REQUIRE_MEM_EQ32 r8, ACCT_DATA + ESCROW_MINT_B, r2, ACCT_KEY, STD_ERR_INVALID_ACCOUNT_DATA, r1

  # Validate bound vault [5] and check its balance matches taker's expected_deposit
  STD_ACCT_AT r2, r3, 5
  STD_REQUIRE_WRITABLE r2, STD_ERR_INVALID_ARGUMENT
  STD_REQUIRE_MEM_EQ32 r8, ACCT_DATA + ESCROW_VAULT, r2, ACCT_KEY, STD_ERR_INVALID_ACCOUNT_DATA, r1
  STD_REQUIRE_OWNER_ACCT r2, r9, STD_ERR_ILLEGAL_OWNER, r1
  STD_REQUIRE_DATA_LEN r2, SPL_ACCT_SIZE, STD_ERR_INVALID_ACCOUNT_DATA
  STD_REQUIRE_MEM_EQ32 r2, ACCT_DATA + SPL_ACCT_MINT, r8, ACCT_DATA + ESCROW_MINT_A, STD_ERR_INVALID_ACCOUNT_DATA, r1
  STD_REQUIRE_MEM_EQ32 r2, ACCT_DATA + SPL_ACCT_OWNER, r8, ACCT_KEY, STD_ERR_ILLEGAL_OWNER, r1
  ldxdw r0, [r2 + ACCT_DATA + SPL_ACCT_AMOUNT]
  ldxdw r1, [r10 - TK_DEPOSIT]
  STD_REQUIRE_EQ r0, r1, STD_ERR_INVALID_ARGUMENT

  STD_ACCT_AT r2, r3, 6
  STD_REQUIRE_WRITABLE r2, STD_ERR_INVALID_ARGUMENT
  STD_ACCT_AT r2, r3, 7
  STD_REQUIRE_WRITABLE r2, STD_ERR_INVALID_ARGUMENT
  STD_ACCT_AT r2, r3, 8
  STD_REQUIRE_WRITABLE r2, STD_ERR_INVALID_ARGUMENT
  STD_REQUIRE_OWNER_ACCT r2, r9, STD_ERR_ILLEGAL_OWNER, r1
  STD_REQUIRE_DATA_LEN r2, SPL_ACCT_SIZE, STD_ERR_INVALID_ACCOUNT_DATA
  STD_REQUIRE_MEM_EQ32 r2, ACCT_DATA + SPL_ACCT_MINT, r8, ACCT_DATA + ESCROW_MINT_B, STD_ERR_INVALID_ACCOUNT_DATA, r1
  STD_REQUIRE_MEM_EQ32 r2, ACCT_DATA + SPL_ACCT_OWNER, r7, ACCT_KEY, STD_ERR_ILLEGAL_OWNER, r1

  # Fast sha256 PDA check (~150 CU) — seed array stays intact for CPI signing
  STD_PDA_BEGIN r1, r2
  STD_PDA_STAGE8 r2, 0, ESCROW_SEED_LIT, r0
  STD_PDA_SEED_STAGED r1, 0, r2, 0, 6, r0
  STD_PDA_SEED_KEY r1, 16, r7, r0
  ldxdw r0, [r8 + ACCT_DATA + ESCROW_SEED]
  stxdw [r2 + 8], r0
  STD_PDA_SEED_STAGED r1, 32, r2, 8, 8, r0
  ldxb r4, [r8 + ACCT_DATA + ESCROW_BUMP]
  STD_PDA_SEED_BUMP r1, 48, r2, 16, r4, r0
  ldxdw r3, [r10 - TK_PID]
  STD_PDA_CHECK r1, 4, r3, r8, STD_ERR_INVALID_SEEDS

  # Build PDA signer entry once on std.stack (reused by both vault CPIs)
  STD_PDA_BEGIN r1, r2
  STD_CPI_SIGNERS_BEGIN 1
  STD_CPI_SIGNER_PUSH r1, 4

  # 1. Transfer Mint B: taker_ata_b [7] -> maker_ata_b [8], signed by taker [0]
  ldxdw r4, [r10 - TK_TBL]
  STD_ACCT_AT r1, r4, 7
  STD_ACCT_AT r2, r4, 8
  ldxdw r5, [r10 - TK_RECEIVE]
  STD_SPL_TRANSFER r1, r2, r6, r9, r5, 0, 0

  # 2. Transfer Mint A: vault [5] -> taker_ata_a [6], signed by escrow PDA [2]
  ldxdw r4, [r10 - TK_TBL]
  STD_ACCT_AT r1, r4, 5
  STD_ACCT_AT r2, r4, 6
  STD_CPI_SIGNERS_PTR r5
  ldxdw r0, [r10 - TK_DEPOSIT]
  STD_SPL_TRANSFER r1, r2, r8, r9, r0, r5, STD_CPI_SIG_N

  # 3. Close vault [5] -> maker [1], signed by escrow PDA [2]
  ldxdw r4, [r10 - TK_TBL]
  STD_ACCT_AT r1, r4, 5
  STD_CPI_SIGNERS_PTR r5
  STD_SPL_CLOSE_ACCOUNT r1, r7, r8, r9, r5, STD_CPI_SIG_N

  # 4. Close escrow PDA [2] -> maker [1] (zeroes data, drains rent, assigns System)
  STD_ACCT_CLOSE r8, r7, STD_ERR_INVALID_ARGUMENT

  mov64 r0, 0
  exit

# ===========================================================================
# 2: Refund — return Mint A to maker, close vault & escrow
# ===========================================================================
ix_refund:
  STD_STACK_RESET
  STD_STACK_ALLOC RF_TBL,     8
  STD_STACK_ALLOC RF_PID,     8
  STD_STACK_ALLOC RF_DEPOSIT, 8

  STD_REQUIRE_NUM_ACCOUNTS r1, 6, STD_ERR_NOT_ENOUGH_ACCOUNT_KEYS
  STD_REQUIRE_IX_DATA_LEN r2, 1, STD_ERR_INVALID_INSTRUCTION_DATA

  stxdw [r10 - RF_TBL], r3
  stxdw [r10 - RF_PID], r5

  # r6=maker, r7=escrow, r8=vault, r9=token_program
  STD_ACCTS_LOAD r3, r6, r7
  STD_ACCT_AT r8, r3, 3
  STD_ACCT_AT r9, r3, 5

  STD_REQUIRE_SIGNER r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  STD_REQUIRE_WRITABLE r6, STD_ERR_INVALID_ARGUMENT
  STD_REQUIRE_WRITABLE r7, STD_ERR_INVALID_ARGUMENT
  STD_REQUIRE_WRITABLE r8, STD_ERR_INVALID_ARGUMENT
  STD_REQUIRE_TOKEN_PROGRAM r9, STD_ERR_INCORRECT_PROGRAM_ID, r4

  STD_REQUIRE_OWNER r7, r5, STD_ERR_ILLEGAL_OWNER, r4
  STD_REQUIRE_DATA_LEN r7, ESCROW_SIZE, STD_ERR_INVALID_ACCOUNT_DATA
  STD_REQUIRE_DISC1 r7, ESCROW_DISC_VAL, STD_ERR_INVALID_ACCOUNT_DATA

  STD_REQUIRE_MEM_EQ32 r7, ACCT_DATA + ESCROW_MAKER, r6, ACCT_KEY, STD_ERR_ILLEGAL_OWNER, r1

  STD_ACCT_AT r2, r3, 2
  STD_REQUIRE_MEM_EQ32 r7, ACCT_DATA + ESCROW_MINT_A, r2, ACCT_KEY, STD_ERR_INVALID_ACCOUNT_DATA, r1

  # Validate bound vault [3] and maker_ata_a [4]
  STD_REQUIRE_MEM_EQ32 r7, ACCT_DATA + ESCROW_VAULT, r8, ACCT_KEY, STD_ERR_INVALID_ACCOUNT_DATA, r1
  STD_REQUIRE_OWNER_ACCT r8, r9, STD_ERR_ILLEGAL_OWNER, r1
  STD_REQUIRE_DATA_LEN r8, SPL_ACCT_SIZE, STD_ERR_INVALID_ACCOUNT_DATA
  STD_REQUIRE_MEM_EQ32 r8, ACCT_DATA + SPL_ACCT_MINT, r7, ACCT_DATA + ESCROW_MINT_A, STD_ERR_INVALID_ACCOUNT_DATA, r1
  STD_REQUIRE_MEM_EQ32 r8, ACCT_DATA + SPL_ACCT_OWNER, r7, ACCT_KEY, STD_ERR_ILLEGAL_OWNER, r1
  ldxdw r0, [r8 + ACCT_DATA + SPL_ACCT_AMOUNT]
  stxdw [r10 - RF_DEPOSIT], r0

  STD_ACCT_AT r2, r3, 4
  STD_REQUIRE_WRITABLE r2, STD_ERR_INVALID_ARGUMENT

  # Fast sha256 PDA check — seed array stays intact for CPI signing
  STD_PDA_BEGIN r1, r2
  STD_PDA_STAGE8 r2, 0, ESCROW_SEED_LIT, r0
  STD_PDA_SEED_STAGED r1, 0, r2, 0, 6, r0
  STD_PDA_SEED_KEY r1, 16, r6, r0
  ldxdw r0, [r7 + ACCT_DATA + ESCROW_SEED]
  stxdw [r2 + 8], r0
  STD_PDA_SEED_STAGED r1, 32, r2, 8, 8, r0
  ldxb r4, [r7 + ACCT_DATA + ESCROW_BUMP]
  STD_PDA_SEED_BUMP r1, 48, r2, 16, r4, r0
  ldxdw r3, [r10 - RF_PID]
  STD_PDA_CHECK r1, 4, r3, r7, STD_ERR_INVALID_SEEDS

  STD_PDA_BEGIN r1, r2
  STD_CPI_SIGNERS_BEGIN 1
  STD_CPI_SIGNER_PUSH r1, 4

  # 1. Transfer Mint A: vault [3] -> maker_ata_a [4], signed by escrow PDA [1]
  ldxdw r4, [r10 - RF_TBL]
  STD_ACCT_AT r2, r4, 4
  STD_CPI_SIGNERS_PTR r5
  ldxdw r0, [r10 - RF_DEPOSIT]
  STD_SPL_TRANSFER r8, r2, r7, r9, r0, r5, STD_CPI_SIG_N

  # 2. Close vault [3] -> maker [0], signed by escrow PDA [1]
  STD_CPI_SIGNERS_PTR r5
  STD_SPL_CLOSE_ACCOUNT r8, r6, r7, r9, r5, STD_CPI_SIG_N

  # 3. Close escrow PDA [1] -> maker [0]
  STD_ACCT_CLOSE r7, r6, STD_ERR_INVALID_ARGUMENT

  mov64 r0, 0
  exit