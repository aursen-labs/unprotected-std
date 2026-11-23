# Execution fixture for the std layer, run under Mollusk by tests/mollusk.rs.
#
# Accounts, both instructions: [0] owner (signer, writable), [1] vault PDA,
# [2] System program. Seeds: "vault", owner.key, bump.
#
#   init  (disc 0): canonical-bump find, PDA-signed CreateAccount of 41 bytes
#                   owned by this program, then store the bump at data[40]
#   check (disc 1): stored-bump verify via the sha256 recipe, then transfer
#                   the u64 at data[1..9] lamports from owner to vault
#   init_push (disc 2): init again, with the CreateAccount built by
#                   STD_CPI_BEGIN / STD_CPI_PUSH / STD_CPI_INVOKE

.use std.input : STD_ACCT_FIRST, STD_ACCT_NEXT, ACCT_DATA
.use std.error : STD_ERR_INVALID_SEEDS, STD_ERR_MISSING_REQUIRED_SIGNATURES, STD_ERR_INCORRECT_PROGRAM_ID, STD_ERR_ILLEGAL_OWNER
.use std.assert : STD_REQUIRE_SIGNER, STD_REQUIRE_KEY, STD_REQUIRE_OWNER
.use std.pda : STD_PDA_BEGIN, STD_PDA_STAGE8, STD_PDA_SEED_STAGED, STD_PDA_SEED_KEY, STD_PDA_SEED_BUMP, STD_PDA_CHECK, STD_PDA_FIND, STD_PDA_BUMP, STD_PDA_PROGRAM_ID
.use std.dispatch : DISPATCH
.use std.cpi : STD_SYS_TRANSFER, STD_SYS_CREATE_ACCOUNT, STD_CPI_BEGIN, STD_CPI_PUSH, STD_CPI_INVOKE
.use std.stack : STD_STACK_ALLOC, STD_STACK_RESET

.globl entrypoint
entrypoint:
  DISPATCH ix_init, ix_check, ix_init_push

# r6 owner, r7 vault, r8 system program, r9 -> program id
ix_init:
  STD_ACCT_FIRST r6, r1
  mov64 r7, r6
  STD_ACCT_NEXT r7, r0
  mov64 r8, r7
  STD_ACCT_NEXT r8, r0
  STD_REQUIRE_SIGNER r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  STD_REQUIRE_KEY r8, 0x0, 0x0, 0x0, 0x0, STD_ERR_INCORRECT_PROGRAM_ID, r3
  STD_PDA_PROGRAM_ID r9, r2, r0
  STD_PDA_BEGIN r1, r2
  STD_PDA_STAGE8 r2, 0, 0x746c756176, r0
  STD_PDA_SEED_STAGED r1, 0, r2, 0, 5, r0
  STD_PDA_SEED_KEY r1, 16, r6, r0
  STD_PDA_FIND r1, 2, r9, r7, STD_ERR_INVALID_SEEDS, STD_ERR_INVALID_SEEDS
  STD_PDA_BUMP r5
  STD_PDA_BEGIN r1, r2
  STD_PDA_SEED_BUMP r1, 32, r2, 8, r5, r0
  STD_SYS_CREATE_ACCOUNT r6, r7, r8, 10000000, 41, r9, r1, 3
  # the new account's data window is mapped after the CPI: store the bump
  STD_PDA_BUMP r5
  stxb [r7 + ACCT_DATA + 40], r5
  mov64 r0, 0
  exit

ix_check:
  STD_STACK_RESET
  STD_STACK_ALLOC CHECK_AMOUNT, 8
  STD_ACCT_FIRST r6, r1
  mov64 r7, r6
  STD_ACCT_NEXT r7, r0
  mov64 r8, r7
  STD_ACCT_NEXT r8, r0
  STD_REQUIRE_SIGNER r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  STD_PDA_PROGRAM_ID r9, r2, r0
  STD_REQUIRE_OWNER r7, r9, STD_ERR_ILLEGAL_OWNER, r3
  # the amount lives in ix data; r0-r5 die in the PDA check, so spill it
  # into a std.stack slot first (below std.pda's region)
  ldxdw r3, [r2 + 1]
  stxdw [r10 - CHECK_AMOUNT], r3
  ldxb r5, [r7 + ACCT_DATA + 40]
  STD_PDA_BEGIN r1, r2
  STD_PDA_STAGE8 r2, 0, 0x746c756176, r0
  STD_PDA_SEED_STAGED r1, 0, r2, 0, 5, r0
  STD_PDA_SEED_KEY r1, 16, r6, r0
  STD_PDA_SEED_BUMP r1, 32, r2, 8, r5, r0
  STD_PDA_CHECK r1, 3, r9, r7, STD_ERR_INVALID_SEEDS
  ldxdw r9, [r10 - CHECK_AMOUNT]
  STD_SYS_TRANSFER r6, r7, r8, r9
  mov64 r0, 0
  exit

ix_init_push:
  STD_STACK_RESET
  STD_STACK_ALLOC PUSH_SIGNER, 16
  STD_ACCT_FIRST r6, r1
  mov64 r7, r6
  STD_ACCT_NEXT r7, r0
  mov64 r8, r7
  STD_ACCT_NEXT r8, r0
  STD_REQUIRE_SIGNER r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  STD_REQUIRE_KEY r8, 0x0, 0x0, 0x0, 0x0, STD_ERR_INCORRECT_PROGRAM_ID, r3
  STD_PDA_PROGRAM_ID r9, r2, r0
  STD_PDA_BEGIN r1, r2
  STD_PDA_STAGE8 r2, 0, 0x746c756176, r0
  STD_PDA_SEED_STAGED r1, 0, r2, 0, 5, r0
  STD_PDA_SEED_KEY r1, 16, r6, r0
  STD_PDA_FIND r1, 2, r9, r7, STD_ERR_INVALID_SEEDS, STD_ERR_INVALID_SEEDS
  STD_PDA_BUMP r5
  STD_PDA_BEGIN r1, r2
  STD_PDA_SEED_BUMP r1, 32, r2, 8, r5, r0
  # one SolSignerSeeds entry: the 3-seed array that signs for the vault
  stxdw [r10 - PUSH_SIGNER + 0], r1
  stdw [r10 - PUSH_SIGNER + 8], 3

  STD_CPI_BEGIN 2, 52
  # payer writable signer; vault writable and signer via its seeds
  STD_CPI_PUSH r6, 1, 1, r3, r4
  STD_CPI_PUSH r7, 1, 1, r3, r4
  # bincode CreateAccount: u32 0, u64 lamports, u64 space, pubkey owner
  stw [r10 - STD_CPI_DATA + 0], 0
  lddw r3, 10000000
  stxdw [r10 - STD_CPI_DATA + 4], r3
  stdw [r10 - STD_CPI_DATA + 12], 41
  ldxdw r3, [r9 + 0]
  stxdw [r10 - STD_CPI_DATA + 20], r3
  ldxdw r3, [r9 + 8]
  stxdw [r10 - STD_CPI_DATA + 28], r3
  ldxdw r3, [r9 + 16]
  stxdw [r10 - STD_CPI_DATA + 36], r3
  ldxdw r3, [r9 + 24]
  stxdw [r10 - STD_CPI_DATA + 44], r3
  mov64 r3, r10
  sub64 r3, PUSH_SIGNER
  STD_CPI_INVOKE r8, r3, 1

  STD_PDA_BUMP r5
  stxb [r7 + ACCT_DATA + 40], r5
  mov64 r0, 0
  exit
