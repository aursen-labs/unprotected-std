# The sbpf-asm-vault deposit path, on std.
#
# Build it as an sbpf project: put this at src/<name>/<name>.s and run
# `charybdis build` from the project root.

.use std.input : STD_ACCTS_LOAD
.use std.error : STD_ERR_NOT_ENOUGH_ACCOUNT_KEYS, STD_ERR_INVALID_INSTRUCTION_DATA, STD_ERR_MISSING_REQUIRED_SIGNATURES, STD_ERR_INVALID_ARGUMENT, STD_ERR_INCORRECT_PROGRAM_ID
.use std.assert : STD_REQUIRE_NUM_ACCOUNTS, STD_REQUIRE_IX_DATA_LEN, STD_REQUIRE_SIGNER, STD_REQUIRE_WRITABLE, STD_REQUIRE_SYSTEM_PROGRAM
.use std.dispatch : DISPATCH
.use std.cpi : STD_SYS_TRANSFER

.globl entrypoint
entrypoint:
  DISPATCH ix_deposit

ix_deposit:
  # DISPATCH leaves r3 -> SIMD-0449 account table, r2 -> instruction data.
  # data = [0, lamports:u64] (9 bytes).
  STD_REQUIRE_NUM_ACCOUNTS r1, 3, STD_ERR_NOT_ENOUGH_ACCOUNT_KEYS
  STD_REQUIRE_IX_DATA_LEN r2, 9, STD_ERR_INVALID_INSTRUCTION_DATA

  # r6 -> owner, r7 -> vault, r8 -> system program
  STD_ACCTS_LOAD r3, r6, r7, r8

  STD_REQUIRE_SIGNER r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  STD_REQUIRE_WRITABLE r7, STD_ERR_INVALID_ARGUMENT
  STD_REQUIRE_SYSTEM_PROGRAM r8, STD_ERR_INCORRECT_PROGRAM_ID, r4

  ldxdw r9, [r2 + 1]
  STD_SYS_TRANSFER r6, r7, r8, r9

  mov64 r0, 0
  exit
