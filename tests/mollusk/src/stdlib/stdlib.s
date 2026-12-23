# Comprehensive execution fixture exercising every std module under Mollusk.

.use std.lib

.rodata
  DEF_STR log_msg, "charybdis-log-ok"

.text
.globl entrypoint
entrypoint:
  DISPATCH ix_assert_guards, ix_ids_dump, ix_ids_require, ix_struct_layout, ix_mem_ops, ix_math_ops, ix_sysvars, ix_lamports_transfer, ix_acct_close, ix_acct_realloc, ix_sys_pda_transfer, ix_sys_alloc_assign, ix_cpi_signers, ix_spl_cpi, ix_log_all, ix_hash_all, ix_merkle_verify, ix_sys_create_prefund

# ---------------------------------------------------------------------------
# 0: std.assert new guards + std.input STD_PROGRAM_ID / STD_IX_DATA_LEN
# Accounts: [0] program-owned data account, [1] system-owned account,
#           [2] System program
# Data: [disc=0, mode:u8, extra:u64] (10 bytes exact when mode != 9)
# ---------------------------------------------------------------------------
ix_assert_guards:
  STD_REQUIRE_NUM_ACCOUNTS r1, 3, STD_ERR_NOT_ENOUGH_ACCOUNT_KEYS
  STD_REQUIRE_IX_DATA_LEN_MIN r2, 2, STD_ERR_INVALID_INSTRUCTION_DATA
  ldxb r9, [r2 + 1]
  jeq r9, 9, assert_skip_exact_len
  STD_REQUIRE_IX_DATA_LEN r2, 10, STD_ERR_INVALID_INSTRUCTION_DATA
assert_skip_exact_len:
  STD_ACCTS_LOAD r3, r6, r7, r8

  STD_REQUIRE_KEY_NEQ r6, r7, STD_ERR_INVALID_ARGUMENT, r3
  STD_REQUIRE_SYSTEM_OWNER r7, STD_ERR_ILLEGAL_OWNER, r3
  STD_REQUIRE_SYSTEM_PROGRAM r8, STD_ERR_INCORRECT_PROGRAM_ID, r3

  STD_REQUIRE_OWNER r6, r5, STD_ERR_ILLEGAL_OWNER, r3

  STD_REQUIRE_DATA_LEN_MIN r6, 8, STD_ERR_ACCOUNT_DATA_TOO_SMALL
  jeq r9, 1, assert_check_disc1
  jeq r9, 2, assert_check_disc8
  mov64 r0, 0
  exit

assert_check_disc1:
  STD_REQUIRE_DISC1 r6, 0x42, STD_ERR_INVALID_ACCOUNT_DATA
  mov64 r0, 0
  exit

assert_check_disc8:
  STD_REQUIRE_DISC8 r6, 0x0807060504030201, STD_ERR_INVALID_ACCOUNT_DATA, r3
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 1: std.ids dump all 11 pubkey constants into return data (352 bytes)
# ---------------------------------------------------------------------------
ix_ids_dump:
  STD_STACK_RESET
  STD_STACK_ALLOC IDS_BUF, 352
  mov64 r6, r10
  sub64 r6, IDS_BUF
  STD_WRITE_ID r6, 0,   ID_SYSTEM_0, ID_SYSTEM_1, ID_SYSTEM_2, ID_SYSTEM_3, r3
  STD_WRITE_ID r6, 32,  ID_TOKEN_0, ID_TOKEN_1, ID_TOKEN_2, ID_TOKEN_3, r3
  STD_WRITE_ID r6, 64,  ID_TOKEN_2022_0, ID_TOKEN_2022_1, ID_TOKEN_2022_2, ID_TOKEN_2022_3, r3
  STD_WRITE_ID r6, 96,  ID_ATA_0, ID_ATA_1, ID_ATA_2, ID_ATA_3, r3
  STD_WRITE_ID r6, 128, ID_SYSVAR_CLOCK_0, ID_SYSVAR_CLOCK_1, ID_SYSVAR_CLOCK_2, ID_SYSVAR_CLOCK_3, r3
  STD_WRITE_ID r6, 160, ID_SYSVAR_RENT_0, ID_SYSVAR_RENT_1, ID_SYSVAR_RENT_2, ID_SYSVAR_RENT_3, r3
  STD_WRITE_ID r6, 192, ID_SYSVAR_INSTRUCTIONS_0, ID_SYSVAR_INSTRUCTIONS_1, ID_SYSVAR_INSTRUCTIONS_2, ID_SYSVAR_INSTRUCTIONS_3, r3
  STD_WRITE_ID r6, 224, ID_SYSVAR_EPOCH_SCHEDULE_0, ID_SYSVAR_EPOCH_SCHEDULE_1, ID_SYSVAR_EPOCH_SCHEDULE_2, ID_SYSVAR_EPOCH_SCHEDULE_3, r3
  STD_WRITE_ID r6, 256, ID_BPF_LOADER_UPGRADEABLE_0, ID_BPF_LOADER_UPGRADEABLE_1, ID_BPF_LOADER_UPGRADEABLE_2, ID_BPF_LOADER_UPGRADEABLE_3, r3
  STD_WRITE_ID r6, 288, ID_COMPUTE_BUDGET_0, ID_COMPUTE_BUDGET_1, ID_COMPUTE_BUDGET_2, ID_COMPUTE_BUDGET_3, r3
  STD_WRITE_ID r6, 320, ID_NATIVE_LOADER_0, ID_NATIVE_LOADER_1, ID_NATIVE_LOADER_2, ID_NATIVE_LOADER_3, r3
  STD_SET_RETURN_DATA r6, 352
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 2: std.ids convenience program checks on accounts [0..3]
# ---------------------------------------------------------------------------
ix_ids_require:
  STD_ACCTS_LOAD r3, r6, r7, r8
  STD_REQUIRE_TOKEN_PROGRAM r6, STD_ERR_INCORRECT_PROGRAM_ID, r3
  STD_REQUIRE_TOKEN_2022_PROGRAM r7, STD_ERR_INCORRECT_PROGRAM_ID, r3
  STD_REQUIRE_ATA_PROGRAM r8, STD_ERR_INCORRECT_PROGRAM_ID, r3
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 3: std.struct packed + aligned offsets returned as u64s
# ---------------------------------------------------------------------------
ix_struct_layout:
  STD_STACK_RESET
  STD_STACK_ALLOC STRUCT_OUT, 64

  STD_STRUCT_BEGIN
  STD_FIELD PACKED_A, 1
  STD_FIELD PACKED_B, 32
  STD_FIELD PACKED_C, 1
  STD_STRUCT_END PACKED_SIZE

  STD_STRUCT_BEGIN_AT 8
  STD_FIELD AL_A, 1
  STD_FIELD_ALIGNED AL_B, 4, 4
  STD_FIELD_ALIGNED AL_C, 8, 8
  STD_STRUCT_END AL_END

  mov64 r6, r10
  sub64 r6, STRUCT_OUT
  stdw [r6 + 0],  PACKED_A
  stdw [r6 + 8],  PACKED_B
  stdw [r6 + 16], PACKED_C
  stdw [r6 + 24], PACKED_SIZE
  stdw [r6 + 32], AL_A
  stdw [r6 + 40], AL_B
  stdw [r6 + 48], AL_C
  stdw [r6 + 56], AL_END
  STD_SET_RETURN_DATA r6, 64
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 4: std.mem inline 32-byte + syscall wrappers
# ---------------------------------------------------------------------------
ix_mem_ops:
  STD_STACK_RESET
  STD_STACK_ALLOC MEM_A, 32
  STD_STACK_ALLOC MEM_B, 32
  STD_STACK_ALLOC MEM_OV, 16
  STD_STACK_ALLOC MEM_RES, 48

  # Copy 32 bytes from ix_data[1..33] into MEM_A, then MEMCPY32 to MEM_B
  mov64 r6, r10
  sub64 r6, MEM_A
  mov64 r7, r10
  sub64 r7, MEM_B
  STD_MEMCPY32 r6, 0, r2, 1, r3
  STD_MEMCPY32 r7, 0, r6, 0, r3

  # Compare equal (should be 0)
  STD_MEMCMP r8, r6, r7, 32
  stxdw [r10 - MEM_RES + 0], r8

  # IS_ZERO32 on nonzero MEM_B (should be nonzero)
  STD_IS_ZERO32 r8, r7, 0, r3
  stxdw [r10 - MEM_RES + 8], r8

  # MEMZERO32 on MEM_B, then IS_ZERO32 (should be 0)
  STD_MEMZERO32 r7, 0
  STD_IS_ZERO32 r8, r7, 0, r3
  stxdw [r10 - MEM_RES + 16], r8

  # Compare unequal MEM_A vs zeroed MEM_B (should be nonzero)
  STD_MEMCMP r8, r6, r7, 32
  stxdw [r10 - MEM_RES + 24], r8

  # STD_MEMSET + STD_MEMMOVE overlapping shift: fill 8 bytes with 0x55,
  # copy 4 bytes "ABCD" (0x44434241) at +0, memmove [0..4] -> [2..6]
  mov64 r9, r10
  sub64 r9, MEM_OV
  STD_MEMSET r9, 0x55, 8
  stw [r9 + 0], 0x44434241
  mov64 r8, r9
  add64 r8, 2
  STD_MEMMOVE r8, r9, 4
  ldxdw r3, [r9 + 0]
  stxdw [r10 - MEM_RES + 32], r3

  # STD_MEMCPY first 8 bytes of MEM_A into MEM_RES + 40
  mov64 r8, r10
  sub64 r8, MEM_RES
  add64 r8, 40
  STD_MEMCPY r8, r6, 8

  mov64 r6, r10
  sub64 r6, MEM_RES
  STD_SET_RETURN_DATA r6, 48
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 5: std.math ops
# Data: [disc=5, sub_op:u8, a:u64, b:u64, c:u64]
# ---------------------------------------------------------------------------
ix_math_ops:
  STD_STACK_RESET
  STD_STACK_ALLOC MATH_OUT, 16
  ldxb r9, [r2 + 1]
  ldxdw r6, [r2 + 2]
  ldxdw r7, [r2 + 10]
  ldxdw r8, [r2 + 18]

  STD_SWITCH r9, math_invalid, m_add, m_sub, m_mul, m_div, m_rem, m_min, m_max, m_ceil_div, m_wmul, m_mul_div, m_mul_div_ceil, m_add_self, m_mul_self

math_invalid:
  STD_FAIL STD_ERR_INVALID_INSTRUCTION_DATA

m_add:
  STD_CHECKED_ADD r6, r7, STD_ERR_ARITHMETIC_OVERFLOW
  ja math_ret1

m_sub:
  STD_CHECKED_SUB r6, r7, STD_ERR_ARITHMETIC_OVERFLOW
  ja math_ret1

m_mul:
  STD_CHECKED_MUL r6, r7, STD_ERR_ARITHMETIC_OVERFLOW, r3
  ja math_ret1

m_div:
  STD_CHECKED_DIV r6, r7, STD_ERR_ARITHMETIC_OVERFLOW
  ja math_ret1

m_rem:
  STD_CHECKED_REM r6, r7, STD_ERR_ARITHMETIC_OVERFLOW
  ja math_ret1

m_min:
  STD_MIN r6, r7
  ja math_ret1

m_max:
  STD_MAX r6, r7
  ja math_ret1

m_ceil_div:
  STD_CEIL_DIV r6, r7, STD_ERR_ARITHMETIC_OVERFLOW
  ja math_ret1

m_wmul:
  STD_WIDENING_MUL r3, r4, r6, r7
  stxdw [r10 - MATH_OUT + 0], r4
  stxdw [r10 - MATH_OUT + 8], r3
  mov64 r6, r10
  sub64 r6, MATH_OUT
  STD_SET_RETURN_DATA r6, 16
  mov64 r0, 0
  exit

m_mul_div:
  STD_MUL_DIV r6, r6, r7, r8, STD_ERR_ARITHMETIC_OVERFLOW
  ja math_ret1

m_mul_div_ceil:
  STD_MUL_DIV_CEIL r6, r6, r7, r8, STD_ERR_ARITHMETIC_OVERFLOW
  ja math_ret1

m_add_self:
  STD_CHECKED_ADD r6, r6, STD_ERR_ARITHMETIC_OVERFLOW
  ja math_ret1

m_mul_self:
  STD_CHECKED_MUL r6, r6, STD_ERR_ARITHMETIC_OVERFLOW, r3
  ja math_ret1

math_ret1:
  stxdw [r10 - MATH_OUT + 0], r6
  mov64 r6, r10
  sub64 r6, MATH_OUT
  STD_SET_RETURN_DATA r6, 8
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 6: std.sysvar (Clock, Rent + STD_RENT_MIN_BALANCE, EpochSchedule, LastRestartSlot)
# Data: [disc=6, space:u64]
# Returns 48 bytes: [slot, unix_timestamp, rent_min_bal, lamports_per_byte_yr,
#                    slots_per_epoch, last_restart_slot]
# ---------------------------------------------------------------------------
ix_sysvars:
  STD_STACK_RESET
  STD_STACK_ALLOC SV_OUT, 48
  ldxdw r6, [r2 + 1]

  STD_SYSVAR_CLOCK SV_CLK
  STD_SYSVAR_RENT SV_RENT
  STD_SYSVAR_EPOCH_SCHEDULE SV_EPOCH
  STD_SYSVAR_LAST_RESTART_SLOT r7

  STD_RENT_MIN_BALANCE r8, r6, SV_RENT, STD_ERR_ARITHMETIC_OVERFLOW

  ldxdw r3, [r10 - SV_CLK + CLOCK_SLOT]
  stxdw [r10 - SV_OUT + 0], r3
  ldxdw r3, [r10 - SV_CLK + CLOCK_UNIX_TIMESTAMP]
  stxdw [r10 - SV_OUT + 8], r3
  stxdw [r10 - SV_OUT + 16], r8
  ldxdw r3, [r10 - SV_RENT + RENT_LAMPORTS_PER_BYTE]
  stxdw [r10 - SV_OUT + 24], r3
  ldxdw r3, [r10 - SV_EPOCH + EPOCH_SLOTS_PER_EPOCH]
  stxdw [r10 - SV_OUT + 32], r3
  stxdw [r10 - SV_OUT + 40], r7

  mov64 r6, r10
  sub64 r6, SV_OUT
  STD_SET_RETURN_DATA r6, 48
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 7: std.account STD_LAMPORTS_TRANSFER
# Accounts: [0] from (owned by program), [1] to
# Data: [disc=7, amount:u64] (if self_alias byte at [9] == 1, transfer to self)
# ---------------------------------------------------------------------------
ix_lamports_transfer:
  STD_ACCTS_LOAD r3, r6, r7
  ldxdw r8, [r2 + 1]
  ldxb r9, [r2 + 9]
  jeq r9, 0, lt_normal
  mov64 r7, r6
lt_normal:
  STD_LAMPORTS_TRANSFER r6, r7, r8, STD_ERR_INSUFFICIENT_FUNDS, r3
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 8: std.account STD_ACCT_CLOSE
# Accounts: [0] acct, [1] dest
# Data: [disc=8, self_close:u8]
# ---------------------------------------------------------------------------
ix_acct_close:
  STD_ACCTS_LOAD r3, r6, r7
  ldxb r9, [r2 + 1]
  jeq r9, 0, ac_normal
  mov64 r7, r6
ac_normal:
  STD_ACCT_CLOSE r6, r7, STD_ERR_INVALID_ARGUMENT
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 9: std.account STD_ACCT_REALLOC / STD_ACCT_REALLOC_ZERO
# Accounts: [0] acct
# Data: [disc=9, zero_init:u8, new_len:u64]
# ---------------------------------------------------------------------------
ix_acct_realloc:
  STD_ACCT_AT r6, r3, 0
  STD_ACCT_SNAPSHOT_LEN r6, r3
  ldxb r9, [r2 + 1]
  ldxdw r7, [r2 + 2]
  jeq r9, 1, realloc_zero
  jeq r9, 2, realloc_imm
  STD_ACCT_REALLOC r6, r7, STD_ERR_INVALID_ACCOUNT_DATA_REALLOC, r3
  mov64 r0, 0
  exit
realloc_zero:
  STD_ACCT_REALLOC_ZERO r6, r7, STD_ERR_INVALID_ACCOUNT_DATA_REALLOC
  mov64 r0, 0
  exit
realloc_imm:
  STD_ACCT_REALLOC r6, 16, STD_ERR_INVALID_ACCOUNT_DATA_REALLOC, r3
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 10: std.cpi STD_SYS_TRANSFER_SIGNED (PDA transfers SOL out)
# Accounts: [0] pda (writable), [1] dest (writable), [2] System program
# Data: [disc=10, bump:u8, amount:u64]
# Seeds: "pda", bump
# ---------------------------------------------------------------------------
ix_sys_pda_transfer:
  STD_ACCTS_LOAD r3, r6, r7, r8

  ldxb r5, [r2 + 1]
  ldxdw r9, [r2 + 2]
  STD_PDA_BEGIN r1, r2
  STD_PDA_STAGE8 r2, 0, 0x616470, r0
  STD_PDA_SEED_STAGED r1, 0, r2, 0, 3, r0
  STD_PDA_SEED_BUMP r1, 16, r2, 8, r5, r0

  STD_SYS_TRANSFER_SIGNED r6, r7, r8, r9, r1, 2
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 11: std.cpi STD_SYS_ALLOCATE + STD_SYS_ASSIGN (claim pre-funded PDA)
# Accounts: [0] pda (writable), [1] System program
# Data: [disc=11, bump:u8]
# ---------------------------------------------------------------------------
ix_sys_alloc_assign:
  mov64 r9, r5
  STD_ACCTS_LOAD r3, r6, r7

  ldxb r5, [r2 + 1]
  STD_PDA_BEGIN r1, r2
  STD_PDA_STAGE8 r2, 0, 0x616470, r0
  STD_PDA_SEED_STAGED r1, 0, r2, 0, 3, r0
  STD_PDA_SEED_BUMP r1, 16, r2, 8, r5, r0

  mov64 r8, r1
  STD_SYS_ALLOCATE r6, r7, 41, r8, 2
  STD_SYS_ASSIGN r6, r7, r9, r8, 2
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 12: std.cpi STD_CPI_SIGNERS_BEGIN / PUSH / PTR + CreateAccount
# Accounts: [0] payer (w,s), [1] pda (w), [2] System program
# Data: [disc=12, bump:u8]
# ---------------------------------------------------------------------------
ix_cpi_signers:
  STD_STACK_RESET
  mov64 r9, r5
  STD_ACCTS_LOAD r3, r6, r7, r8

  ldxb r5, [r2 + 1]
  STD_PDA_BEGIN r1, r2
  STD_PDA_STAGE8 r2, 0, 0x616470, r0
  STD_PDA_SEED_STAGED r1, 0, r2, 0, 3, r0
  STD_PDA_SEED_BUMP r1, 16, r2, 8, r5, r0

  STD_CPI_SIGNERS_BEGIN 1
  STD_CPI_SIGNER_PUSH r1, 2

  STD_CPI_BEGIN 2, 52
  STD_CPI_PUSH r6, 1, 1, r3
  STD_CPI_PUSH r7, 1, 1, r3
  stw [r10 - STD_CPI_DATA + 0], 0
  lddw r3, 2000000
  stxdw [r10 - STD_CPI_DATA + 4], r3
  stdw [r10 - STD_CPI_DATA + 12], 32
  mov64 r4, r10
  sub64 r4, STD_CPI_DATA
  STD_MEMCPY32 r4, 20, r9, 0, r3
  STD_CPI_SIGNERS_PTR r3
  STD_CPI_INVOKE r8, r3, STD_CPI_SIG_N
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 13: std.spl CPIs invoked against echo program + STD_GET_RETURN_DATA
# Accounts:
#   sub_op 0..4 (SPL): [0] a0, [1] a1, [2] a2, [3] a3, [4] echo_prog
#   sub_op 5..6 (ATA): [0] payer, [1] ata, [2] owner, [3] mint, [4] sys,
#                      [5] tok, [6] echo_prog
# Data: [disc=13, sub_op:u8]
# ---------------------------------------------------------------------------
ix_spl_cpi:
  ldxb r0, [r2 + 1]
  jeq r0, 5, spl_ata_setup
  jeq r0, 6, spl_ata_setup

  STD_ACCTS_LOAD r3, r6, r7, r8, r9, r5

  STD_SWITCH r0, spl_bad, spl_t, spl_tc, spl_mt, spl_burn, spl_close, spl_bad, spl_bad, spl_approve, spl_revoke, spl_set_auth, spl_clear_auth, spl_mtc, spl_sync, spl_init3

spl_bad:
  STD_FAIL STD_ERR_INVALID_INSTRUCTION_DATA

spl_t:
  STD_STACK_RESET
  STD_SPL_TRANSFER r6, r7, r8, r5, 777, 0, 0
  ja spl_read_ret

spl_tc:
  STD_STACK_RESET
  mov64 r0, 6
  STD_SPL_TRANSFER_CHECKED r6, r7, r8, r9, r5, 888, r0, 0, 0
  ja spl_read_ret

spl_mt:
  STD_STACK_RESET
  STD_SPL_MINT_TO r6, r7, r8, r5, 999, 0, 0
  ja spl_read_ret

spl_burn:
  STD_STACK_RESET
  STD_SPL_BURN r6, r7, r8, r5, 111, 0, 0
  ja spl_read_ret

spl_close:
  STD_STACK_RESET
  STD_SPL_CLOSE_ACCOUNT r6, r7, r8, r5, 0, 0
  ja spl_read_ret

spl_approve:
  STD_STACK_RESET
  STD_SPL_APPROVE r6, r7, r8, r5, 222, 0, 0
  ja spl_read_ret

spl_revoke:
  STD_STACK_RESET
  STD_SPL_REVOKE r6, r7, r5, 0, 0
  ja spl_read_ret

spl_set_auth:
  STD_STACK_RESET
  mov64 r4, r8
  add64 r4, ACCT_KEY
  STD_SPL_SET_AUTHORITY r6, r7, r5, SPL_AUTH_CLOSE_ACCOUNT, r4, 0, 0
  ja spl_read_ret

spl_clear_auth:
  STD_STACK_RESET
  STD_SPL_CLEAR_AUTHORITY r6, r7, r5, SPL_AUTH_CLOSE_ACCOUNT, 0, 0
  ja spl_read_ret

spl_mtc:
  STD_STACK_RESET
  mov64 r0, 9
  STD_SPL_MINT_TO_CHECKED r6, r7, r8, r5, 333, r0, 0, 0
  ja spl_read_ret

spl_sync:
  STD_STACK_RESET
  STD_SPL_SYNC_NATIVE r6, r5
  ja spl_read_ret

spl_init3:
  STD_STACK_RESET
  mov64 r4, r8
  add64 r4, ACCT_KEY
  STD_SPL_INITIALIZE_ACCOUNT3 r6, r7, r4, r5
  ja spl_read_ret

spl_ata_setup:
  STD_ACCTS_LOAD r3, r6, r7, r8, r9, r5, r2, r1

  jeq r0, 5, spl_ata_create
  jeq r0, 6, spl_ata_idem
  STD_FAIL STD_ERR_INVALID_INSTRUCTION_DATA

spl_ata_create:
  STD_STACK_RESET
  STD_ATA_CREATE r6, r7, r8, r9, r5, r2, r1, 0, 0
  ja spl_read_ret

spl_ata_idem:
  STD_STACK_RESET
  STD_ATA_CREATE_IDEMPOTENT r6, r7, r8, r9, r5, r2, r1, 0, 0

spl_read_ret:
  STD_STACK_RESET
  STD_STACK_ALLOC SPL_RET_BUF, 128
  STD_STACK_ALLOC SPL_RET_PID, 32
  STD_STACK_ALLOC SPL_OUT_BUF, 160
  mov64 r6, r10
  sub64 r6, SPL_RET_BUF
  mov64 r7, r10
  sub64 r7, SPL_RET_PID
  STD_GET_RETURN_DATA r6, 128, r7
  mov64 r8, r0

  mov64 r9, r10
  sub64 r9, SPL_OUT_BUF
  STD_MEMCPY32 r9, 0, r7, 0, r3
  mov64 r4, r9
  add64 r4, 32
  STD_MEMCPY r4, r6, r8
  add64 r8, 32
  STD_SET_RETURN_DATA r9, r8
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 14: std.log all wrappers
# Accounts: [0] any account
# ---------------------------------------------------------------------------
ix_log_all:
  STD_STACK_RESET
  STD_STACK_ALLOC LOG_SLICES, 16
  STD_ACCT_AT r6, r3, 0
  mov64 r7, r2
  STD_LOG_STR log_msg
  STD_LOG_SLICE r7, 1
  STD_LOG_64 1, 2, 3, 4, 5
  mov64 r8, r6
  add64 r8, ACCT_KEY
  STD_LOG_PUBKEY r8
  STD_LOG_ACCT_KEY r6
  STD_LOG_DATA_1 r8, 32
  stxdw [r10 - LOG_SLICES + 0], r8
  stdw [r10 - LOG_SLICES + 8], 4
  mov64 r9, r10
  sub64 r9, LOG_SLICES
  STD_LOG_DATA r9, 1
  STD_LOG_CU
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 15: std.hash sha256 + keccak256 + blake3 on ix_data[1..] -> 96 bytes
# ---------------------------------------------------------------------------
ix_hash_all:
  STD_STACK_RESET
  STD_STACK_ALLOC HASH_OUT, 96
  mov64 r6, r2
  add64 r6, 1
  STD_IX_DATA_LEN r7, r2
  sub64 r7, 1

  mov64 r8, r10
  sub64 r8, HASH_OUT
  STD_SHA256_1 r6, r7, r8

  mov64 r8, r10
  sub64 r8, HASH_OUT
  add64 r8, 32
  STD_KECCAK256_1 r6, r7, r8

  mov64 r8, r10
  sub64 r8, HASH_OUT
  add64 r8, 64
  STD_BLAKE3_1 r6, r7, r8

  mov64 r8, r10
  sub64 r8, HASH_OUT
  STD_SET_RETURN_DATA r8, 96
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 16: std.hash STD_MERKLE_VERIFY_SHA256
# Data: [disc=16, root(32), leaf(32), proof_len:u8, siblings(32 * proof_len)]
# ---------------------------------------------------------------------------
ix_merkle_verify:
  STD_STACK_RESET
  mov64 r6, r2
  add64 r6, 1
  mov64 r7, r2
  add64 r7, 33
  ldxb r9, [r2 + 65]
  mov64 r8, r2
  add64 r8, 66
  STD_MERKLE_VERIFY_SHA256 r6, r7, r8, r9, STD_ERR_INVALID_ARGUMENT
  mov64 r0, 0
  exit

# ---------------------------------------------------------------------------
# 17: std.cpi STD_SYS_CREATE_ACCOUNT_ALLOW_PREFUND (PDA or unsigned 0,0)
# Accounts: [0] payer (w,s), [1] new_acct (w,s or PDA), [2] System program
# Data: [disc=17, is_pda:u8, bump:u8, lamports:u64]
# ---------------------------------------------------------------------------
ix_sys_create_prefund:
  mov64 r9, r5
  STD_ACCTS_LOAD r3, r6, r7, r8
  ldxb r4, [r2 + 1]
  ldxb r5, [r2 + 2]
  ldxdw r0, [r2 + 3]
  jeq r4, 0, prefund_unsigned
  STD_PDA_BEGIN r1, r2
  STD_PDA_STAGE8 r2, 0, 0x616470, r3
  STD_PDA_SEED_STAGED r1, 0, r2, 0, 3, r3
  STD_PDA_SEED_BUMP r1, 16, r2, 8, r5, r3
  STD_SYS_CREATE_ACCOUNT_ALLOW_PREFUND r6, r7, r8, r0, 48, r9, r1, 2
  mov64 r0, 0
  exit
prefund_unsigned:
  STD_SYS_CREATE_ACCOUNT_ALLOW_PREFUND r6, r7, r8, r0, 48, r9, 0, 0
  mov64 r0, 0
  exit
