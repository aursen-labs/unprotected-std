# Execution fixture for Pinocchio v0.12.0 / SIMD-0449 entrypoint & macro
# improvements:
#   0 (ix_direct):       DISPATCH_WITH_R2 + STD_ACCTS_LOAD + STD_ACCT_AT +
#                        STD_ACCT_AT_REG (O(1) access incl. duplicates & 16 accts)
#   1 (ix_walk_cmp):     same 16th-account lookup via STD_ACCT_NTH for CU comparison
#   2 (ix_multi_realloc): STD_ACCT_SNAPSHOT_ALL + two STD_ACCT_REALLOC_ORIG_ZERO calls
#   3 (ix_owned_by):     STD_IS_OWNED_BY before and after STD_ACCT_CLOSE
#   4 (ix_sysvar_ix):    STD_IX_SYSVAR_COUNT / CURRENT_INDEX / AT

.use std.lib

.globl entrypoint
entrypoint:
  DISPATCH_WITH_R2 r8, r9, ix_direct, ix_walk_cmp, ix_multi_realloc, ix_owned_by, ix_sysvar_ix

# 0: Data = [0, idx:u8] -> returns [program_id(32), acct[0].key(32), acct[idx].key(32)]
ix_direct:
  STD_STACK_RESET
  STD_STACK_ALLOC R2_OUT, 96
  mov64 r6, r10
  sub64 r6, R2_OUT
  STD_MEMCPY32 r6, 0, r8, 0, r3
  STD_ACCT_AT r7, r9, 0
  STD_MEMCPY32 r6, 32, r7, ACCT_KEY, r3
  ldxb r4, [r2 + 1]
  STD_ACCT_AT_REG r7, r9, r4, r3
  STD_MEMCPY32 r6, 64, r7, ACCT_KEY, r3
  STD_SET_RETURN_DATA r6, 96
  mov64 r0, 0
  exit

# 1: Data = [1, idx:u8] -> same lookup via linear walk STD_ACCT_NTH
ix_walk_cmp:
  STD_STACK_RESET
  STD_STACK_ALLOC WALK_OUT, 96
  mov64 r6, r10
  sub64 r6, WALK_OUT
  STD_MEMCPY32 r6, 0, r8, 0, r3
  STD_ACCT_FIRST r7, r1
  STD_MEMCPY32 r6, 32, r7, ACCT_KEY, r3
  ldxb r4, [r2 + 1]
  STD_ACCT_NTH r7, r1, r4, r3
  STD_MEMCPY32 r6, 64, r7, ACCT_KEY, r3
  STD_SET_RETURN_DATA r6, 96
  mov64 r0, 0
  exit

# 2: Data = [2, first_len:u64, second_len:u64]
# Snapshots all accounts via STD_ACCT_SNAPSHOT_ALL, then runs two
# STD_ACCT_REALLOC_ORIG_ZERO calls on acct[0].
ix_multi_realloc:
  ldxdw r3, [r1 + INPUT_NUM_ACCOUNTS]
  mov64 r4, r9
  STD_ACCT_SNAPSHOT_ALL r4, r3, r5, r0

  STD_ACCTS_LOAD r9, r6
  ldxdw r7, [r2 + 1]
  ldxdw r8, [r2 + 9]
  STD_ACCT_REALLOC_ORIG_ZERO r6, r7, STD_ERR_INVALID_ACCOUNT_DATA_REALLOC
  STD_ACCT_REALLOC_ORIG_ZERO r6, r8, STD_ERR_INVALID_ACCOUNT_DATA_REALLOC
  mov64 r0, 0
  exit

# 3: Accounts = [0] program-owned acct, [1] dest
# Returns 4 bytes: [owned_before_prog, owned_after_prog, owned_after_sys, 0]
ix_owned_by:
  STD_STACK_RESET
  STD_STACK_ALLOC OWN_OUT, 8
  STD_STACK_ALLOC ZERO_ID, 32
  STD_ACCTS_LOAD r9, r6, r7

  STD_IS_OWNED_BY r3, r6, r8, r4
  stxb [r10 - OWN_OUT + 0], r3

  STD_ACCT_CLOSE r6, r7, STD_ERR_INVALID_ARGUMENT

  STD_IS_OWNED_BY r3, r6, r8, r4
  stxb [r10 - OWN_OUT + 1], r3

  mov64 r5, r10
  sub64 r5, ZERO_ID
  STD_MEMZERO32 r5, 0
  STD_IS_OWNED_BY r3, r6, r5, r4
  stxb [r10 - OWN_OUT + 2], r3
  stb [r10 - OWN_OUT + 3], 0

  mov64 r6, r10
  sub64 r6, OWN_OUT
  STD_SET_RETURN_DATA r6, 4
  mov64 r0, 0
  exit

# 4: Accounts = [0] synthetic Instructions sysvar account
# Data = [4, ix_idx:u8]
# Returns 8 bytes: [count:u16, current:u16, first_u32_at_ix:u32]
ix_sysvar_ix:
  STD_STACK_RESET
  STD_STACK_ALLOC IXS_OUT, 8
  STD_ACCT_AT r6, r9, 0
  ldxb r7, [r2 + 1]

  STD_IX_SYSVAR_COUNT r3, r6
  stxh [r10 - IXS_OUT + 0], r3

  STD_IX_SYSVAR_CURRENT_INDEX r3, r6, r4
  stxh [r10 - IXS_OUT + 2], r3

  STD_IX_SYSVAR_AT r3, r6, r7, r4
  ldxw r5, [r3 + 0]
  stxw [r10 - IXS_OUT + 4], r5

  mov64 r6, r10
  sub64 r6, IXS_OUT
  STD_SET_RETURN_DATA r6, 8
  mov64 r0, 0
  exit
