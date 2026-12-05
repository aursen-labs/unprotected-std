# std.input — SVM ABIv1 input buffer layout with O(1) SIMD-0321 + SIMD-0449
# direct account-pointer access.
#
#   r1 + 0x00                           u64 num_accounts
#   r2 - 0x08                           u64 instruction_data_len
#   r2 + 0x00                           instruction_data[instruction_data_len]
#   r2 + ix_data_len                    program_id[32]
#   align8(r2 + ix_data_len + 32)       u64 account_ptrs[num_accounts]
#
# Every account pointer in account_ptrs points directly to the canonical
# account record (duplicates are already resolved by the runtime).

.equ INPUT_NUM_ACCOUNTS, 0x00

# Account record, relative to an account pointer.
.equ ACCT_IS_SIGNER,     0x01
.equ ACCT_IS_WRITABLE,   0x02
.equ ACCT_IS_EXECUTABLE, 0x03
.equ ACCT_ORIG_DATA_LEN, 0x04   # 4-byte reserved header slot; snapshots original data_len (u32)
.equ ACCT_KEY,           0x08
.equ ACCT_OWNER,         0x28
.equ ACCT_LAMPORTS,      0x48
.equ ACCT_DATA_LEN,      0x50
.equ ACCT_DATA,          0x58

.equ MAX_GROWTH,         10240  # MAX_PERMITTED_DATA_INCREASE

# Align a pointer or offset up to 8 bytes (BPF_ALIGN_OF_U128).
.macro STD_ALIGN8 reg
  add64 \reg, 7
  and64 \reg, -8
.endm

# dst <- u64 length of instruction data, given \data pointing at the first
# data byte (r2 at entrypoint under SIMD-0321).
.macro STD_IX_DATA_LEN dst, data
  ldxdw \dst, [\data - 8]
.endm

# pid <- pointer to this program's 32-byte id from r2 (\data). Clobbers \t0.
.macro STD_PROGRAM_ID pid, data, t0
  ldxdw \t0, [\data - 8]
  mov64 \pid, \data
  add64 \pid, \t0
.endm

# tbl <- pointer to the SIMD-0449 u64[num_accounts] direct account-pointer
# array at align8(data + ix_data_len + 32). \tbl and \t0 must be distinct.
# Clobbers \t0.
.macro STD_ACCT_TABLE tbl, data, t0
  ldxdw \t0, [\data - 8]
  mov64 \tbl, \data
  add64 \tbl, \t0
  add64 \tbl, 39
  and64 \tbl, -8
.endm

# Combined O(1) SIMD-0321 + SIMD-0449 decode from r2 (\data):
#   pid <- pointer to 32-byte program_id
#   tbl <- pointer to u64[num_accounts] direct account-pointer table
# Constant 6 CU independent of account count. \pid, \tbl, \t0 distinct.
# Clobbers \t0.
.macro STD_INPUT_WITH_R2 pid, tbl, data, t0
  ldxdw \t0, [\data - 8]
  mov64 \pid, \data
  add64 \pid, \t0
  mov64 \tbl, \pid
  add64 \tbl, 39
  and64 \tbl, -8
.endm

# dst <- account[\idx] from a SIMD-0449 account-pointer table \tbl (1 CU).
# \idx is an assembly-time constant (0, 1, 2, ...).
.macro STD_ACCT_AT dst, tbl, idx
  .equ STD_ACCT_AT_OFF, \idx * 8
  ldxdw \dst, [\tbl + STD_ACCT_AT_OFF]
.endm

# dst <- account[\idx_reg] from a SIMD-0449 account-pointer table \tbl (4 CU).
# \tmp must not alias \tbl. Clobbers \tmp.
.macro STD_ACCT_AT_REG dst, tbl, idx_reg, tmp
  mov64 \tmp, \idx_reg
  lsh64 \tmp, 3
  add64 \tmp, \tbl
  ldxdw \dst, [\tmp + 0]
.endm

# Unpack consecutive accounts [0, 1, ...] from SIMD-0449 table \tbl into
# registers (1 CU per account):
#   STD_ACCTS_LOAD r3, r6, r7, r8     # r6=acct[0], r7=acct[1], r8=acct[2]
#
# If \tbl is reused as the last destination register, it stays valid until the
# final load.
.macro STD_ACCTS_LOAD tbl, reg0, regs:vararg
  ldxdw \reg0, [\tbl + 0]
  .equ STD_ACCTS_LOAD_OFF, 8
  .irp reg, \regs
    ldxdw \reg, [\tbl + STD_ACCTS_LOAD_OFF]
    .equ STD_ACCTS_LOAD_OFF, STD_ACCTS_LOAD_OFF + 8
  .endr
.endm
