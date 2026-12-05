# std.input — SVM input buffer layout and a runtime account cursor.
# ABIv0/v1 only: under ABIv2 (SIMD-0177) the walk is replaced by index
# arithmetic over fixed-stride metadata tables.
#
# Offsets here are relative to an *account pointer*, never to the start of the
# input buffer. A table of absolute `.equ` offsets is only correct while every
# preceding account has data_len == 0; walking is correct always.
#
#   input + 0x00  u64 num_accounts
#   input + 0x08  account[0], account[1], ...
#   after them:   u64 instruction_data_len, instruction_data, program_id[32]

.equ INPUT_NUM_ACCOUNTS, 0x00
.equ INPUT_ACCOUNTS,     0x08

# Account record, relative to the account pointer.
.equ ACCT_DUP,           0x00   # 0xff = real account; anything else = duplicate
.equ ACCT_IS_SIGNER,     0x01
.equ ACCT_IS_WRITABLE,   0x02
.equ ACCT_IS_EXECUTABLE, 0x03
.equ ACCT_ORIG_DATA_LEN, 0x04   # 4-byte reserved padding; snapshots original data_len (u32)
.equ ACCT_KEY,           0x08
.equ ACCT_OWNER,         0x28
.equ ACCT_LAMPORTS,      0x48
.equ ACCT_DATA_LEN,      0x50
.equ ACCT_DATA,          0x58

.equ ACCT_NOT_DUP,       0xff
.equ ACCT_DUP_SIZE,      0x08   # a duplicate is the marker and nothing else
.equ MAX_GROWTH,         10240  # MAX_PERMITTED_DATA_INCREASE
# Fixed stride for a real account before aligning: ACCT_DATA (88) + MAX_GROWTH
# (10240) + rent_epoch (8) = 10336 (already a multiple of 8).
.equ ACCT_STATIC_STRIDE, 10336

# Align a pointer or offset up to 8 bytes (BPF_ALIGN_OF_U128).
.macro STD_ALIGN8 reg
  add64 \reg, 7
  and64 \reg, -8
.endm

# ptr <- first account.
.macro STD_ACCT_FIRST ptr, input
  mov64 \ptr, \input
  add64 \ptr, INPUT_ACCOUNTS
.endm

# ptr <- next account. Stride is align8(ptr + ACCT_STATIC_STRIDE + data_len)
# for a real account (since ptr and ACCT_STATIC_STRIDE are 8-byte aligned),
# or +8 for a duplicate. Real-account path falls through with no closing jump.
# Clobbers \tmp.
.macro STD_ACCT_NEXT ptr, tmp
  ldxb \tmp, [\ptr + ACCT_DUP]
  jeq \tmp, ACCT_NOT_DUP, std_acct_next_real_\@
  add64 \ptr, ACCT_DUP_SIZE
  ja std_acct_next_done_\@
std_acct_next_real_\@:
  ldxdw \tmp, [\ptr + ACCT_DATA_LEN]
  add64 \ptr, \tmp
  add64 \ptr, ACCT_STATIC_STRIDE + 7
  and64 \ptr, -8
std_acct_next_done_\@:
.endm

# ptr <- account[n], counting from the input buffer. Clobbers \tmp, \n.
.macro STD_ACCT_NTH ptr, input, n, tmp
  STD_ACCT_FIRST \ptr, \input
std_acct_nth_loop_\@:
  jeq \n, 0, std_acct_nth_done_\@
  STD_ACCT_NEXT \ptr, \tmp
  sub64 \n, 1
  ja std_acct_nth_loop_\@
std_acct_nth_done_\@:
.endm

# ptr <- the u64 instruction_data_len that follows the last account, i.e.
# [ptr + 0] is the length and ptr + 8 is the data. Clobbers \tmp, \count.
.macro STD_IX_DATA ptr, input, count, tmp
  ldxdw \count, [\input + INPUT_NUM_ACCOUNTS]
  STD_ACCT_NTH \ptr, \input, \count, \tmp
.endm

# dst <- u64 length of instruction data, given \data pointing at the first
# data byte (r2 at entrypoint under SIMD-0321, or STD_IX_DATA + 8).
.macro STD_IX_DATA_LEN dst, data
  ldxdw \dst, [\data - 8]
.endm

# pid <- pointer to this program's 32-byte id, from the ix-data pointer \data
# (first data byte; u64 length at [\data - 8], program id follows the data).
# ABIv0/v1 input layout (SIMD-0321). Clobbers \t0.
.macro STD_PROGRAM_ID pid, data, t0
  ldxdw \t0, [\data - 8]
  mov64 \pid, \data
  add64 \pid, \t0
.endm

# SIMD-0449 (direct account pointers in program input):
#   tbl <- pointer to u64[num_accounts] direct account-pointer array located at
#          align8(data + ix_data_len + 32).
#
# Enables O(1) random access to any account in 1 CU via STD_ACCT_AT without
# walking the accounts section. Duplicate accounts in the table already point
# directly to the canonical account record.
#
# Note: SIMD-0449 is active on devnet/testnet/Mollusk (check cluster activation
# before using on mainnet). \tbl and \t0 must be distinct registers. Clobbers \t0.
.macro STD_ACCT_TABLE tbl, data, t0
  ldxdw \t0, [\data - 8]
  mov64 \tbl, \data
  add64 \tbl, \t0
  add64 \tbl, 39
  and64 \tbl, -8
.endm

# Combined O(1) SIMD-0321 + SIMD-0449 entrypoint decode from r2 (\data):
#   pid <- pointer to 32-byte program_id
#   tbl <- pointer to u64[num_accounts] direct account-pointer table
#
# Constant 6 CU independent of account count (Pinocchio v0.12 entrypoint_with_r2
# layout). \pid, \tbl, \t0 must be distinct registers. Clobbers \t0.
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
#   STD_ACCTS_LOAD r5, r6, r7, r8     # r6=acct[0], r7=acct[1], r8=acct[2]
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
