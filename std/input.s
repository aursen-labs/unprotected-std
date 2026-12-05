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
.equ ACCT_KEY,           0x08
.equ ACCT_OWNER,         0x28
.equ ACCT_LAMPORTS,      0x48
.equ ACCT_DATA_LEN,      0x50
.equ ACCT_DATA,          0x58

.equ ACCT_NOT_DUP,       0xff
.equ ACCT_DUP_SIZE,      0x08   # a duplicate is the marker and nothing else
.equ MAX_GROWTH,         10240  # MAX_PERMITTED_DATA_INCREASE

# ptr <- first account.
.macro STD_ACCT_FIRST ptr, input
  mov64 \ptr, \input
  add64 \ptr, INPUT_ACCOUNTS
.endm

# ptr <- next account. Stride is 0x58 + align8(data_len + MAX_GROWTH) + 8 for a
# real account, 8 for a duplicate. Real-account path falls through without a
# closing jump; aligns via `and64 \tmp, -8` (sign-extended 0xfffffffffffffff8).
# Clobbers \tmp.
.macro STD_ACCT_NEXT ptr, tmp
  ldxb \tmp, [\ptr + ACCT_DUP]
  jeq \tmp, ACCT_NOT_DUP, std_acct_next_real_\@
  add64 \ptr, ACCT_DUP_SIZE
  ja std_acct_next_done_\@
std_acct_next_real_\@:
  ldxdw \tmp, [\ptr + ACCT_DATA_LEN]
  add64 \tmp, MAX_GROWTH + 7
  and64 \tmp, -8
  add64 \ptr, ACCT_DATA + 8
  add64 \ptr, \tmp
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
# ABIv0/v1 input layout. Clobbers \t0.
.macro STD_PROGRAM_ID pid, data, t0
  ldxdw \t0, [\data - 8]
  mov64 \pid, \data
  add64 \pid, \t0
.endm
