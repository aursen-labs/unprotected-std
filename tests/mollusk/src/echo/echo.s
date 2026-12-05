# Minimal CPI echo receiver for Mollusk tests.
# Packs into return data:
#   [0]        u8 num_accounts
#   [1..1+2*n] (u8 is_writable, u8 is_signer) per account
#   [rest]     raw instruction data bytes

.use std.input : INPUT_NUM_ACCOUNTS, ACCT_IS_WRITABLE, ACCT_IS_SIGNER, STD_ACCT_TABLE, STD_IX_DATA_LEN
.use std.stack : STD_STACK_ALLOC
.use std.mem : STD_MEMCPY
.use std.return_data : STD_SET_RETURN_DATA

.globl entrypoint
entrypoint:
  STD_STACK_ALLOC ECHO_BUF, 128

  # r6 = buf ptr, r7 = write offset, r8 = ix data ptr, r9 = ix data len
  mov64 r6, r10
  sub64 r6, ECHO_BUF
  mov64 r8, r2
  STD_IX_DATA_LEN r9, r8

  ldxdw r3, [r1 + INPUT_NUM_ACCOUNTS]
  stxb [r6 + 0], r3
  mov64 r7, 1

  STD_ACCT_TABLE r4, r8, r0
echo_acct_loop:
  jeq r3, 0, echo_accts_done
  ldxdw r1, [r4 + 0]
  ldxb r5, [r1 + ACCT_IS_WRITABLE]
  mov64 r0, r6
  add64 r0, r7
  stxb [r0 + 0], r5
  ldxb r5, [r1 + ACCT_IS_SIGNER]
  stxb [r0 + 1], r5
  add64 r7, 2
  add64 r4, 8
  sub64 r3, 1
  ja echo_acct_loop

echo_accts_done:
  jeq r9, 0, echo_set
  mov64 r1, r6
  add64 r1, r7
  STD_MEMCPY r1, r8, r9
  add64 r7, r9

echo_set:
  STD_SET_RETURN_DATA r6, r7
  mov64 r0, 0
  exit
