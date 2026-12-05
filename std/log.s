# std.log — wrappers for the Solana logging syscalls (sol_log_, sol_log_64_,
# sol_log_pubkey, sol_log_data, sol_log_compute_units_).
#
# Pair STD_LOG_STR with DEF_STR from std.str:
#
#   .rodata
#     DEF_STR hello, "hello from sbpf"
#   .text
#     STD_LOG_STR hello

.use std.input : ACCT_KEY
.use std.stack : STD_STACK_ALLOC

# Log a string defined with DEF_STR in .rodata. Clobbers r0-r5.
.macro STD_LOG_STR label
  lddw r1, \label
  mov64 r2, \label\()_end - \label
  call sol_log_
.endm

# Log \len UTF-8 bytes starting at \ptr. Clobbers r0-r5.
.macro STD_LOG_SLICE ptr, len
  mov64 r1, \ptr
  mov64 r2, \len
  call sol_log_
.endm

# Log five u64 values via sol_log_64_. Arguments may be registers outside
# r1-r5 or immediates < 2^31. Clobbers r0-r5.
.macro STD_LOG_64 v1, v2, v3, v4, v5
  mov64 r1, \v1
  mov64 r2, \v2
  mov64 r3, \v3
  mov64 r4, \v4
  mov64 r5, \v5
  call sol_log_64_
.endm

# Log a base58-encoded 32-byte pubkey at \ptr. Clobbers r0-r5.
.macro STD_LOG_PUBKEY ptr
  mov64 r1, \ptr
  call sol_log_pubkey
.endm

# Log an account pointer's 32-byte pubkey. Clobbers r0-r5.
.macro STD_LOG_ACCT_KEY acct
  mov64 r1, \acct
  add64 r1, ACCT_KEY
  call sol_log_pubkey
.endm

# Log \count base64-encoded byte slices ({ptr, len} x 16 bytes) at \slices.
# Clobbers r0-r5.
.macro STD_LOG_DATA slices, count
  mov64 r1, \slices
  mov64 r2, \count
  call sol_log_data
.endm

# Log a single byte slice (\ptr, \len) via sol_log_data, staging the 16-byte
# {ptr, len} descriptor on std.stack. \ptr and \len outside r0-r2 (or \len
# immediate < 2^31). Clobbers r0-r5.
.macro STD_LOG_DATA_1 ptr, len
  STD_STACK_ALLOC STD_LOG_DATA_SLICE, 16
  stxdw [r10 - STD_LOG_DATA_SLICE + 0], \ptr
  mov64 r0, \len
  stxdw [r10 - STD_LOG_DATA_SLICE + 8], r0
  mov64 r1, r10
  sub64 r1, STD_LOG_DATA_SLICE
  mov64 r2, 1
  call sol_log_data
.endm

# Log remaining compute units via sol_log_compute_units_. Clobbers r0-r5.
.macro STD_LOG_CU
  call sol_log_compute_units_
.endm
