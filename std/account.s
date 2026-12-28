# std.account — direct program-owned account mutations (zero-CPI lamport
# transfer, atomic safe account closing, and bounds-checked realloc).

.use std.input : ACCT_LAMPORTS, ACCT_DATA_LEN, ACCT_ORIG_DATA_LEN, ACCT_DATA, ACCT_OWNER, MAX_GROWTH
.use std.error : STD_ERR_ARITHMETIC_OVERFLOW
.use std.assert : STD_FAIL, STD_REQUIRE_PTR_NEQ
.use std.math : STD_CHECKED_ADD, STD_CHECKED_SUB
.use std.mem : STD_MEMZERO32

# Direct lamport transfer (no CPI): debit \amount from \from and credit \to.
# \from must be owned by this program and both accounts writable. Reloads \to
# after debiting \from, so aliasing (\from == \to) is a safe no-op instead of
# inflating lamports. Exits \err on insufficient funds and
# STD_ERR_ARITHMETIC_OVERFLOW on overflow.
#
# \t0 must be distinct from \from, \to, \amount (and not r0). Clobbers \t0
# (and r0 on failure).
.macro STD_LAMPORTS_TRANSFER from, to, amount, err, t0
  ldxdw \t0, [\from + ACCT_LAMPORTS]
  STD_CHECKED_SUB \t0, \amount, \err
  stxdw [\from + ACCT_LAMPORTS], \t0
  ldxdw \t0, [\to + ACCT_LAMPORTS]
  STD_CHECKED_ADD \t0, \amount, STD_ERR_ARITHMETIC_OVERFLOW
  stxdw [\to + ACCT_LAMPORTS], \t0
.endm

# Atomic safe close of program-owned \acct, draining all lamports to \dest:
#   1. rejects self-close (\acct == \dest) with \err
#   2. adds \acct's lamports to \dest (checked) and zeroes \acct's lamports
#   3. sets \acct's data_len = 0 and reassigns owner to the System Program
#
# Matches Pinocchio's AccountView::close_unchecked / Quasar's close: avoids
# sol_memset_ because the SVM runtime truncates and wipes closed account data
# on instruction exit / before the next CPI. Use STD_ACCT_CLOSE_ZERO if a
# later in-instruction read inspects the old data bytes before exiting.
# \acct and \dest must live outside r0, r3, r4 (e.g. r6-r9). Clobbers r0, r3, r4.
.macro STD_ACCT_CLOSE acct, dest, err
  STD_REQUIRE_PTR_NEQ \acct, \dest, \err
  ldxdw r3, [\acct + ACCT_LAMPORTS]
  stdw [\acct + ACCT_LAMPORTS], 0
  ldxdw r4, [\dest + ACCT_LAMPORTS]
  add64 r4, r3
  jge r4, r3, std_acct_close_ok_\@
  STD_FAIL STD_ERR_ARITHMETIC_OVERFLOW
std_acct_close_ok_\@:
  stxdw [\dest + ACCT_LAMPORTS], r4
  stdw [\acct + ACCT_DATA_LEN], 0
  STD_MEMZERO32 \acct, ACCT_OWNER
.endm

# Variant of STD_ACCT_CLOSE that also wipes \acct's data buffer in-place via
# sol_memset_ before setting data_len = 0. Use only when subsequent logic in
# the same instruction expects the raw buffer bytes to be zeroed immediately.
# \acct and \dest must live outside r0-r5 (e.g. r6-r9). Clobbers r0-r5.
.macro STD_ACCT_CLOSE_ZERO acct, dest, err
  STD_REQUIRE_PTR_NEQ \acct, \dest, \err
  ldxdw r3, [\acct + ACCT_LAMPORTS]
  stdw [\acct + ACCT_LAMPORTS], 0
  ldxdw r4, [\dest + ACCT_LAMPORTS]
  add64 r4, r3
  jge r4, r3, std_acct_close_z_ok_\@
  STD_FAIL STD_ERR_ARITHMETIC_OVERFLOW
std_acct_close_z_ok_\@:
  stxdw [\dest + ACCT_LAMPORTS], r4

  ldxdw r3, [\acct + ACCT_DATA_LEN]
  jeq r3, 0, std_acct_close_z_owner_\@
  mov64 r1, \acct
  add64 r1, ACCT_DATA
  mov64 r2, 0
  call sol_memset_
  stdw [\acct + ACCT_DATA_LEN], 0
std_acct_close_z_owner_\@:
  STD_MEMZERO32 \acct, ACCT_OWNER
.endm

# Snapshot \acct's entrypoint data_len (u32) into the 4-byte reserved header
# slot ACCT_ORIG_DATA_LEN (offset 0x04), matching Pinocchio v0.12's
# account-resize tracking so multiple reallocs stay bounded against the true
# original length. Clobbers \tmp.
.macro STD_ACCT_SNAPSHOT_LEN acct, tmp
  ldxw \tmp, [\acct + ACCT_DATA_LEN]
  stxw [\acct + ACCT_ORIG_DATA_LEN], \tmp
.endm

# Snapshot original data_len for \count accounts in a SIMD-0449 account table
# \tbl (4x unrolled loop, matching Pinocchio v0.12 process_program_input).
# Clobbers \tbl, \count, \t0, \t1.
.macro STD_ACCT_SNAPSHOT_ALL tbl, count, t0, t1
std_acct_snap4_\@:
  jlt \count, 4, std_acct_snap_tail_\@
  ldxdw \t0, [\tbl + 0]
  STD_ACCT_SNAPSHOT_LEN \t0, \t1
  ldxdw \t0, [\tbl + 8]
  STD_ACCT_SNAPSHOT_LEN \t0, \t1
  ldxdw \t0, [\tbl + 16]
  STD_ACCT_SNAPSHOT_LEN \t0, \t1
  ldxdw \t0, [\tbl + 24]
  STD_ACCT_SNAPSHOT_LEN \t0, \t1
  add64 \tbl, 32
  sub64 \count, 4
  ja std_acct_snap4_\@
std_acct_snap_tail_\@:
  jeq \count, 0, std_acct_snap_done_\@
  ldxdw \t0, [\tbl + 0]
  STD_ACCT_SNAPSHOT_LEN \t0, \t1
  add64 \tbl, 8
  sub64 \count, 1
  ja std_acct_snap_tail_\@
std_acct_snap_done_\@:
.endm

# Resize \acct's data length to \new_len, bounded by
# original_data_len + MAX_GROWTH. Caller MUST call STD_ACCT_SNAPSHOT_LEN or
# STD_ACCT_SNAPSHOT_ALL before the first realloc (otherwise ACCT_ORIG_DATA_LEN
# is 0 and even shrinking a >10240-byte account will fail).
# \new_len may be any register outside r0 and \t0, or an immediate < 2^31.
# \t0 must be distinct from \acct and r0. Clobbers r0 and \t0.
.macro STD_ACCT_REALLOC acct, new_len, err, t0
  ldxw \t0, [\acct + ACCT_ORIG_DATA_LEN]
  add64 \t0, MAX_GROWTH
  mov64 r0, \new_len
  jle r0, \t0, std_acct_realloc_ok_\@
  STD_FAIL \err
std_acct_realloc_ok_\@:
  stxdw [\acct + ACCT_DATA_LEN], r0
.endm

# Resize \acct's data length to \new_len (bounded by
# original_data_len + MAX_GROWTH) and zero-initialize any newly grown bytes
# [old_len .. new_len). \acct and \new_len must live outside r0-r5 (or
# \new_len an immediate < 2^31). Clobbers r0-r5.
.macro STD_ACCT_REALLOC_ZERO acct, new_len, err
  ldxw r5, [\acct + ACCT_ORIG_DATA_LEN]
  add64 r5, MAX_GROWTH
  mov64 r3, \new_len
  jle r3, r5, std_acct_realloc_z_ok_\@
  STD_FAIL \err
std_acct_realloc_z_ok_\@:
  ldxdw r4, [\acct + ACCT_DATA_LEN]
  stxdw [\acct + ACCT_DATA_LEN], r3
  jle r3, r4, std_acct_realloc_z_done_\@
  sub64 r3, r4
  mov64 r1, \acct
  add64 r1, ACCT_DATA
  add64 r1, r4
  mov64 r2, 0
  call sol_memset_
std_acct_realloc_z_done_\@:
.endm
