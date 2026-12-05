# std.account — direct program-owned account mutations (zero-CPI lamport
# transfer, atomic safe account closing, and bounds-checked realloc).

.use std.input : ACCT_LAMPORTS, ACCT_DATA_LEN, ACCT_DATA, ACCT_OWNER, MAX_GROWTH
.use std.error : STD_ERR_ARITHMETIC_OVERFLOW
.use std.assert : STD_FAIL, STD_REQUIRE_KEY_NEQ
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
#   1. rejects self-close (\acct.key == \dest.key) with \err
#   2. adds \acct's lamports to \dest (checked) and zeroes \acct's lamports
#   3. zeroes all bytes of \acct's data via sol_memset_ and sets data_len = 0
#   4. reassigns \acct's owner to the System Program (all-zero pubkey)
#
# Prevents revival attacks from leaving stale data/discriminators behind.
# \acct and \dest must live outside r0-r5 (e.g. r6-r9). Clobbers r0-r5.
.macro STD_ACCT_CLOSE acct, dest, err
  STD_REQUIRE_KEY_NEQ \acct, \dest, \err, r3
  ldxdw r3, [\acct + ACCT_LAMPORTS]
  stdw [\acct + ACCT_LAMPORTS], 0
  ldxdw r4, [\dest + ACCT_LAMPORTS]
  STD_CHECKED_ADD r4, r3, STD_ERR_ARITHMETIC_OVERFLOW
  stxdw [\dest + ACCT_LAMPORTS], r4

  ldxdw r3, [\acct + ACCT_DATA_LEN]
  jeq r3, 0, std_acct_close_owner_\@
  mov64 r1, \acct
  add64 r1, ACCT_DATA
  mov64 r2, 0
  call sol_memset_
  stdw [\acct + ACCT_DATA_LEN], 0
std_acct_close_owner_\@:
  STD_MEMZERO32 \acct, ACCT_OWNER
.endm

# Resize \acct's data length to \new_len, exiting \err if \new_len exceeds
# current data_len + MAX_GROWTH. Does not zero newly grown bytes; use
# STD_ACCT_REALLOC_ZERO when growing an account that may have been shrunk
# earlier in the same transaction.
#
# \t0 must be distinct from \acct and \new_len (and not r0). Clobbers \t0
# (and r0 on failure).
.macro STD_ACCT_REALLOC acct, new_len, err, t0
  ldxdw \t0, [\acct + ACCT_DATA_LEN]
  add64 \t0, MAX_GROWTH
  jge \t0, MAX_GROWTH, std_acct_realloc_ovf_\@
  STD_FAIL \err
std_acct_realloc_ovf_\@:
  jle \new_len, \t0, std_acct_realloc_ok_\@
  STD_FAIL \err
std_acct_realloc_ok_\@:
  mov64 \t0, \new_len
  stxdw [\acct + ACCT_DATA_LEN], \t0
.endm

# Resize \acct's data length to \new_len with MAX_GROWTH bounds check, zeroing
# the newly grown tail [old_len .. new_len) via sol_memset_ when growing.
# \acct and \new_len must live outside r0-r5 (or \new_len an immediate < 2^31).
# Clobbers r0-r5.
.macro STD_ACCT_REALLOC_ZERO acct, new_len, err
  ldxdw r4, [\acct + ACCT_DATA_LEN]
  mov64 r5, r4
  add64 r5, MAX_GROWTH
  jge r5, MAX_GROWTH, std_acct_realloc_z_ovf_\@
  STD_FAIL \err
std_acct_realloc_z_ovf_\@:
  mov64 r3, \new_len
  jle r3, r5, std_acct_realloc_z_ok_\@
  STD_FAIL \err
std_acct_realloc_z_ok_\@:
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
