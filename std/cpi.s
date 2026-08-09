# std.cpi — the AccountMeta / Instruction / AccountInfo structs that
# sol_invoke_signed_c wants, built from account pointers rather than
# hand-computed input-buffer offsets.
#
#   AccountMeta  16  pubkey* 0, is_writable 8, is_signer 9
#   Instruction  40  program_id* 0, accounts* 8, accounts_len 16,
#                    data* 24, data_len 32
#   AccountInfo  56  key* 0, lamports* 8, data_len 16, data* 24, owner* 32,
#                    rent_epoch 40, is_signer 48, is_writable 49,
#                    is_executable 50

.use std.input

.equ CPI_META_SIZE, 16
.equ CPI_IX_SIZE,   40
.equ CPI_INFO_SIZE, 56

# One AccountMeta at [\dst + \off]. Clobbers \t0.
.macro std_cpi_meta dst, off, acct, t0
  mov64 \t0, \acct
  add64 \t0, ACCT_KEY
  stxdw [\dst + \off + 0], \t0
  ldxb \t0, [\acct + ACCT_IS_WRITABLE]
  stxb [\dst + \off + 8], \t0
  ldxb \t0, [\acct + ACCT_IS_SIGNER]
  stxb [\dst + \off + 9], \t0
.endm

# One AccountInfo at [\dst + \off]. rent_epoch sits after the account's data
# region, so it is read through the cursor rather than a constant. Clobbers
# \t0 and \t1.
.macro std_cpi_info dst, off, acct, t0, t1
  mov64 \t0, \acct
  add64 \t0, ACCT_KEY
  stxdw [\dst + \off + 0], \t0
  mov64 \t0, \acct
  add64 \t0, ACCT_LAMPORTS
  stxdw [\dst + \off + 8], \t0
  ldxdw \t0, [\acct + ACCT_DATA_LEN]
  stxdw [\dst + \off + 16], \t0
  mov64 \t0, \acct
  add64 \t0, ACCT_DATA
  stxdw [\dst + \off + 24], \t0
  mov64 \t0, \acct
  add64 \t0, ACCT_OWNER
  stxdw [\dst + \off + 32], \t0
  mov64 \t1, \acct
  # \t1 -> one past this account; rent_epoch is its last 8 bytes
  std_acct_next \t1, \t0
  sub64 \t1, 8
  ldxdw \t0, [\t1 + 0]
  stxdw [\dst + \off + 40], \t0
  ldxb \t0, [\acct + ACCT_IS_SIGNER]
  stxb [\dst + \off + 48], \t0
  ldxb \t0, [\acct + ACCT_IS_WRITABLE]
  stxb [\dst + \off + 49], \t0
  ldxb \t0, [\acct + ACCT_IS_EXECUTABLE]
  stxb [\dst + \off + 50], \t0
.endm

# One Instruction at [\dst + \off]. \prog is the *account pointer* of the
# program being invoked. Clobbers \t0.
# NOTE: sbpf substitutes macro params by prefix, so no param name here may be
# a prefix of another (`tmp` + `tmp2` expands to `r32`). Hence t0/t1, dlen.
.macro std_cpi_ix dst, off, prog, metas, nmetas, data, dlen, t0
  mov64 \t0, \prog
  add64 \t0, ACCT_KEY
  stxdw [\dst + \off + 0], \t0
  stxdw [\dst + \off + 8], \metas
  mov64 \t0, \nmetas
  stxdw [\dst + \off + 16], \t0
  stxdw [\dst + \off + 24], \data
  mov64 \t0, \dlen
  stxdw [\dst + \off + 32], \t0
.endm

# System program transfer: \lamports from \from to \to, both as account
# pointers, \sysprog the System program's account pointer.
#
# Uses the 208 bytes below r10 as scratch and clobbers r0-r5, so pass the three
# account pointers in r6-r9. \lamports may be a register or an immediate.
.equ STD_SYS_TRANSFER_FRAME, 208
.equ STD_SYS_TRANSFER,       2          # System instruction discriminator

.macro std_sys_transfer from, to, sysprog, lamports
  # metas at r10-32, ix data at r10-48, Instruction at r10-88, infos at r10-200
  mov64 r2, r10
  sub64 r2, 32
  std_cpi_meta r2, 0,  \from, r3
  std_cpi_meta r2, 16, \to,   r3

  mov64 r2, r10
  sub64 r2, 48
  mov64 r3, STD_SYS_TRANSFER
  stxw [r2 + 0], r3
  mov64 r3, \lamports
  stxdw [r2 + 4], r3

  mov64 r2, r10
  sub64 r2, 88
  mov64 r4, r10
  sub64 r4, 32                          # metas
  mov64 r5, r10
  sub64 r5, 48                          # ix data
  std_cpi_ix r2, 0, \sysprog, r4, 2, r5, 12, r3

  mov64 r2, r10
  sub64 r2, 200
  std_cpi_info r2, 0,  \from, r3, r4
  std_cpi_info r2, 56, \to,   r3, r4

  mov64 r1, r10
  sub64 r1, 88                          # Instruction
  mov64 r2, r10
  sub64 r2, 200                         # AccountInfo[]
  mov64 r3, 2                           # account count
  mov64 r4, 0                           # signer seeds
  mov64 r5, 0                           # signer seeds count
  call sol_invoke_signed_c
.endm
