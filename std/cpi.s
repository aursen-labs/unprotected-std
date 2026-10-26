# std.cpi — the AccountMeta / Instruction / AccountInfo structs that
# sol_invoke_signed_c wants, built from account pointers rather than
# hand-computed input-buffer offsets.
#
# ABIv0/v1 only: under ABIv2 CPI goes through runtime scratchpads instead.
#
# Frame: STD_CPI_FRAME bytes below r10 (see the map in std/lib.s).
#
#   AccountMeta  16  pubkey* 0, is_writable 8, is_signer 9
#   Instruction  40  program_id* 0, accounts* 8, accounts_len 16,
#                    data* 24, data_len 32
#   AccountInfo  56  key* 0, lamports* 8, data_len 16, data* 24, owner* 32,
#                    rent_epoch 40, is_signer 48, is_writable 49,
#                    is_executable 50

.use std.input
.use std.stack

.equ STD_CPI_FRAME, 256

.equ CPI_META_SIZE, 16
.equ CPI_IX_SIZE,   40
.equ CPI_INFO_SIZE, 56

# One AccountMeta at [\dst + \off]. Clobbers \t0.
.macro STD_CPI_META dst, off, acct, t0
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
.macro STD_CPI_INFO dst, off, acct, t0, t1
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
  STD_ACCT_NEXT \t1, \t0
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
.macro STD_CPI_IX dst, off, prog, metas, nmetas, data, dlen, t0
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
# Uses the std.cpi frame and clobbers r0-r5: pass the three account pointers
# in r6-r9. \lamports is a register outside r0-r5, or an immediate below
# 2^31 (mov64 sign-extends a 32-bit immediate).
.equ STD_SYS_TRANSFER, 2                # System instruction discriminator

.macro STD_SYS_TRANSFER from, to, sysprog, lamports
  # metas at r10-32, ix data at r10-48, Instruction at r10-88, infos at r10-200
  mov64 r2, r10
  sub64 r2, 32
  STD_CPI_META r2, 0,  \from, r3
  STD_CPI_META r2, 16, \to,   r3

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
  STD_CPI_IX r2, 0, \sysprog, r4, 2, r5, 12, r3

  mov64 r2, r10
  sub64 r2, 200
  STD_CPI_INFO r2, 0,  \from, r3, r4
  STD_CPI_INFO r2, 56, \to,   r3, r4

  mov64 r1, r10
  sub64 r1, 88                          # Instruction
  mov64 r2, r10
  sub64 r2, 200                         # AccountInfo[]
  mov64 r3, 2                           # account count
  mov64 r4, 0                           # signer seeds
  mov64 r5, 0                           # signer seeds count
  call sol_invoke_signed_c
.endm

# System program CreateAccount: \payer funds \new with \lamports and \space
# bytes, owned by the 32 bytes at \ownerp. \payer, \new, \sysprog, \ownerp
# are pointers in r6-r9. \lamports and \space are registers outside r0-r5,
# or immediates below 2^31 (mov64 sign-extends a 32-bit immediate). \seeds
# is the seed array that signs for \new as a PDA — any register, consumed
# first — and \nseeds its entry count, an immediate; \nseeds = 0 means \new
# signed the transaction itself and \seeds is ignored. Build the array with
# std.pda: the one STD_PDA_FIND derived from, plus the bump seed appended —
# the pda frame survives this CPI by design.
#
# The new account must sign CreateAccount whichever way it signs, so its
# AccountMeta is marked signer here rather than copied from the input record
# (a PDA is never a transaction signer). Uses the std.cpi frame and clobbers
# r0-r5.
.equ STD_SYS_CREATE_ACCOUNT, 0
.equ STD_SCA_METAS,  32
.equ STD_SCA_IX,     72
.equ STD_SCA_DATA,   128
.equ STD_SCA_SIGNER, 144
.equ STD_SCA_INFOS,  256

.macro STD_SYS_CREATE_ACCOUNT payer, new, sysprog, lamports, space, ownerp, seeds, nseeds
  # signer entry {seed array, count} first, while \seeds is still live
  stxdw [r10 - STD_SCA_SIGNER + 0], \seeds
  stdw [r10 - STD_SCA_SIGNER + 8], \nseeds

  mov64 r4, r10
  sub64 r4, STD_SCA_METAS
  STD_CPI_META r4, 0,  \payer, r3
  STD_CPI_META r4, 16, \new,   r3
  stb [r4 + 25], 1

  # bincode CreateAccount: u32 0, u64 lamports, u64 space, pubkey owner
  mov64 r5, r10
  sub64 r5, STD_SCA_DATA
  stw [r5 + 0], STD_SYS_CREATE_ACCOUNT
  mov64 r3, \lamports
  stxdw [r5 + 4], r3
  mov64 r3, \space
  stxdw [r5 + 12], r3
  ldxdw r3, [\ownerp + 0]
  stxdw [r5 + 20], r3
  ldxdw r3, [\ownerp + 8]
  stxdw [r5 + 28], r3
  ldxdw r3, [\ownerp + 16]
  stxdw [r5 + 36], r3
  ldxdw r3, [\ownerp + 24]
  stxdw [r5 + 44], r3

  mov64 r1, r10
  sub64 r1, STD_SCA_IX
  STD_CPI_IX r1, 0, \sysprog, r4, 2, r5, 52, r3

  mov64 r2, r10
  sub64 r2, STD_SCA_INFOS
  STD_CPI_INFO r2, 0,  \payer, r3, r4
  STD_CPI_INFO r2, 56, \new,   r3, r4

  mov64 r5, \nseeds
  jne r5, 0, std_sys_create_account_signed_\@
  mov64 r4, 0
  ja std_sys_create_account_call_\@
std_sys_create_account_signed_\@:
  mov64 r4, r10
  sub64 r4, STD_SCA_SIGNER
  mov64 r5, 1
std_sys_create_account_call_\@:
  mov64 r3, 2
  call sol_invoke_signed_c
.endm

# Any CPI, built one account at a time so no account pointer has to stay in
# a register until the call — a 12-account instruction needs 12 pointers and
# r6-r9 holds 4. Every entry lands at an assembly-time offset from r10.
#
#   STD_CPI_BEGIN 2, 12                   # 2 accounts, 12 data bytes
#   STD_CPI_PUSH r6, 1, 1, r3, r4         # writable signer
#   STD_CPI_PUSH r7, 1, 0, r3, r4         # writable
#   stw [r10 - STD_CPI_DATA + 0], 2
#   stxdw [r10 - STD_CPI_DATA + 4], r9
#   STD_CPI_INVOKE r8, 0, 0               # no PDA signers
#
# The account list is in push order; its flags are the immediates the callee
# expects (an IDL's writable / signer), not copies of the caller's input
# record, so a PDA signer is pushed with signer = 1. The runtime still refuses
# any privilege the caller does not hold.
#
# STD_CPI_BEGIN allocates the AccountMeta, AccountInfo, Instruction and data
# regions with std.stack, so they never overlap std's frame or the program's
# other slots, and the std.pda seed array survives. Write the instruction
# data at [r10 - STD_CPI_DATA + k]. \n and \dlen are literals or single
# symbols (see the evaluator note in std/stack.s).
#
# ponytail: no check that the pushes match \n — more pushes than \n
# overwrite the next region. The count passed to the runtime is the push
# count. Checks wait for .if over symbols.
.macro STD_CPI_BEGIN n, dlen
  .equ STD_CPI_SIZE, \n * CPI_META_SIZE
  STD_STACK_ALLOC STD_CPI_METAS, STD_CPI_SIZE
  .equ STD_CPI_SIZE, \n * CPI_INFO_SIZE
  STD_STACK_ALLOC STD_CPI_INFOS, STD_CPI_SIZE
  STD_STACK_ALLOC STD_CPI_IX, CPI_IX_SIZE
  STD_STACK_ALLOC STD_CPI_DATA, \dlen
  .equ STD_CPI_DLEN, \dlen
  # write cursors, as negative offsets from r10
  .equ STD_CPI_META_AT, 0 - STD_CPI_METAS
  .equ STD_CPI_INFO_AT, 0 - STD_CPI_INFOS
  .equ STD_CPI_N, 0
.endm

# Append account pointer \acct with AccountMeta flags \writable and \signer
# (immediates, 0 or 1). \acct is any register but \t0 and \t1. Clobbers \t0
# and \t1.
.macro STD_CPI_PUSH acct, writable, signer, t0, t1
  mov64 \t0, \acct
  add64 \t0, ACCT_KEY
  stxdw [r10 + STD_CPI_META_AT + 0], \t0
  stb [r10 + STD_CPI_META_AT + 8], \writable
  stb [r10 + STD_CPI_META_AT + 9], \signer
  STD_CPI_INFO r10, STD_CPI_INFO_AT, \acct, \t0, \t1
  .equ STD_CPI_META_AT, STD_CPI_META_AT + CPI_META_SIZE
  .equ STD_CPI_INFO_AT, STD_CPI_INFO_AT + CPI_INFO_SIZE
  .equ STD_CPI_N, STD_CPI_N + 1
.endm

# Invoke the program whose *account pointer* is \prog with the pushed
# accounts and the data region. \signers points at \nsigners SolSignerSeeds
# entries ({seed array*, count}, 16 bytes each — std.pda builds the seed
# arrays); pass 0, 0 when no PDA signs. \prog is any register, \signers any
# but r0, \nsigners an immediate. Clobbers r0-r5.
.macro STD_CPI_INVOKE prog, signers, nsigners
  mov64 r0, \prog
  add64 r0, ACCT_KEY
  stxdw [r10 - STD_CPI_IX + 0], r0
  mov64 r0, r10
  sub64 r0, STD_CPI_METAS
  stxdw [r10 - STD_CPI_IX + 8], r0
  stdw [r10 - STD_CPI_IX + 16], STD_CPI_N
  mov64 r0, r10
  sub64 r0, STD_CPI_DATA
  stxdw [r10 - STD_CPI_IX + 24], r0
  stdw [r10 - STD_CPI_IX + 32], STD_CPI_DLEN

  mov64 r4, \signers
  mov64 r5, \nsigners
  mov64 r1, r10
  sub64 r1, STD_CPI_IX
  mov64 r2, r10
  sub64 r2, STD_CPI_INFOS
  mov64 r3, STD_CPI_N
  call sol_invoke_signed_c
.endm
