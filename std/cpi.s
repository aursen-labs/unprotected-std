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

# One AccountMeta at [\dst + \off] copying privileges from \acct. Clobbers \t0.
.macro STD_CPI_META dst, off, acct, t0
  mov64 \t0, \acct
  add64 \t0, ACCT_KEY
  stxdw [\dst + \off + 0], \t0
  ldxb \t0, [\acct + ACCT_IS_WRITABLE]
  stxb [\dst + \off + 8], \t0
  ldxb \t0, [\acct + ACCT_IS_SIGNER]
  stxb [\dst + \off + 9], \t0
.endm

# One AccountMeta at [\dst + \off] with packed immediate flags (little-endian
# u16: low byte = is_writable, high byte = is_signer; e.g. 0x0101 = w+s,
# 0x0001 = w, 0x0100 = s, 0x0000 = ro). Saves 3 insns vs STD_CPI_META when
# callee privileges are known statically; the runtime still enforces caller
# privileges during sol_invoke_signed_c. Clobbers \t0.
.macro STD_CPI_META_FLAGS dst, off, acct, flags, t0
  mov64 \t0, \acct
  add64 \t0, ACCT_KEY
  stxdw [\dst + \off + 0], \t0
  sth [\dst + \off + 8], \flags
.endm

# One AccountInfo at [\dst + \off]. Chains field pointers in ascending offset
# order and writes only the five fields sol_invoke_signed_c reads (key,
# lamports, data_len, data, owner), zeroing bytes 48..55 in one store so
# is_signer/is_writable/executable hold valid bool values (0) even on a reused
# stack frame (privileges come from AccountMeta). Safe even after realloc.
# Clobbers \t0.
.macro STD_CPI_INFO dst, off, acct, t0
  mov64 \t0, \acct
  add64 \t0, ACCT_KEY
  stxdw [\dst + \off + 0], \t0
  add64 \t0, ACCT_OWNER - ACCT_KEY
  stxdw [\dst + \off + 32], \t0
  add64 \t0, ACCT_LAMPORTS - ACCT_OWNER
  stxdw [\dst + \off + 8], \t0
  add64 \t0, ACCT_DATA - ACCT_LAMPORTS
  stxdw [\dst + \off + 24], \t0
  ldxdw \t0, [\acct + ACCT_DATA_LEN]
  stxdw [\dst + \off + 16], \t0
  stdw [\dst + \off + 48], 0
.endm

# Fused AccountMeta (packed immediate flags) + AccountInfo builder: computes
# \acct + ACCT_KEY once and writes both records before walking the remaining
# AccountInfo field pointers. Saves 2 insns (-2 CU, -16 B) per CPI account vs
# separate STD_CPI_META_FLAGS + STD_CPI_INFO. Clobbers \t0.
.macro STD_CPI_META_INFO meta_base, meta_off, info_base, info_off, acct, flags, t0
  mov64 \t0, \acct
  add64 \t0, ACCT_KEY
  stxdw [\meta_base + \meta_off + 0], \t0
  sth [\meta_base + \meta_off + 8], \flags
  stxdw [\info_base + \info_off + 0], \t0
  add64 \t0, ACCT_OWNER - ACCT_KEY
  stxdw [\info_base + \info_off + 32], \t0
  add64 \t0, ACCT_LAMPORTS - ACCT_OWNER
  stxdw [\info_base + \info_off + 8], \t0
  add64 \t0, ACCT_DATA - ACCT_LAMPORTS
  stxdw [\info_base + \info_off + 24], \t0
  ldxdw \t0, [\acct + ACCT_DATA_LEN]
  stxdw [\info_base + \info_off + 16], \t0
  stdw [\info_base + \info_off + 48], 0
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

# One Instruction at [\dst + \off] with immediate \nmetas and \dlen (uses stdw
# directly, saving 2 instructions over STD_CPI_IX). Clobbers \t0.
.macro STD_CPI_IX_IMM dst, off, prog, metas, nmetas, data, dlen, t0
  mov64 \t0, \prog
  add64 \t0, ACCT_KEY
  stxdw [\dst + \off + 0], \t0
  stxdw [\dst + \off + 8], \metas
  stdw [\dst + \off + 16], \nmetas
  stxdw [\dst + \off + 24], \data
  stdw [\dst + \off + 32], \dlen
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
  mov64 r5, r10
  sub64 r5, 48
  stw [r5 + 0], STD_SYS_TRANSFER
  mov64 r3, \lamports
  stxdw [r5 + 4], r3

  mov64 r4, r5
  add64 r4, 16
  mov64 r2, r5
  sub64 r2, 152
  STD_CPI_META_INFO r4, 0,  r2, 0,  \from, 0x0101, r3
  STD_CPI_META_INFO r4, 16, r2, 56, \to,   0x0001, r3

  mov64 r1, r5
  sub64 r1, 40
  STD_CPI_IX_IMM r1, 0, \sysprog, r4, 2, r5, 12, r3

  mov64 r3, 2
  mov64 r4, 0
  mov64 r5, 0
  call sol_invoke_signed_c
.endm

# System program CreateAccount: \payer funds \new with \lamports and \space
# bytes, owned by the 32 bytes at \ownerp. \payer, \new, \sysprog, \ownerp
# live in r6-r9. \lamports and \space may be registers outside r1, r3-r5 (so
# r0 and r2 work for runtime values when r6-r9 hold the 4 pointers), or
# immediates below 2^31. \seeds is the seed array that signs for \new as a PDA
# (any register or immediate 0 when unsigned, consumed first) and \nseeds its
# entry count (immediate; 0 means \new signed the transaction itself).
#
# Uses the std.cpi frame and clobbers r0-r5.
.equ STD_SYS_CREATE_ACCOUNT, 0
.equ STD_SCA_METAS,  32
.equ STD_SCA_IX,     72
.equ STD_SCA_DATA,   128
.equ STD_SCA_SIGNER, 144
.equ STD_SCA_INFOS,  256

.macro STD_SYS_CREATE_ACCOUNT payer, new, sysprog, lamports, space, ownerp, seeds, nseeds
  # signer entry {seed array, count} first, while \seeds is still live.
  .if \nseeds != 0
    stxdw [r10 - STD_SCA_SIGNER + 0], \seeds
    stdw [r10 - STD_SCA_SIGNER + 8], \nseeds
  .endif

  # bincode CreateAccount: u32 0, u64 lamports, u64 space, pubkey owner
  # Build ix data first so caller may pass \lamports / \space in r0 or r2.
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

  mov64 r4, r5
  add64 r4, STD_SCA_DATA - STD_SCA_METAS
  mov64 r2, r5
  sub64 r2, STD_SCA_INFOS - STD_SCA_DATA
  STD_CPI_META_INFO r4, 0,  r2, 0,  \payer, 0x0101, r3
  STD_CPI_META_INFO r4, 16, r2, 56, \new,   0x0101, r3

  mov64 r1, r4
  sub64 r1, STD_SCA_IX - STD_SCA_METAS
  STD_CPI_IX_IMM r1, 0, \sysprog, r4, 2, r5, 52, r3

  .if \nseeds != 0
    mov64 r4, r5
    sub64 r4, STD_SCA_SIGNER - STD_SCA_DATA
    mov64 r5, 1
  .else
    mov64 r4, 0
    mov64 r5, 0
  .endif
  mov64 r3, 2
  call sol_invoke_signed_c
.endm

# Any CPI, built one account at a time so no account pointer has to stay in
# a register until the call — a 12-account instruction needs 12 pointers and
# r6-r9 holds 4. Every entry lands at an assembly-time offset from r10.
#
#   STD_CPI_BEGIN 2, 12                   # 2 accounts, 12 data bytes
#   STD_CPI_PUSH r6, 1, 1, r3             # writable signer
#   STD_CPI_PUSH r7, 1, 0, r3             # writable
#   stw [r10 - STD_CPI_DATA + 0], 2
#   stxdw [r10 - STD_CPI_DATA + 4], r9
#   STD_CPI_INVOKE r8, 0, 0               # no PDA signers
#
# The account list is in push order; its flags are the immediates the callee
# expects (an IDL's writable / signer), not copies of the caller's input
# record, so a PDA signer is pushed with signer = 1. The runtime still refuses
# any privilege the caller does not hold.
#
# STD_CPI_BEGIN allocates AccountMeta, AccountInfo, Instruction and data
# regions with std.stack, and STD_CPI_INVOKE restores STD_STACK_TOP so
# sequential CPIs reuse the same stack bytes automatically. Exceeding \n
# pushes fails assembly at build time.
.macro STD_CPI_BEGIN n, dlen
  .equ STD_CPI_SAVED_TOP, STD_STACK_TOP
  .equ STD_CPI_MAX, \n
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
# (immediates, 0 or 1). Fails assembly if pushed more than \n times.
# \acct is any register but \t0. Clobbers \t0.
.macro STD_CPI_PUSH acct, writable, signer, t0
  .equ STD_CPI_N, STD_CPI_N + 1
  .equ STD_CPI_CHK, STD_CPI_MAX / STD_CPI_N
  .equ STD_CPI_CHK, 1 / STD_CPI_CHK
  .equ STD_CPI_FLAGS, \signer * 256
  .equ STD_CPI_FLAGS, STD_CPI_FLAGS + \writable
  STD_CPI_META_INFO r10, STD_CPI_META_AT, r10, STD_CPI_INFO_AT, \acct, STD_CPI_FLAGS, \t0
  .equ STD_CPI_META_AT, STD_CPI_META_AT + CPI_META_SIZE
  .equ STD_CPI_INFO_AT, STD_CPI_INFO_AT + CPI_INFO_SIZE
.endm

# Invoke the program whose *account pointer* is \prog with the pushed
# accounts and the data region, then release the CPI's std.stack regions so
# subsequent CPIs reuse the bytes. \signers points at \nsigners SolSignerSeeds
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
  .equ STD_STACK_TOP, STD_CPI_SAVED_TOP
.endm

# PDA-signed System program transfer: \lamports from \from (PDA) to \to, both
# as account pointers in r6-r9, \sysprog the System program account pointer.
# \lamports is a register outside r0-r5, or an immediate below 2^31.
# \seeds is the seed array that signs for \from — any register, consumed first
# — and \nseeds its entry count (immediate; 0 means unsigned / tx signer).
# Marks \from as signer in AccountMeta. Uses the std.cpi frame and clobbers
# r0-r5.
.equ STD_STS_METAS,  32
.equ STD_STS_IX,     72
.equ STD_STS_DATA,   88
.equ STD_STS_SIGNER, 104
.equ STD_STS_INFOS,  216

.macro STD_SYS_TRANSFER_SIGNED from, to, sysprog, lamports, seeds, nseeds
  .if \nseeds != 0
    stxdw [r10 - STD_STS_SIGNER + 0], \seeds
    stdw [r10 - STD_STS_SIGNER + 8], \nseeds
  .endif

  mov64 r5, r10
  sub64 r5, STD_STS_DATA
  stw [r5 + 0], STD_SYS_TRANSFER
  mov64 r3, \lamports
  stxdw [r5 + 4], r3

  mov64 r4, r5
  add64 r4, STD_STS_DATA - STD_STS_METAS
  mov64 r2, r5
  sub64 r2, STD_STS_INFOS - STD_STS_DATA
  STD_CPI_META_INFO r4, 0,  r2, 0,  \from, 0x0101, r3
  STD_CPI_META_INFO r4, 16, r2, 56, \to,   0x0001, r3

  mov64 r1, r4
  sub64 r1, STD_STS_IX - STD_STS_METAS
  STD_CPI_IX_IMM r1, 0, \sysprog, r4, 2, r5, 12, r3

  .if \nseeds != 0
    mov64 r4, r5
    sub64 r4, STD_STS_SIGNER - STD_STS_DATA
    mov64 r5, 1
  .else
    mov64 r4, 0
    mov64 r5, 0
  .endif
  mov64 r3, 2
  call sol_invoke_signed_c
.endm

# System program Allocate: allocate \space bytes for \acct (useful alongside
# STD_SYS_ASSIGN to initialize a PDA that was already pre-funded with lamports
# where CreateAccount would fail). \acct and \sysprog in r6-r9; \space a
# register outside r0-r5 or immediate below 2^31; \seeds any register
# (consumed first); \nseeds immediate (0 for tx signer). Clobbers r0-r5.
.equ STD_SYS_ALLOCATE_IX, 8
.equ STD_SAL_METAS,  16
.equ STD_SAL_IX,     56
.equ STD_SAL_DATA,   72
.equ STD_SAL_SIGNER, 88
.equ STD_SAL_INFOS,  144

.macro STD_SYS_ALLOCATE acct, sysprog, space, seeds, nseeds
  .if \nseeds != 0
    stxdw [r10 - STD_SAL_SIGNER + 0], \seeds
    stdw [r10 - STD_SAL_SIGNER + 8], \nseeds
  .endif

  mov64 r5, r10
  sub64 r5, STD_SAL_DATA
  stw [r5 + 0], STD_SYS_ALLOCATE_IX
  mov64 r3, \space
  stxdw [r5 + 4], r3

  mov64 r4, r5
  add64 r4, STD_SAL_DATA - STD_SAL_METAS
  mov64 r2, r5
  sub64 r2, STD_SAL_INFOS - STD_SAL_DATA
  STD_CPI_META_INFO r4, 0, r2, 0, \acct, 0x0101, r3

  mov64 r1, r4
  sub64 r1, STD_SAL_IX - STD_SAL_METAS
  STD_CPI_IX_IMM r1, 0, \sysprog, r4, 1, r5, 12, r3

  .if \nseeds != 0
    mov64 r4, r5
    sub64 r4, STD_SAL_SIGNER - STD_SAL_DATA
    mov64 r5, 1
  .else
    mov64 r4, 0
    mov64 r5, 0
  .endif
  mov64 r3, 1
  call sol_invoke_signed_c
.endm

# System program Assign: assign \acct's owner to the 32 bytes at \ownerp.
# \acct, \sysprog, \ownerp in r6-r9; \seeds any register (consumed first);
# \nseeds immediate (0 for tx signer). Clobbers r0-r5.
.equ STD_SYS_ASSIGN_IX, 1
.equ STD_SAS_METAS,  16
.equ STD_SAS_IX,     56
.equ STD_SAS_DATA,   96
.equ STD_SAS_SIGNER, 112
.equ STD_SAS_INFOS,  168

.macro STD_SYS_ASSIGN acct, sysprog, ownerp, seeds, nseeds
  .if \nseeds != 0
    stxdw [r10 - STD_SAS_SIGNER + 0], \seeds
    stdw [r10 - STD_SAS_SIGNER + 8], \nseeds
  .endif

  mov64 r5, r10
  sub64 r5, STD_SAS_DATA
  stw [r5 + 0], STD_SYS_ASSIGN_IX
  ldxdw r3, [\ownerp + 0]
  stxdw [r5 + 4], r3
  ldxdw r3, [\ownerp + 8]
  stxdw [r5 + 12], r3
  ldxdw r3, [\ownerp + 16]
  stxdw [r5 + 20], r3
  ldxdw r3, [\ownerp + 24]
  stxdw [r5 + 28], r3

  mov64 r4, r5
  add64 r4, STD_SAS_DATA - STD_SAS_METAS
  mov64 r2, r5
  sub64 r2, STD_SAS_INFOS - STD_SAS_DATA
  STD_CPI_META_INFO r4, 0, r2, 0, \acct, 0x0101, r3

  mov64 r1, r4
  sub64 r1, STD_SAS_IX - STD_SAS_METAS
  STD_CPI_IX_IMM r1, 0, \sysprog, r4, 1, r5, 36, r3

  .if \nseeds != 0
    mov64 r4, r5
    sub64 r4, STD_SAS_SIGNER - STD_SAS_DATA
    mov64 r5, 1
  .else
    mov64 r4, 0
    mov64 r5, 0
  .endif
  mov64 r3, 1
  call sol_invoke_signed_c
.endm

# Build a SolSignerSeeds array ({seed_array*, count} x n) on std.stack for
# STD_CPI_INVOKE:
#
#   STD_CPI_SIGNERS_BEGIN 1
#   STD_CPI_SIGNER_PUSH r1, 3
#   STD_CPI_SIGNERS_PTR r3
#   STD_CPI_INVOKE r8, r3, STD_CPI_SIG_N
.equ CPI_SIGNER_SIZE, 16

.macro STD_CPI_SIGNERS_BEGIN n
  .equ STD_CPI_SIG_SIZE, \n * CPI_SIGNER_SIZE
  STD_STACK_ALLOC STD_CPI_SIGNERS, STD_CPI_SIG_SIZE
  .equ STD_CPI_SIG_AT, 0 - STD_CPI_SIGNERS
  .equ STD_CPI_SIG_N, 0
.endm

.macro STD_CPI_SIGNER_PUSH seeds, nseeds
  stxdw [r10 + STD_CPI_SIG_AT + 0], \seeds
  stdw [r10 + STD_CPI_SIG_AT + 8], \nseeds
  .equ STD_CPI_SIG_AT, STD_CPI_SIG_AT + CPI_SIGNER_SIZE
  .equ STD_CPI_SIG_N, STD_CPI_SIG_N + 1
.endm

.macro STD_CPI_SIGNERS_PTR dst
  mov64 \dst, r10
  sub64 \dst, STD_CPI_SIGNERS
.endm

# System program CreateAccountAllowPrefund (disc 13): like CreateAccount, but
# succeeds even if \new was already pre-funded with lamports (prevents the
# 1-lamport PDA init DoS). Account order is [0] \new (w,s), [1] \payer (w,s).
#
# \payer, \new, \sysprog, \ownerp live in r6-r9. \lamports and \space may live
# in r0 or r2 (or r6-r9), or be immediates < 2^31. \seeds is any register or
# immediate 0 when unsigned (consumed first); \nseeds is an immediate (0 = no
# PDA signer). Uses the std.cpi frame and clobbers r0-r5.
.equ STD_SYS_CREATE_ACCOUNT_ALLOW_PREFUND, 13

.macro STD_SYS_CREATE_ACCOUNT_ALLOW_PREFUND payer, new, sysprog, lamports, space, ownerp, seeds, nseeds
  .if \nseeds != 0
    stxdw [r10 - STD_SCA_SIGNER + 0], \seeds
    stdw [r10 - STD_SCA_SIGNER + 8], \nseeds
  .endif

  # bincode CreateAccountAllowPrefund: u32 13, u64 lamports, u64 space, pubkey owner
  # Build ix data first so caller may pass \lamports / \space in r0 or r2.
  mov64 r5, r10
  sub64 r5, STD_SCA_DATA
  stw [r5 + 0], STD_SYS_CREATE_ACCOUNT_ALLOW_PREFUND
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

  mov64 r4, r5
  add64 r4, STD_SCA_DATA - STD_SCA_METAS
  mov64 r2, r5
  sub64 r2, STD_SCA_INFOS - STD_SCA_DATA
  STD_CPI_META_INFO r4, 0,  r2, 0,  \new,   0x0101, r3
  STD_CPI_META_INFO r4, 16, r2, 56, \payer, 0x0101, r3

  mov64 r1, r4
  sub64 r1, STD_SCA_IX - STD_SCA_METAS
  STD_CPI_IX_IMM r1, 0, \sysprog, r4, 2, r5, 52, r3

  .if \nseeds != 0
    mov64 r4, r5
    sub64 r4, STD_SCA_SIGNER - STD_SCA_DATA
    mov64 r5, 1
  .else
    mov64 r4, 0
    mov64 r5, 0
  .endif
  mov64 r3, 2
  call sol_invoke_signed_c
.endm
