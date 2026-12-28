# std.sysvar — Solana sysvar struct layouts, syscall wrappers, and integer
# rent-exemption calculation.
#
# Every STD_SYSVAR_* loader allocates a u64-aligned slot on std.stack (syscalls
# reject unaligned output pointers) and exits STD_ERR_UNSUPPORTED_SYSVAR on
# nonzero return.
#
#   STD_SYSVAR_CLOCK MY_CLOCK
#   ldxdw r6, [r10 - MY_CLOCK + CLOCK_UNIX_TIMESTAMP]
#
#   STD_SYSVAR_RENT MY_RENT
#   STD_RENT_MIN_BALANCE r6, 41, MY_RENT, STD_ERR_ARITHMETIC_OVERFLOW

.use std.input : ACCT_DATA, ACCT_DATA_LEN
.use std.stack : STD_STACK_ALLOC
.use std.error : STD_ERR_UNSUPPORTED_SYSVAR
.use std.assert : STD_FAIL
.use std.ids : ID_SYSVAR_LAST_RESTART_SLOT_0, ID_SYSVAR_LAST_RESTART_SLOT_1, ID_SYSVAR_LAST_RESTART_SLOT_2, ID_SYSVAR_LAST_RESTART_SLOT_3, STD_WRITE_ID

# Clock sysvar (40 bytes, #[repr(C)])
.equ CLOCK_SLOT,                  0
.equ CLOCK_EPOCH_START_TIMESTAMP, 8
.equ CLOCK_EPOCH,                 16
.equ CLOCK_LEADER_SCHEDULE_EPOCH, 24
.equ CLOCK_UNIX_TIMESTAMP,        32
.equ CLOCK_SIZE,                  40

# Rent sysvar (24 bytes, #[repr(C)])
.equ RENT_LAMPORTS_PER_BYTE,      0
.equ RENT_EXEMPTION_THRESHOLD,    8     # IEEE-754 f64 (1.0 SIMD-0194 / 2.0 legacy)
.equ RENT_BURN_PERCENT,           16    # u8
.equ RENT_SIZE,                   24
.equ RENT_STORAGE_OVERHEAD,       128
.equ RENT_MAX_SPACE,              10485760          # 10 MiB (Solana max account size)
.equ RENT_MAX_RATE_1X,            1759197129867     # floor(u64::MAX / (10 MiB + 128))
.equ RENT_MAX_RATE_2X,            879598564933      # floor(u64::MAX / (2 * (10 MiB + 128)))

# EpochSchedule sysvar (40 bytes, #[repr(C)])
.equ EPOCH_SLOTS_PER_EPOCH,             0
.equ EPOCH_LEADER_SCHEDULE_SLOT_OFFSET, 8
.equ EPOCH_WARMUP,                      16    # u8 bool (+ 7 pad)
.equ EPOCH_FIRST_NORMAL_EPOCH,          24
.equ EPOCH_FIRST_NORMAL_SLOT,           32
.equ EPOCH_SCHEDULE_SIZE,               40

# Load Clock into a fresh 40-byte std.stack slot named \slot. Clobbers r0-r5.
.macro STD_SYSVAR_CLOCK slot
  STD_STACK_ALLOC \slot, CLOCK_SIZE
  mov64 r1, r10
  sub64 r1, \slot
  call sol_get_clock_sysvar
  jeq r0, 0, std_sysvar_clock_ok_\@
  STD_FAIL STD_ERR_UNSUPPORTED_SYSVAR
std_sysvar_clock_ok_\@:
.endm

# Load Rent into a fresh 24-byte std.stack slot named \slot. Clobbers r0-r5.
.macro STD_SYSVAR_RENT slot
  STD_STACK_ALLOC \slot, RENT_SIZE
  mov64 r1, r10
  sub64 r1, \slot
  call sol_get_rent_sysvar
  jeq r0, 0, std_sysvar_rent_ok_\@
  STD_FAIL STD_ERR_UNSUPPORTED_SYSVAR
std_sysvar_rent_ok_\@:
.endm

# Load EpochSchedule into a fresh 40-byte std.stack slot named \slot.
# Clobbers r0-r5.
.macro STD_SYSVAR_EPOCH_SCHEDULE slot
  STD_STACK_ALLOC \slot, EPOCH_SCHEDULE_SIZE
  mov64 r1, r10
  sub64 r1, \slot
  call sol_get_epoch_schedule_sysvar
  jeq r0, 0, std_sysvar_epoch_ok_\@
  STD_FAIL STD_ERR_UNSUPPORTED_SYSVAR
std_sysvar_epoch_ok_\@:
.endm

# Read \len bytes at \offset from the sysvar whose 32-byte pubkey is at
# \id_ptr into \dst_ptr via sol_get_sysvar (SIMD-0127). Exits
# STD_ERR_UNSUPPORTED_SYSVAR on nonzero return. Pass pointer/offset/len
# outside r1-r4 (or in r1..r4, or immediates < 2^31). Clobbers r0-r5.
.macro STD_SYSVAR_GET id_ptr, dst_ptr, offset, len
  mov64 r1, \id_ptr
  mov64 r2, \dst_ptr
  mov64 r3, \offset
  mov64 r4, \len
  call sol_get_sysvar
  jeq r0, 0, std_sysvar_get_ok_\@
  STD_FAIL STD_ERR_UNSUPPORTED_SYSVAR
std_sysvar_get_ok_\@:
.endm

# dst <- u64 last_restart_slot via sol_get_sysvar(SysvarLastRestartSlot, 0, 8).
# Uses sol_get_sysvar rather than sol_get_last_restart_slot because sbpf's
# built-in syscall table misspells the legacy symbol with a _sysvar suffix.
# Clobbers r0-r5.
.macro STD_SYSVAR_LAST_RESTART_SLOT dst
  STD_STACK_ALLOC STD_SYSVAR_LRS_ID, 32
  STD_STACK_ALLOC STD_SYSVAR_LRS_SLOT, 8
  mov64 r1, r10
  sub64 r1, STD_SYSVAR_LRS_ID
  STD_WRITE_ID r1, 0, ID_SYSVAR_LAST_RESTART_SLOT_0, ID_SYSVAR_LAST_RESTART_SLOT_1, ID_SYSVAR_LAST_RESTART_SLOT_2, ID_SYSVAR_LAST_RESTART_SLOT_3, r3
  mov64 r2, r10
  sub64 r2, STD_SYSVAR_LRS_SLOT
  mov64 r3, 0
  mov64 r4, 8
  call sol_get_sysvar
  jeq r0, 0, std_sysvar_lrs_ok_\@
  STD_FAIL STD_ERR_UNSUPPORTED_SYSVAR
std_sysvar_lrs_ok_\@:
  ldxdw \dst, [r10 - STD_SYSVAR_LRS_SLOT]
.endm

# dst <- Rent::minimum_balance(\space), matching Solana's formula:
#   (((128 + space) * lamports_per_byte) as f64 * exemption_threshold) as u64
#
# Decodes the IEEE-754 f64 exemption_threshold in integer sBPF, returning
# floor(base * threshold) from the exact 128-bit product. Matches
# Rent::minimum_balance exactly for SIMD-0194 (1.0), legacy (2.0), and integer
# products <= 2^53, and differs by at most 1 lamport from f64
# round-to-nearest-even whenever base and the exact product are <= 2^53.
# Exits \err on overflow or invalid (negative/NaN/Inf) threshold.
#
# \space may be a register outside r0-r5 or an immediate < 2^31. \rent_slot is
# the stack slot filled by STD_SYSVAR_RENT. Clobbers r0-r5.
.macro STD_RENT_MIN_BALANCE dst, space, rent_slot, err
  STD_STACK_ALLOC STD_RENT_SCRATCH, 8
  mov64 r1, \space
  add64 r1, RENT_STORAGE_OVERHEAD
  jge r1, RENT_STORAGE_OVERHEAD, std_rent_mb_s1_\@
  STD_FAIL \err
std_rent_mb_s1_\@:
  ldxdw r2, [r10 - \rent_slot + RENT_LAMPORTS_PER_BYTE]
  mov64 r3, r1
  mul64 r1, r2
  jeq r2, 0, std_rent_mb_s2_\@
  mov64 r0, r1
  div64 r0, r2
  jeq r0, r3, std_rent_mb_s2_\@
  STD_FAIL \err
std_rent_mb_s2_\@:
  ldxdw r2, [r10 - \rent_slot + RENT_EXEMPTION_THRESHOLD]
  # Fast paths for SIMD-0194 (1.0) and legacy (2.0) thresholds
  lddw r3, 0x3ff0000000000000
  jne r2, r3, std_rent_mb_not1_\@
  mov64 r0, r1
  ja std_rent_mb_done_\@
std_rent_mb_not1_\@:
  lddw r3, 0x4000000000000000
  jne r2, r3, std_rent_mb_not2_\@
  jsge r1, 0, std_rent_mb_2ok_\@
  STD_FAIL \err
std_rent_mb_2ok_\@:
  mov64 r0, r1
  lsh64 r0, 1
  ja std_rent_mb_done_\@
std_rent_mb_not2_\@:
  stxdw [r10 - STD_RENT_SCRATCH + 0], r1
  jne r2, 0, std_rent_mb_nz_\@
  mov64 r0, 0
  ja std_rent_mb_done_\@
std_rent_mb_nz_\@:
  mov64 r3, r2
  rsh64 r3, 52
  jlt r3, 2047, std_rent_mb_fok_\@
  STD_FAIL \err
std_rent_mb_fok_\@:
  jeq r1, 0, std_rent_mb_zero_\@
  jne r3, 0, std_rent_mb_norm_\@
std_rent_mb_zero_\@:
  mov64 r0, 0
  ja std_rent_mb_done_\@
std_rent_mb_norm_\@:
  lddw r4, 0x000fffffffffffff
  and64 r2, r4
  lddw r4, 0x0010000000000000
  or64 r2, r4

  # 128-bit product (r4:r5) = base * mant via carry-folded 32-bit products + mul64
  ldxdw r4, [r10 - STD_RENT_SCRATCH + 0]
  mov32 r0, r4
  mov32 r1, r2
  mov64 r5, r0
  mul64 r5, r1
  rsh64 r5, 32
  rsh64 r4, 32
  mul64 r1, r4
  add64 r1, r5
  mov64 r3, r2
  rsh64 r3, 32
  mul64 r0, r3
  mul64 r4, r3
  mov32 r3, r1
  add64 r0, r3
  rsh64 r1, 32
  add64 r4, r1
  rsh64 r0, 32
  add64 r4, r0

  ldxdw r5, [r10 - STD_RENT_SCRATCH + 0]
  mul64 r5, r2

  ldxdw r3, [r10 - \rent_slot + RENT_EXEMPTION_THRESHOLD]
  rsh64 r3, 52
  jge r3, 1075, std_rent_mb_lsh_\@
  mov64 r1, 1075
  sub64 r1, r3
  jlt r1, 128, std_rent_mb_rs1_\@
  mov64 r0, 0
  ja std_rent_mb_done_\@
std_rent_mb_rs1_\@:
  jlt r1, 64, std_rent_mb_rs2_\@
  sub64 r1, 64
  mov64 r0, r4
  rsh64 r0, r1
  ja std_rent_mb_done_\@
std_rent_mb_rs2_\@:
  mov64 r2, r4
  rsh64 r2, r1
  jeq r2, 0, std_rent_mb_rs3_\@
  STD_FAIL \err
std_rent_mb_rs3_\@:
  mov64 r0, r5
  rsh64 r0, r1
  mov64 r2, 64
  sub64 r2, r1
  lsh64 r4, r2
  or64 r0, r4
  ja std_rent_mb_done_\@
std_rent_mb_lsh_\@:
  sub64 r3, 1075
  jeq r4, 0, std_rent_mb_ls1_\@
  STD_FAIL \err
std_rent_mb_ls1_\@:
  jlt r3, 64, std_rent_mb_ls2_\@
  STD_FAIL \err
std_rent_mb_ls2_\@:
  mov64 r0, r5
  lsh64 r0, r3
  mov64 r2, r0
  rsh64 r2, r3
  jeq r2, r5, std_rent_mb_done_\@
  STD_FAIL \err
std_rent_mb_done_\@:
  mov64 \dst, r0
.endm

# Compact, division-free, overflow-checked Rent::minimum_balance(\space)
# supporting both standard Solana exemption thresholds: legacy (2.0, checked
# first) and SIMD-0194 (1.0). Enforces space <= 10 MiB and bounded
# lamports_per_byte (Quasar pattern) to avoid runtime div64 and duplicate fail
# tails (~24 slots / 192 B, 13 CU on both 2.0 and 1.0, zero extra stack).
# Exits \err on out-of-range inputs or any other threshold.
#
# \space may be a register outside r0-r3 or an immediate < 2^31. \rent_slot is
# the stack slot filled by STD_SYSVAR_RENT. Clobbers r0-r3.
.macro STD_RENT_MIN_BALANCE_FAST dst, space, rent_slot, err
  mov64 r1, \space
  jgt r1, RENT_MAX_SPACE, std_rent_mbf_err_\@
  add64 r1, RENT_STORAGE_OVERHEAD
  ldxdw r0, [r10 - \rent_slot + RENT_LAMPORTS_PER_BYTE]
  ldxdw r2, [r10 - \rent_slot + RENT_EXEMPTION_THRESHOLD]
  lddw r3, 0x4000000000000000
  jne r2, r3, std_rent_mbf_not2_\@
  lddw r3, RENT_MAX_RATE_2X
  jgt r0, r3, std_rent_mbf_err_\@
  lsh64 r1, 1
  ja std_rent_mbf_mul_\@
std_rent_mbf_not2_\@:
  lddw r3, 0x3ff0000000000000
  jne r2, r3, std_rent_mbf_err_\@
  lddw r3, RENT_MAX_RATE_1X
  jle r0, r3, std_rent_mbf_mul_\@
std_rent_mbf_err_\@:
  STD_FAIL \err
std_rent_mbf_mul_\@:
  mul64 r1, r0
  mov64 \dst, r1
.endm

# Instructions sysvar (Sysvar1nstructions1111111111111111111111111) helpers.
# SECURITY: always verify the account key with STD_REQUIRE_INSTRUCTIONS_SYSVAR
# (from std.ids) before reading, or an attacker can pass a forged account.
#
# Layout in account data (all integers little-endian):
#   [0..2)            u16 num_instructions
#   [2..2+2*n)        u16 byte offsets to each serialized instruction
#   [data_len-2..len) u16 current_instruction_index

# dst <- u16 number of instructions in the transaction from Instructions sysvar
# account pointer \acct.
.macro STD_IX_SYSVAR_COUNT dst, acct
  ldxh \dst, [\acct + ACCT_DATA + 0]
.endm

# dst <- u16 current instruction index from Instructions sysvar account pointer
# \acct. Clobbers \tmp.
.macro STD_IX_SYSVAR_CURRENT_INDEX dst, acct, tmp
  ldxdw \tmp, [\acct + ACCT_DATA_LEN]
  add64 \tmp, \acct
  ldxh \dst, [\tmp + ACCT_DATA - 2]
.endm

# dst <- pointer to the serialized instruction at \idx (register or immediate)
# inside Instructions sysvar account pointer \acct, exiting \err if \idx >=
# num_instructions. Reads the little-endian u16 offset table at
# [ACCT_DATA + 2 + 2*idx].
# \dst and \tmp must be distinct registers and neither may alias \acct (or r0
# on failure). Clobbers \tmp (and r0 on failure).
.macro STD_IX_SYSVAR_AT dst, acct, idx, err, tmp
  ldxh \dst, [\acct + ACCT_DATA + 0]
  mov64 \tmp, \idx
  jlt \tmp, \dst, std_ix_sysvar_at_ok_\@
  STD_FAIL \err
std_ix_sysvar_at_ok_\@:
  lsh64 \tmp, 1
  add64 \tmp, \acct
  ldxh \dst, [\tmp + ACCT_DATA + 2]
  add64 \dst, \acct
  add64 \dst, ACCT_DATA
.endm
