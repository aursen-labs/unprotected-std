# std.dispatch — variadic jump tables: STD_SWITCH on any register, and
# DISPATCH, the one-byte instruction dispatch for ABIv0/v1.
#
#   STD_SWITCH reg, default, target0, target1, ...
#
# Jumps to the target whose position equals \reg: target0 for 0, target1
# for 1, and so on; any other value jumps to \default. One jeq per target,
# so a lookup costs position + 1 instructions. Values are compared as
# immediates — fine for tags and discriminators, which are small.
#
#   ldxb r3, [r2 + 3]
#   STD_SWITCH r3, error_invalid_assertion, mw_value, mw_data, mw_account
#
#   DISPATCH instruction1, instruction2, ...
#
# The instruction's position is its u8 discriminator: instruction1 is 0,
# instruction2 is 1, and so on. One byte gives 256 distinct instructions.
# DISPATCH reads the instruction data pointer the VM leaves in r2 (SIMD-0321),
# so it must run before anything overwrites r2. The selected handler gets r2
# still pointing at the first data byte. It clobbers r4.
#
# Empty data and discriminators without a supplied target exit with
# InvalidInstructionData.

.use std.error : STD_ERR_INVALID_INSTRUCTION_DATA
.use std.assert : STD_FAIL

.macro STD_SWITCH reg, default, target0, targets:vararg
  jeq \reg, 0, \target0
  .equ STD_SWITCH_N, 1
  .irp target, \targets
    jeq \reg, STD_SWITCH_N, \target
    .equ STD_SWITCH_N, STD_SWITCH_N + 1
  .endr
  ja \default
.endm

# Not built on STD_SWITCH: the switch's closing `ja` would land on the very
# next instruction, costing a slot and a CU on the reject path.
.macro DISPATCH instruction1, instructions:vararg
  ldxdw r4, [r2 - 8]
  jeq r4, 0, dispatch_invalid_\@
  ldxb r4, [r2 + 0]

  jeq r4, 0, \instruction1
  .equ DISPATCH_IX, 1
  .irp instruction, \instructions
    jeq r4, DISPATCH_IX, \instruction
    .equ DISPATCH_IX, DISPATCH_IX + 1
  .endr

dispatch_invalid_\@:
  STD_FAIL STD_ERR_INVALID_INSTRUCTION_DATA
.endm

# Eight-byte discriminator dispatch (Anchor / Codama style). Verifies at least
# 8 bytes of instruction data and loads the little-endian u64 discriminator
# into r4. Follow with one DISPATCH8_CASE per handler and close with
# DISPATCH8_END. Leaves r2 pointing at the first data byte. Clobbers r4, r5.
#
#   DISPATCH8_BEGIN
#   DISPATCH8_CASE 0x1234567890abcdef, ix_init
#   DISPATCH8_CASE 0xfedcba0987654321, ix_deposit
#   DISPATCH8_END
.macro DISPATCH8_BEGIN
  ldxdw r4, [r2 - 8]
  jge r4, 8, dispatch8_len_ok_\@
  STD_FAIL STD_ERR_INVALID_INSTRUCTION_DATA
dispatch8_len_ok_\@:
  ldxdw r4, [r2 + 0]
.endm

.macro DISPATCH8_CASE disc, target
  lddw r5, \disc
  jeq r4, r5, \target
.endm

.macro DISPATCH8_END
  STD_FAIL STD_ERR_INVALID_INSTRUCTION_DATA
.endm

# O(1) SIMD-0321 + SIMD-0449 entrypoint dispatch (Pinocchio v0.12
# `entrypoint_with_r2` pattern): derives program_id -> \pid and the direct
# account-pointer table -> \tbl from r2 in constant 6 CU before routing on the
# 1-byte discriminator in [r2 + 0]. Pass callee-saved registers for \pid and
# \tbl (e.g. r8, r9). Leaves r2 at the first data byte. Clobbers r4.
#
#   entrypoint:
#     DISPATCH_WITH_R2 r8, r9, ix_init, ix_deposit
.macro DISPATCH_WITH_R2 pid, tbl, instruction1, instructions:vararg
  ldxdw r4, [r2 - 8]
  jeq r4, 0, dispatch_r2_invalid_\@
  mov64 \pid, r2
  add64 \pid, r4
  mov64 \tbl, \pid
  add64 \tbl, 39
  and64 \tbl, -8
  ldxb r4, [r2 + 0]

  jeq r4, 0, \instruction1
  .equ DISPATCH_R2_IX, 1
  .irp instruction, \instructions
    jeq r4, DISPATCH_R2_IX, \instruction
    .equ DISPATCH_R2_IX, DISPATCH_R2_IX + 1
  .endr

dispatch_r2_invalid_\@:
  STD_FAIL STD_ERR_INVALID_INSTRUCTION_DATA
.endm
