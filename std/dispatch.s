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
