# std.dispatch — variadic one-byte instruction dispatch for ABIv0/v1.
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
