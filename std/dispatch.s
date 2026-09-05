# std.dispatch — variadic one-byte instruction dispatch for ABIv0/v1.
#
#   DISPATCH instruction1, instruction2, ...
#
# The instruction's position is its u8 discriminator: instruction1 is 0,
# instruction2 is 1, and so on. One byte gives 256 distinct instructions.
# DISPATCH finds the instruction data from the r1 input buffer and leaves r2
# pointing at its first byte for the selected handler. It clobbers r0, r2,
# r3, and r4.
#
# Empty data and discriminators without a supplied target exit with
# InvalidInstructionData.

.use std.input : std_ix_data
.use std.error : STD_ERR_INVALID_INSTRUCTION_DATA
.use std.assert : std_fail

.macro DISPATCH instruction1, instructions:vararg
  std_ix_data r2, r1, r3, r4
  add64 r2, 8
  ldxdw r0, [r2 - 8]
  jeq r0, 0, dispatch_invalid_\@
  ldxb r0, [r2 + 0]

  # Count down once per target so a variadic list needs no fixed arity.
  jeq r0, 0, \instruction1
  sub64 r0, 1
  .irp instruction, \instructions
    jeq r0, 0, \instruction
    sub64 r0, 1
  .endr

dispatch_invalid_\@:
  std_fail STD_ERR_INVALID_INSTRUCTION_DATA
.endm
