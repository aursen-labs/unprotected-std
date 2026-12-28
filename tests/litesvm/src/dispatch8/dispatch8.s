# Execution fixture for 8-byte Anchor-style DISPATCH8_*.

.use std.dispatch : DISPATCH8_BEGIN, DISPATCH8_CASE, DISPATCH8_END
.use std.stack : STD_STACK_ALLOC
.use std.return_data : STD_SET_RETURN_DATA

.globl entrypoint
entrypoint:
  DISPATCH8_BEGIN
  DISPATCH8_CASE 0x1122334455667788, ix_alpha
  DISPATCH8_CASE 0xaabbccddeeff0011, ix_beta
  DISPATCH8_END

ix_alpha:
  STD_STACK_ALLOC OUT_A, 8
  stb [r10 - OUT_A], 0xaa
  mov64 r6, r10
  sub64 r6, OUT_A
  STD_SET_RETURN_DATA r6, 1
  mov64 r0, 0
  exit

ix_beta:
  STD_STACK_ALLOC OUT_B, 8
  stxb [r10 - OUT_B], r0             # handler ABI: r0 = ix_data_len
  mov64 r6, r10
  sub64 r6, OUT_B
  STD_SET_RETURN_DATA r6, 1
  mov64 r0, 0
  exit
