# std.dispatch — variadic jump tables (STD_SWITCH) and O(1) SIMD-0321 +
# SIMD-0449 entrypoints (DISPATCH, DISPATCH8_*).
#
# Both DISPATCH, DISPATCH_FROM, and DISPATCH8_BEGIN pre-populate the same
# register ABI for every handler in constant CU independent of account count:
#   r0  instruction_data_len (u64)
#   r1  program input buffer ([r1 + 0] = num_accounts)
#   r2  instruction data     ([r2 - 8] = ix_data_len)
#   r3  SIMD-0449 u64[num_accounts] direct account-pointer table
#   r5  32-byte program_id pointer
#
#   DISPATCH ix_init, ix_deposit, ix_close
#   DISPATCH_FROM 1, ix_token, ix_mint, ix_delta
#
#   DISPATCH8_BEGIN
#   DISPATCH8_CASE 0x1122334455667788, ix_alpha
#   DISPATCH8_CASE 0xaabbccddeeff0011, ix_beta
#   DISPATCH8_END

.use std.error : STD_ERR_INVALID_INSTRUCTION_DATA
.use std.assert : STD_FAIL

# Jump to target[\reg] (0-indexed), else \default.
.macro STD_SWITCH reg, default, target0, targets:vararg
  jeq \reg, 0, \target0
  .equ STD_SWITCH_N, 1
  .irp target, \targets
    jeq \reg, STD_SWITCH_N, \target
    .equ STD_SWITCH_N, STD_SWITCH_N + 1
  .endr
  ja \default
.endm

# One-byte discriminator dispatch (0-based) with O(1) SIMD-0449 decode.
# Leaves r0=ix_data_len, r1=input, r2=ix_data, r3=account_table, r5=program_id.
# Clobbers r4 (discriminator byte).
.macro DISPATCH instruction1, instructions:vararg
  ldxdw r0, [r2 - 8]
  jeq r0, 0, dispatch_invalid_\@
  mov64 r5, r2
  add64 r5, r0
  mov64 r3, r5
  add64 r3, 39
  and64 r3, -8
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

# One-byte discriminator dispatch starting at \base (e.g. 1 for 1-based tags).
# Avoids wasting a compare on unused leading tags. Same register ABI as DISPATCH.
.macro DISPATCH_FROM base, instruction1, instructions:vararg
  ldxdw r0, [r2 - 8]
  jeq r0, 0, dispatch_from_invalid_\@
  mov64 r5, r2
  add64 r5, r0
  mov64 r3, r5
  add64 r3, 39
  and64 r3, -8
  ldxb r4, [r2 + 0]

  jeq r4, \base, \instruction1
  .equ DISPATCH_IX, \base + 1
  .irp instruction, \instructions
    jeq r4, DISPATCH_IX, \instruction
    .equ DISPATCH_IX, DISPATCH_IX + 1
  .endr

dispatch_from_invalid_\@:
  STD_FAIL STD_ERR_INVALID_INSTRUCTION_DATA
.endm

# Eight-byte discriminator dispatch (Anchor / Codama style) with O(1) SIMD-0449
# decode. Verifies ix_data_len >= 8, populates r0=ix_data_len, r3=account_table,
# and r5=program_id, and loads the u64 discriminator into r4. Each DISPATCH8_CASE
# uses r0 as scratch (so r3 and r5 survive) and reloads ix_data_len into r0
# before jumping to the selected handler.
.macro DISPATCH8_BEGIN
  ldxdw r0, [r2 - 8]
  jge r0, 8, dispatch8_len_ok_\@
  STD_FAIL STD_ERR_INVALID_INSTRUCTION_DATA
dispatch8_len_ok_\@:
  mov64 r5, r2
  add64 r5, r0
  mov64 r3, r5
  add64 r3, 39
  and64 r3, -8
  ldxdw r4, [r2 + 0]
.endm

.macro DISPATCH8_CASE disc, target
  lddw r0, \disc
  jne r4, r0, dispatch8_next_\@
  ldxdw r0, [r2 - 8]
  ja \target
dispatch8_next_\@:
.endm

.macro DISPATCH8_END
  STD_FAIL STD_ERR_INVALID_INSTRUCTION_DATA
.endm
