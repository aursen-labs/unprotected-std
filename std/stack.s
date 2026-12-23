# std.stack — named slots in the program's own stack frame, allocated at
# assembly time below the region std reserves (see the map in std/lib.s).
#
#   STD_STACK_ALLOC AMOUNT, 8       # [r10 - AMOUNT] .. [r10 - AMOUNT + 7]
#   STD_STACK_ALLOC HASH, 32
#   stxdw [r10 - AMOUNT], r3
#   ldxdw r4, [r10 - HASH + 24]     # last word of HASH
#
# A slot's name is the distance from r10 to its first byte, the convention
# std's own regions use (STD_PDA_ADDR, ...). Sizes round up to 8, so every
# slot is u64-aligned — syscalls that write a struct (sol_get_rent_sysvar,
# ...) reject unaligned pointers. Pure .equ: zero bytes, zero CU.
#
# Handlers never run at the same time, so each can start from the base again
# and reuse the same bytes:
#
#   ix_init:
#     STD_STACK_RESET
#     STD_STACK_ALLOC INIT_RENT, 24
#   ix_close:
#     STD_STACK_RESET
#     STD_STACK_ALLOC CLOSE_HASH, 32   # same bytes as INIT_RENT
#
# Allocation follows source order, not control flow: a slot is live from its
# STD_STACK_ALLOC to the next STD_STACK_RESET in the file.
#
# Overflow is caught at assembly time via an integer divide-by-zero trap when
# STD_STACK_TOP exceeds the 4096-byte sBPF stack frame.

.equ STD_STACK_BASE, 1120
.equ STD_STACK_TOP, STD_STACK_BASE

# name <- a fresh \size-byte slot. \size is an assembly-time constant.
# Fails assembly if the allocation would exceed the 4096-byte stack frame.
# Kept to one operator per .equ for compatibility with sbpf < 0.3.4 (which
# lacked operator precedence and parentheses; sbpf >= 0.3.4 evaluates both).
.macro STD_STACK_ALLOC name, size
  .equ STD_STACK_SIZE, \size
  .equ STD_STACK_SIZE, STD_STACK_SIZE + 7
  .equ STD_STACK_SIZE, STD_STACK_SIZE / 8
  .equ STD_STACK_TOP, STD_STACK_TOP + STD_STACK_SIZE * 8
  .equ STD_STACK_CHK, 4096 / STD_STACK_TOP
  .equ STD_STACK_CHK, 1 / STD_STACK_CHK
  .equ \name, STD_STACK_TOP
.endm

# Free every slot: the next STD_STACK_ALLOC starts at STD_STACK_BASE again.
.macro STD_STACK_RESET
  .equ STD_STACK_TOP, STD_STACK_BASE
.endm
