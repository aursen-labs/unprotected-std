# std.mem — inline 32-byte pubkey/hash ops (no syscall overhead) and wrappers
# for the Solana memory syscalls (sol_memcpy_, sol_memmove_, sol_memset_,
# sol_memcmp_).

.use std.stack : STD_STACK_ALLOC

# Copy 32 bytes from [\src + \soff] to [\dst + \doff]. 8 instructions, zero
# syscall CU. \tmp must not alias \src or \dst. Clobbers \tmp.
.macro STD_MEMCPY32 dst, doff, src, soff, tmp
  ldxdw \tmp, [\src + \soff + 0]
  stxdw [\dst + \doff + 0], \tmp
  ldxdw \tmp, [\src + \soff + 8]
  stxdw [\dst + \doff + 8], \tmp
  ldxdw \tmp, [\src + \soff + 16]
  stxdw [\dst + \doff + 16], \tmp
  ldxdw \tmp, [\src + \soff + 24]
  stxdw [\dst + \doff + 24], \tmp
.endm

# Zero 32 bytes at [\dst + \doff]. 4 instructions, zero syscall CU.
.macro STD_MEMZERO32 dst, doff
  stdw [\dst + \doff + 0], 0
  stdw [\dst + \doff + 8], 0
  stdw [\dst + \doff + 16], 0
  stdw [\dst + \doff + 24], 0
.endm

# dst_flag <- 0 if all 32 bytes at [\base + \disp] are zero, nonzero
# otherwise. \dst_flag and \tmp must be distinct registers and neither may
# alias \base. Clobbers \dst_flag and \tmp.
.macro STD_IS_ZERO32 dst_flag, base, disp, tmp
  ldxdw \dst_flag, [\base + \disp + 0]
  ldxdw \tmp, [\base + \disp + 8]
  or64 \dst_flag, \tmp
  ldxdw \tmp, [\base + \disp + 16]
  or64 \dst_flag, \tmp
  ldxdw \tmp, [\base + \disp + 24]
  or64 \dst_flag, \tmp
.endm

# sol_memcpy_(dst, src, len). Pass arguments outside r1-r3 (or already in
# r1, r2, r3). Clobbers r0-r5.
.macro STD_MEMCPY dst, src, len
  mov64 r1, \dst
  mov64 r2, \src
  mov64 r3, \len
  call sol_memcpy_
.endm

# sol_memmove_(dst, src, len). Safe for overlapping regions. Clobbers r0-r5.
.macro STD_MEMMOVE dst, src, len
  mov64 r1, \dst
  mov64 r2, \src
  mov64 r3, \len
  call sol_memmove_
.endm

# sol_memset_(dst, val, len). \val is a byte (0..255) in a register or
# immediate. Clobbers r0-r5.
.macro STD_MEMSET dst, val, len
  mov64 r1, \dst
  mov64 r2, \val
  mov64 r3, \len
  call sol_memset_
.endm

# out_reg <- i32 (sign-extended? loaded as u32: 0 means equal, nonzero means
# unequal; signed difference in low 32 bits) from sol_memcmp_(s1, s2, len, &res).
# Allocates an 8-byte scratch slot on std.stack. Pass s1, s2, len outside r1-r4
# (or in r1, r2, r3). Clobbers r0-r5.
.macro STD_MEMCMP out_reg, s1, s2, len
  STD_STACK_ALLOC STD_MEMCMP_SLOT, 8
  mov64 r1, \s1
  mov64 r2, \s2
  mov64 r3, \len
  mov64 r4, r10
  sub64 r4, STD_MEMCMP_SLOT
  call sol_memcmp_
  ldxw \out_reg, [r10 - STD_MEMCMP_SLOT]
.endm
