# std.math — checked unsigned 64-bit arithmetic and exact 128-bit mul_div.
#
# Uses standard mul64 / div64 / mod64 (portable across SBPF v0, v1, v3, v4).
# Every checked macro exits with \err on overflow or divide-by-zero (pass
# STD_ERR_ARITHMETIC_OVERFLOW from std.error, or your own custom error).

.use std.assert : STD_FAIL

# Unsigned checked add: \dst += \rhs, exiting \err on wraparound.
# Safe even when \dst and \rhs are the same register, or \rhs is a non-negative
# immediate < 2^31. Neither \dst nor \rhs may be r0. Clobbers r0.
.macro STD_CHECKED_ADD dst, rhs, err
  mov64 r0, \rhs
  add64 \dst, r0
  jge \dst, r0, std_checked_add_ok_\@
  STD_FAIL \err
std_checked_add_ok_\@:
.endm

# Unsigned checked sub: \dst -= \rhs, exiting \err on underflow.
# \rhs may be any register (including \dst) or non-negative immediate < 2^31.
# Clobbers r0 only on failure.
.macro STD_CHECKED_SUB dst, rhs, err
  jge \dst, \rhs, std_checked_sub_ok_\@
  STD_FAIL \err
std_checked_sub_ok_\@:
  sub64 \dst, \rhs
.endm

# Unsigned checked mul: \dst *= \rhs, exiting \err if the 128-bit product
# exceeds u64::MAX. Safe even when \dst and \rhs are the same register
# (squaring). \tmp must be distinct from \dst, \rhs, and r0. Clobbers r0 and
# \tmp.
.macro STD_CHECKED_MUL dst, rhs, err, tmp
  mov64 \tmp, \dst
  jne \dst, \rhs, std_checked_mul_diff_\@
  mul64 \dst, \tmp
  jeq \tmp, 0, std_checked_mul_ok_\@
  mov64 r0, \dst
  div64 r0, \tmp
  jeq r0, \tmp, std_checked_mul_ok_\@
  STD_FAIL \err
std_checked_mul_diff_\@:
  mul64 \dst, \rhs
  jeq \rhs, 0, std_checked_mul_ok_\@
  mov64 r0, \dst
  div64 r0, \rhs
  jeq r0, \tmp, std_checked_mul_ok_\@
  STD_FAIL \err
std_checked_mul_ok_\@:
.endm

# Unsigned checked div: \dst /= \rhs, exiting \err if \rhs == 0.
# \rhs must be a register (for a nonzero constant, use div64 directly).
.macro STD_CHECKED_DIV dst, rhs, err
  jne \rhs, 0, std_checked_div_ok_\@
  STD_FAIL \err
std_checked_div_ok_\@:
  div64 \dst, \rhs
.endm

# Unsigned checked rem: \dst %= \rhs, exiting \err if \rhs == 0.
.macro STD_CHECKED_REM dst, rhs, err
  jne \rhs, 0, std_checked_rem_ok_\@
  STD_FAIL \err
std_checked_rem_ok_\@:
  mod64 \dst, \rhs
.endm

# Unsigned minimum: \dst = min(\dst, \rhs).
.macro STD_MIN dst, rhs
  jle \dst, \rhs, std_min_done_\@
  mov64 \dst, \rhs
std_min_done_\@:
.endm

# Unsigned maximum: \dst = max(\dst, \rhs).
.macro STD_MAX dst, rhs
  jge \dst, \rhs, std_max_done_\@
  mov64 \dst, \rhs
std_max_done_\@:
.endm

# Overflow-safe ceiling division: \dst = ceil(\dst / \rhs), exiting \err if
# \rhs == 0. Never overflows even when \dst == u64::MAX: for a > 0,
# ceil(a / b) == ((a - 1) / b) + 1.
.macro STD_CEIL_DIV dst, rhs, err
  jne \rhs, 0, std_ceil_div_nz_\@
  STD_FAIL \err
std_ceil_div_nz_\@:
  jeq \dst, 0, std_ceil_div_done_\@
  sub64 \dst, 1
  div64 \dst, \rhs
  add64 \dst, 1
std_ceil_div_done_\@:
.endm

# Internal helper: (r1:r2) = \a * \b (full 128-bit unsigned product via four
# 32-bit partial products). Uses mov32 zero-extension for low halves.
# \a and \b must live outside r0-r5. Clobbers r0-r5.
.macro STD_WIDENING_MUL_R1R2 a, b
  mov32 r0, \a
  mov32 r1, \b
  mov64 r2, r0
  mul64 r2, r1
  mov64 r3, \b
  rsh64 r3, 32
  mov64 r4, r0
  mul64 r4, r3
  mov64 r0, \a
  rsh64 r0, 32
  mov64 r5, r0
  mul64 r5, r1
  mov64 r1, r0
  mul64 r1, r3

  mov64 r0, r2
  rsh64 r0, 32
  mov32 r3, r4
  add64 r0, r3
  mov32 r3, r5
  add64 r0, r3

  mov32 r2, r2
  mov64 r3, r0
  lsh64 r3, 32
  or64 r2, r3

  rsh64 r4, 32
  add64 r1, r4
  rsh64 r5, 32
  add64 r1, r5
  rsh64 r0, 32
  add64 r1, r0
.endm

# Full 64x64 -> 128-bit unsigned product: (\hi:\lo) = \a * \b.
# \a and \b must live outside r0-r5; \hi and \lo must be distinct registers
# (and \hi != r2 if \lo is moved second). Clobbers r0-r5.
.macro STD_WIDENING_MUL hi, lo, a, b
  STD_WIDENING_MUL_R1R2 \a, \b
  mov64 \hi, r1
  mov64 \lo, r2
.endm

# Exact 128-bit floor((a * b) / denom) -> \dst, exiting \err if denom == 0 or
# quotient >= 2^64. Three fast paths avoid the 64-step loop in common cases:
#   1. a, b < 2^32   -> single mul64 + div64 (~11 CU)
#   2. a * b < 2^64  -> single div64 (~31 CU)
#   3. denom < 2^32  -> 2-step radix-2^32 div64 (~45 CU; covers bps / 1e6 / 1e9)
#   4. general 128/64 restoring binary division (~860 CU)
#
# Registers: \a, \b, \denom must live outside r0-r5 (e.g. r6-r9). Clobbers
# r0-r5 (and writes the result to \dst, which may be r0 or any register).
.macro STD_MUL_DIV dst, a, b, denom, err
  mov64 r3, \denom
  jne r3, 0, std_mul_div_nz_\@
  STD_FAIL \err
std_mul_div_nz_\@:
  mov64 r0, \a
  or64 r0, \b
  rsh64 r0, 32
  jne r0, 0, std_mul_div_full_\@
  mov64 r0, \a
  mul64 r0, \b
  div64 r0, r3
  ja std_mul_div_done_\@
std_mul_div_full_\@:
  STD_WIDENING_MUL_R1R2 \a, \b
  mov64 r3, \denom
  # quotient >= 2^64 iff hi >= denom
  jlt r1, r3, std_mul_div_no_ovf_\@
  STD_FAIL \err
std_mul_div_no_ovf_\@:
  jne r1, 0, std_mul_div_hi_nz_\@
  mov64 r0, r2
  div64 r0, r3
  ja std_mul_div_done_\@
std_mul_div_hi_nz_\@:
  mov64 r4, r3
  rsh64 r4, 32
  jne r4, 0, std_mul_div_wide_\@
  # Radix-2^32 division when denom < 2^32 (and hi < denom < 2^32)
  lsh64 r1, 32
  mov64 r4, r2
  rsh64 r4, 32
  or64 r1, r4
  mov64 r0, r1
  div64 r0, r3
  mod64 r1, r3
  lsh64 r1, 32
  mov32 r2, r2
  or64 r1, r2
  div64 r1, r3
  lsh64 r0, 32
  or64 r0, r1
  ja std_mul_div_done_\@
std_mul_div_wide_\@:
  mov64 r0, 0
  mov64 r4, 64
std_mul_div_loop_\@:
  mov64 r5, r1
  rsh64 r5, 63
  lsh64 r1, 1
  jsge r2, 0, std_mul_div_nocarry_\@
  or64 r1, 1
std_mul_div_nocarry_\@:
  lsh64 r2, 1
  lsh64 r0, 1
  jne r5, 0, std_mul_div_sub_\@
  jlt r1, r3, std_mul_div_next_\@
std_mul_div_sub_\@:
  sub64 r1, r3
  or64 r0, 1
std_mul_div_next_\@:
  sub64 r4, 1
  jne r4, 0, std_mul_div_loop_\@
std_mul_div_done_\@:
  mov64 \dst, r0
.endm

# Exact 128-bit ceil((a * b) / denom) -> \dst, exiting \err if denom == 0 or
# ceiling quotient >= 2^64. Shares the same three fast paths as STD_MUL_DIV.
#
# Registers: \a, \b, \denom must live outside r0-r5 (e.g. r6-r9). Clobbers
# r0-r5.
.macro STD_MUL_DIV_CEIL dst, a, b, denom, err
  mov64 r3, \denom
  jne r3, 0, std_mul_div_ceil_nz_\@
  STD_FAIL \err
std_mul_div_ceil_nz_\@:
  mov64 r0, \a
  or64 r0, \b
  rsh64 r0, 32
  jne r0, 0, std_mul_div_ceil_full_\@
  mov64 r2, \a
  mul64 r2, \b
  mov64 r0, r2
  div64 r0, r3
  mov64 r1, r2
  mod64 r1, r3
  ja std_mul_div_ceil_round_\@
std_mul_div_ceil_full_\@:
  STD_WIDENING_MUL_R1R2 \a, \b
  mov64 r3, \denom
  jlt r1, r3, std_mul_div_ceil_no_ovf_\@
  STD_FAIL \err
std_mul_div_ceil_no_ovf_\@:
  jne r1, 0, std_mul_div_ceil_hi_nz_\@
  mov64 r0, r2
  div64 r0, r3
  mov64 r1, r2
  mod64 r1, r3
  ja std_mul_div_ceil_round_\@
std_mul_div_ceil_hi_nz_\@:
  mov64 r4, r3
  rsh64 r4, 32
  jne r4, 0, std_mul_div_ceil_wide_\@
  lsh64 r1, 32
  mov64 r4, r2
  rsh64 r4, 32
  or64 r1, r4
  mov64 r0, r1
  div64 r0, r3
  mod64 r1, r3
  lsh64 r1, 32
  mov32 r2, r2
  or64 r1, r2
  mov64 r4, r1
  div64 r4, r3
  mod64 r1, r3
  lsh64 r0, 32
  or64 r0, r4
  ja std_mul_div_ceil_round_\@
std_mul_div_ceil_wide_\@:
  mov64 r0, 0
  mov64 r4, 64
std_mul_div_ceil_loop_\@:
  mov64 r5, r1
  rsh64 r5, 63
  lsh64 r1, 1
  jsge r2, 0, std_mul_div_ceil_nocarry_\@
  or64 r1, 1
std_mul_div_ceil_nocarry_\@:
  lsh64 r2, 1
  lsh64 r0, 1
  jne r5, 0, std_mul_div_ceil_sub_\@
  jlt r1, r3, std_mul_div_ceil_next_\@
std_mul_div_ceil_sub_\@:
  sub64 r1, r3
  or64 r0, 1
std_mul_div_ceil_next_\@:
  sub64 r4, 1
  jne r4, 0, std_mul_div_ceil_loop_\@
std_mul_div_ceil_round_\@:
  jeq r1, 0, std_mul_div_ceil_done_\@
  add64 r0, 1
  jne r0, 0, std_mul_div_ceil_done_\@
  STD_FAIL \err
std_mul_div_ceil_done_\@:
  mov64 \dst, r0
.endm
