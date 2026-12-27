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
# 32-bit partial products with folded carries + native mul64 for the low half).
# Uses mov32 zero-extension for low halves and preserves r3 so callers can keep
# denom across the multiply. \a and \b must live outside r0, r1, r2, r4, r5
# (r3 is preserved and allowed). Clobbers r0, r1, r2, r4, r5.
.macro STD_WIDENING_MUL_R1R2 a, b
  mov32 r4, \a
  mov32 r5, \b
  mov64 r2, r4
  mul64 r2, r5
  rsh64 r2, 32
  mov64 r1, \a
  rsh64 r1, 32
  mul64 r5, r1
  add64 r5, r2
  mov64 r0, \b
  rsh64 r0, 32
  mul64 r4, r0
  mul64 r1, r0
  mov32 r0, r5
  add64 r4, r0
  rsh64 r5, 32
  add64 r1, r5
  rsh64 r4, 32
  add64 r1, r4
  mov64 r2, \a
  mul64 r2, \b
.endm

# Full 64x64 -> 128-bit unsigned product: (\hi:\lo) = \a * \b.
# \a and \b must live outside r0, r1, r2, r4, r5 (r3 is preserved and allowed);
# \hi and \lo must be distinct registers in r0-r9 (and \hi != r2 if \lo is
# moved second). Clobbers r0, r1, r2, r4, r5.
.macro STD_WIDENING_MUL hi, lo, a, b
  STD_WIDENING_MUL_R1R2 \a, \b
  mov64 \hi, r1
  mov64 \lo, r2
.endm

# Internal helper: normalized 128-by-64 unsigned division (Knuth Algorithm D /
# Warren's divlu, adapted from solana-compiler-builtins/src/int/udivmod128.rs).
#
# Preconditions:
#   - (r1:r2) is the 128-bit dividend (r1 = hi, r2 = lo)
#   - r3 is the 64-bit divisor with r3 >= 2^32 and r1 < r3 (so q < 2^64)
#
# Postconditions:
#   - r0 = floor((r1:r2) / r3)
#   - r1 == 0 iff (r1:r2) % r3 == 0 (otherwise r1 != 0)
#   - Clobbers r0-r5. Uses zero stack.
.macro STD_DIV128_64_WIDE_R0R1
  # Fast path: if bit 63 of r3 is already set (signed < 0), s = 0 (normalized).
  jslt r3, 0, std_divw_norm_\@

  # Binary-search clz64(r3) over the upper 32 bits (r3 >= 2^32 and bit 63 == 0,
  # so 1 <= s <= 31). Shifts r3 left in-place into normalized v.
  # lddw + jge costs 2 CU (same 24B size as mov64 + rsh64 + jne = 3 CU).
  mov64 r4, 0
  lddw r0, 0x0001000000000000
  jge r3, r0, std_divw_clz16_\@
  add64 r4, 16
  lsh64 r3, 16
std_divw_clz16_\@:
  lddw r0, 0x0100000000000000
  jge r3, r0, std_divw_clz8_\@
  add64 r4, 8
  lsh64 r3, 8
std_divw_clz8_\@:
  lddw r0, 0x1000000000000000
  jge r3, r0, std_divw_clz4_\@
  add64 r4, 4
  lsh64 r3, 4
std_divw_clz4_\@:
  lddw r0, 0x4000000000000000
  jge r3, r0, std_divw_clz2_\@
  add64 r4, 2
  lsh64 r3, 2
std_divw_clz2_\@:
  jslt r3, 0, std_divw_clz1_\@
  add64 r4, 1
  lsh64 r3, 1
std_divw_clz1_\@:

  # Normalize (r1:r2) left by s = r4 (1 <= s <= 31, so 64 - s in 33..=63).
  lsh64 r1, r4
  mov64 r0, 64
  sub64 r0, r4
  mov64 r5, r2
  rsh64 r5, r0
  or64 r1, r5
  lsh64 r2, r4

std_divw_norm_\@:
  # r3 = v (top bit set), r1 = un32 (< v), r2 = un10 = (un1 << 32) | un0.
  # Digit 1: q1 = floor((un32 * 2^32 + un1) / v), r1 = un21 = remainder (< v).
  # Uses un21 = ((rhat << 32) | un1) - q1 * vn0 (mod 2^64), freeing r1 early.
  # No explicit q >= 2^32 guard is needed: u < v forces q <= 2^32 + 1, so
  # q * vn0 <= (2^32 + 1)(2^32 - 1) < 2^64 never wraps, and when q >= 2^32,
  # rhat + (q - 2^32) * vn1 < vn0 < 2^32 guarantees q * vn0 > (rhat << 32) | un
  # and forces a decrement.
  mov64 r0, r3
  rsh64 r0, 32
  mov64 r4, r1
  div64 r4, r0
  mov64 r5, r1
  mod64 r5, r0
std_divw_q1_chk_\@:
  mov64 r1, r5
  lsh64 r1, 32
  mov64 r0, r2
  rsh64 r0, 32
  or64 r1, r0
  mov32 r0, r3
  mul64 r0, r4
  jle r0, r1, std_divw_q1_done_\@
  sub64 r4, 1
  mov64 r0, r3
  rsh64 r0, 32
  add64 r5, r0
  lddw r1, 0x100000000
  jlt r5, r1, std_divw_q1_chk_\@
  mov64 r1, r5
  lsh64 r1, 32
  mov64 r0, r2
  rsh64 r0, 32
  or64 r1, r0
  mov32 r0, r3
  mul64 r0, r4
std_divw_q1_done_\@:
  sub64 r1, r0

  # Pack (q1 << 32) | un0 into r2 so Digit 2 uses the same r0-r5 register budget.
  mov32 r2, r2
  lsh64 r4, 32
  or64 r2, r4

  # Digit 2: q0 = floor((un21 * 2^32 + un0) / v), r1 == 0 iff remainder == 0.
  mov64 r0, r3
  rsh64 r0, 32
  mov64 r4, r1
  div64 r4, r0
  mov64 r5, r1
  mod64 r5, r0
std_divw_q0_chk_\@:
  mov64 r1, r5
  lsh64 r1, 32
  mov32 r0, r2
  or64 r1, r0
  mov32 r0, r3
  mul64 r0, r4
  jle r0, r1, std_divw_q0_sub_\@
  sub64 r4, 1
  mov64 r0, r3
  rsh64 r0, 32
  add64 r5, r0
  lddw r1, 0x100000000
  jlt r5, r1, std_divw_q0_chk_\@
  # rhat >= 2^32 and q0 < 2^32 => r_norm >= 2^64 - (2^32 - 1)^2 > 0.
  mov64 r1, 1
  ja std_divw_q0_done_\@
std_divw_q0_sub_\@:
  sub64 r1, r0
std_divw_q0_done_\@:
  mov32 r0, r2
  xor64 r0, r2
  or64 r0, r4
.endm

# Exact 128-bit floor((a * b) / denom) -> \dst, exiting \err if denom == 0 or
# quotient >= 2^64. Four paths handle every input without a bit-by-bit loop:
#   1. a, b < 2^32   -> single mul64 + div64 (~11 CU)
#   2. a * b < 2^64  -> single div64 (~33 CU)
#   3. denom < 2^32  -> 2-step radix-2^32 div64 (~46 CU; covers bps / 1e6 / 1e9)
#   4. denom >= 2^32 -> normalized radix-2^32 Knuth division (~68-140 CU)
#
# Inline footprint is ~1.17 KiB (1,200 B) per call site; if invoked at many sites, wrap in
# a local subroutine to share the code.
#
# Registers: \a, \b, \denom must live outside r0-r5 (e.g. r6-r9). Clobbers
# r0-r5 (and writes the result to \dst, which may be r0 or any register in r0-r9).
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
  # quotient >= 2^64 iff hi >= denom (r3 preserved by STD_WIDENING_MUL_R1R2)
  jlt r1, r3, std_mul_div_no_ovf_\@
  STD_FAIL \err
std_mul_div_no_ovf_\@:
  jne r1, 0, std_mul_div_hi_nz_\@
  mov64 r0, r2
  div64 r0, r3
  ja std_mul_div_done_\@
std_mul_div_hi_nz_\@:
  lddw r4, 0x100000000
  jge r3, r4, std_mul_div_wide_\@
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
  STD_DIV128_64_WIDE_R0R1
std_mul_div_done_\@:
  mov64 \dst, r0
.endm

# Exact 128-bit ceil((a * b) / denom) -> \dst, exiting \err if denom == 0 or
# ceiling quotient >= 2^64. Shares the same four paths as STD_MUL_DIV
# (~14 / ~36 / ~51 / ~69-143 CU; ~1.28 KiB (1,312 B) inline footprint per call site).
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
  mov64 r0, \a
  mul64 r0, \b
  jeq r0, 0, std_mul_div_ceil_done_\@
  sub64 r0, 1
  div64 r0, r3
  add64 r0, 1
  ja std_mul_div_ceil_done_\@
std_mul_div_ceil_full_\@:
  STD_WIDENING_MUL_R1R2 \a, \b
  jlt r1, r3, std_mul_div_ceil_no_ovf_\@
  STD_FAIL \err
std_mul_div_ceil_no_ovf_\@:
  jne r1, 0, std_mul_div_ceil_hi_nz_\@
  mov64 r0, r2
  jeq r0, 0, std_mul_div_ceil_done_\@
  sub64 r0, 1
  div64 r0, r3
  add64 r0, 1
  ja std_mul_div_ceil_done_\@
std_mul_div_ceil_hi_nz_\@:
  lddw r4, 0x100000000
  jge r3, r4, std_mul_div_ceil_wide_\@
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
  STD_DIV128_64_WIDE_R0R1
std_mul_div_ceil_round_\@:
  jeq r1, 0, std_mul_div_ceil_done_\@
  add64 r0, 1
  jne r0, 0, std_mul_div_ceil_done_\@
  STD_FAIL \err
std_mul_div_ceil_done_\@:
  mov64 \dst, r0
.endm
