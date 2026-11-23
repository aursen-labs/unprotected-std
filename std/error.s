# std.error — ProgramError codes, as the runtime decodes them from r0 at exit.
#
# Mirrors solana-program-error: a builtin error is its ordinal shifted left by
# BUILTIN_BIT_SHIFT (32), so the values below are `n << 32` written out — the
# expression evaluator has no `<<` yet.
#
# A custom error is its own u32 value in the low half, with one exception:
# custom 0 would be indistinguishable from success, so the runtime maps it to
# STD_ERR_CUSTOM_ZERO. Use `STD_FAIL 42` for custom error 42, and
# `STD_FAIL STD_ERR_CUSTOM_ZERO` for custom error 0.

.equ STD_ERR_CUSTOM_ZERO,                    0x100000000
.equ STD_ERR_INVALID_ARGUMENT,               0x200000000
.equ STD_ERR_INVALID_INSTRUCTION_DATA,       0x300000000
.equ STD_ERR_INVALID_ACCOUNT_DATA,           0x400000000
.equ STD_ERR_ACCOUNT_DATA_TOO_SMALL,         0x500000000
.equ STD_ERR_INSUFFICIENT_FUNDS,             0x600000000
.equ STD_ERR_INCORRECT_PROGRAM_ID,           0x700000000
.equ STD_ERR_MISSING_REQUIRED_SIGNATURES,    0x800000000
.equ STD_ERR_ACCOUNT_ALREADY_INITIALIZED,    0x900000000
.equ STD_ERR_UNINITIALIZED_ACCOUNT,          0xa00000000
.equ STD_ERR_NOT_ENOUGH_ACCOUNT_KEYS,        0xb00000000
.equ STD_ERR_ACCOUNT_BORROW_FAILED,          0xc00000000
.equ STD_ERR_MAX_SEED_LENGTH_EXCEEDED,       0xd00000000
.equ STD_ERR_INVALID_SEEDS,                  0xe00000000
.equ STD_ERR_BORSH_IO_ERROR,                 0xf00000000
.equ STD_ERR_ACCOUNT_NOT_RENT_EXEMPT,        0x1000000000
.equ STD_ERR_UNSUPPORTED_SYSVAR,             0x1100000000
.equ STD_ERR_ILLEGAL_OWNER,                  0x1200000000
.equ STD_ERR_MAX_ACCOUNTS_DATA_ALLOCATIONS_EXCEEDED, 0x1300000000
.equ STD_ERR_INVALID_ACCOUNT_DATA_REALLOC,   0x1400000000
.equ STD_ERR_MAX_INSTRUCTION_TRACE_LENGTH_EXCEEDED,  0x1500000000
.equ STD_ERR_BUILTIN_PROGRAMS_MUST_CONSUME_COMPUTE_UNITS, 0x1600000000
.equ STD_ERR_INVALID_ACCOUNT_OWNER,          0x1700000000
.equ STD_ERR_ARITHMETIC_OVERFLOW,            0x1800000000
.equ STD_ERR_IMMUTABLE,                      0x1900000000
.equ STD_ERR_INCORRECT_AUTHORITY,            0x1a00000000
