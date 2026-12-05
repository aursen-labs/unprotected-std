# The sbpf-asm-vault deposit path, on std.
#
# Build it as an sbpf project: put this at src/<name>/<name>.s and run
# `charybdis build` from the project root.
#
# NOTE: no trailing comments on macro invocations — sbpf's macro argument
# parser does not strip them, and `\tmp` ends up as `r0 # ...`.

.use std.input : STD_ACCTS_LOAD
.use std.error : STD_ERR_MISSING_REQUIRED_SIGNATURES, STD_ERR_INVALID_ARGUMENT
.use std.assert : STD_REQUIRE_SIGNER, STD_REQUIRE_WRITABLE
.use std.dispatch : DISPATCH
.use std.cpi : STD_SYS_TRANSFER

.globl entrypoint
entrypoint:
  DISPATCH ix_deposit

ix_deposit:
  # DISPATCH leaves r3 -> SIMD-0449 account table, r2 -> instruction data.
  # r6 -> owner, r7 -> vault, r8 -> system program
  STD_ACCTS_LOAD r3, r6, r7, r8

  STD_REQUIRE_SIGNER r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  STD_REQUIRE_WRITABLE r7, STD_ERR_INVALID_ARGUMENT

  # data[0] is the discriminator; the deposit amount starts at data[1]
  ldxdw r9, [r2 + 1]
  STD_SYS_TRANSFER r6, r7, r8, r9

  mov64 r0, 0
  exit
