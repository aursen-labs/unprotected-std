# The sbpf-asm-vault deposit path, on std. The original is 399 lines of
# hand-computed offsets; this walks the accounts instead.
#
# Build it as an sbpf project: put this at src/<name>/<name>.s and run
# `charybdis build` from the project root.
#
# NOTE: no trailing comments on macro invocations — sbpf's macro argument
# parser does not strip them, and `\tmp` ends up as `r0 # ...`.

.use std.input : STD_ACCT_FIRST, STD_ACCT_NEXT
.use std.error : STD_ERR_MISSING_REQUIRED_SIGNATURES, STD_ERR_INVALID_ARGUMENT
.use std.assert : STD_REQUIRE_SIGNER, STD_REQUIRE_WRITABLE
.use std.dispatch : DISPATCH
.use std.cpi : STD_SYS_TRANSFER

.globl entrypoint
entrypoint:
  DISPATCH ix_deposit

ix_deposit:
  # r6 -> owner, r7 -> vault, r8 -> system program
  STD_ACCT_FIRST r6, r1
  mov64 r7, r6
  STD_ACCT_NEXT r7, r0
  mov64 r8, r7
  STD_ACCT_NEXT r8, r0

  STD_REQUIRE_SIGNER r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  STD_REQUIRE_WRITABLE r7, STD_ERR_INVALID_ARGUMENT

  # data[0] is the discriminator; the deposit amount starts at data[1]
  ldxdw r9, [r2 + 1]
  STD_SYS_TRANSFER r6, r7, r8, r9

  mov64 r0, 0
  exit
