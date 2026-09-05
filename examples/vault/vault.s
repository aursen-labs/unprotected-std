# The sbpf-asm-vault deposit path, on std. The original is 399 lines of
# hand-computed offsets; this walks the accounts instead.
#
# Build it as an sbpf project: put this at src/<name>/<name>.s and run
# `charybdis build` from the project root.
#
# NOTE: no trailing comments on macro invocations — sbpf's macro argument
# parser does not strip them, and `\tmp` ends up as `r0 # ...`.

.use std.input : std_acct_first, std_acct_next
.use std.error : STD_ERR_MISSING_REQUIRED_SIGNATURES, STD_ERR_INVALID_ARGUMENT
.use std.assert : std_require_signer, std_require_writable
.use std.dispatch : DISPATCH
.use std.cpi : std_sys_transfer

.globl entrypoint
entrypoint:
  DISPATCH ix_deposit

ix_deposit:
  # r6 -> owner, r7 -> vault, r8 -> system program
  std_acct_first r6, r1
  mov64 r7, r6
  std_acct_next r7, r0
  mov64 r8, r7
  std_acct_next r8, r0

  std_require_signer r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  std_require_writable r7, STD_ERR_INVALID_ARGUMENT

  # data[0] is the discriminator; the deposit amount starts at data[1]
  ldxdw r9, [r2 + 1]
  std_sys_transfer r6, r7, r8, r9

  mov64 r0, 0
  exit
