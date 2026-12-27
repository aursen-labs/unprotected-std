# The sbpf-asm-vault deposit path, on std.
#
# Build it as an sbpf project: put this at src/<name>/<name>.s and run
# `unprotected-std build` from the project root.

.use std.lib

.accounts DepositAccts
  owner
  vault
  system_program
.end

.globl entrypoint
entrypoint:
  DISPATCH ix_deposit

.proc ix_deposit, DepositAccts
  # DISPATCH leaves accts (r3) -> SIMD-0449 account table, r2 -> instruction data.
  # data = [0, lamports:u64] (9 bytes).
  require.num_accounts r1, DepositAccts.len, err.not_enough_account_keys
  require.ix_data_len r2, 9, err.invalid_instruction_data

  acct.load accts, owner=r6, vault=r7, system_program=r8

  require.signer owner, err.missing_required_signatures
  require.writable vault, err.invalid_argument
  require.system_program system_program, err.incorrect_program_id, r4

  ldxdw amount=r9, [r2 + 1]
  sys.transfer from: owner, to: vault, sysprog: system_program, lamports: amount

  mov64 r0, 0
  exit