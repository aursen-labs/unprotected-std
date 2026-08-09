# std.assert — the checks that get skipped by hand and turn into audit
# findings. Every macro exits with \err on failure. All of them clobber r0.

.use std.input
.use std.error

.macro std_fail err
  lddw r0, \err
  exit
.endm

.macro std_require_signer acct, err
  ldxb r0, [\acct + ACCT_IS_SIGNER]
  jeq r0, 1, std_require_signer_ok_\@
  std_fail \err
std_require_signer_ok_\@:
.endm

.macro std_require_writable acct, err
  ldxb r0, [\acct + ACCT_IS_WRITABLE]
  jeq r0, 1, std_require_writable_ok_\@
  std_fail \err
std_require_writable_ok_\@:
.endm

.macro std_require_executable acct, err
  ldxb r0, [\acct + ACCT_IS_EXECUTABLE]
  jeq r0, 1, std_require_executable_ok_\@
  std_fail \err
std_require_executable_ok_\@:
.endm

# Exactly \len bytes of account data.
.macro std_require_data_len acct, len, err
  ldxdw r0, [\acct + ACCT_DATA_LEN]
  jeq r0, \len, std_require_data_len_ok_\@
  std_fail \err
std_require_data_len_ok_\@:
.endm

# \acct.owner == the 32 bytes at \expected. Four u64 compares beats a
# sol_memcmp_ syscall here: no CU for the call, no scratch slot for its result.
# Clobbers r0 and \tmp.
.macro std_require_owner acct, expected, err, tmp
  ldxdw r0, [\acct + ACCT_OWNER + 0]
  ldxdw \tmp, [\expected + 0]
  jne r0, \tmp, std_require_owner_fail_\@
  ldxdw r0, [\acct + ACCT_OWNER + 8]
  ldxdw \tmp, [\expected + 8]
  jne r0, \tmp, std_require_owner_fail_\@
  ldxdw r0, [\acct + ACCT_OWNER + 16]
  ldxdw \tmp, [\expected + 16]
  jne r0, \tmp, std_require_owner_fail_\@
  ldxdw r0, [\acct + ACCT_OWNER + 24]
  ldxdw \tmp, [\expected + 24]
  jeq r0, \tmp, std_require_owner_ok_\@
std_require_owner_fail_\@:
  std_fail \err
std_require_owner_ok_\@:
.endm
