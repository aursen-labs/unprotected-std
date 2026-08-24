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

# The 32 bytes at [\base + \disp] == the four little-endian u64 immediates?
# Exit \err if not. Compared through a register — jump immediates sign-extend
# an i32, and pubkey quads use the full 64 bits. \t0 is any register but r0
# (r0 holds the loaded word; aliasing them makes every compare pass).
# Clobbers r0 and \t0.
.macro std_require_mem32 base, disp, k0, k1, k2, k3, err, t0
  ldxdw r0, [\base + \disp + 0]
  lddw \t0, \k0
  jne r0, \t0, std_require_mem32_no_\@
  ldxdw r0, [\base + \disp + 8]
  lddw \t0, \k1
  jne r0, \t0, std_require_mem32_no_\@
  ldxdw r0, [\base + \disp + 16]
  lddw \t0, \k2
  jne r0, \t0, std_require_mem32_no_\@
  ldxdw r0, [\base + \disp + 24]
  lddw \t0, \k3
  jeq r0, \t0, std_require_mem32_ok_\@
std_require_mem32_no_\@:
  std_fail \err
std_require_mem32_ok_\@:
.endm

# \acct's key == the four immediates. Clobbers r0 and \t0.
.macro std_require_key acct, k0, k1, k2, k3, err, t0
  std_require_mem32 \acct, ACCT_KEY, \k0, \k1, \k2, \k3, \err, \t0
.endm

# \acct's owner == the four immediates. Clobbers r0 and \t0.
.macro std_require_owner_key acct, k0, k1, k2, k3, err, t0
  std_require_mem32 \acct, ACCT_OWNER, \k0, \k1, \k2, \k3, \err, \t0
.endm

# The 32 bytes at [\base + \disp] == the 32 bytes at register \expected?
# Exit \err if not. Four u64 compares beats a sol_memcmp_ syscall here: no CU
# for the call, no scratch slot for its result. \tmp is any register but r0.
# Clobbers r0 and \tmp.
.macro std_require_mem_eq32 base, disp, expected, err, tmp
  ldxdw r0, [\base + \disp + 0]
  ldxdw \tmp, [\expected + 0]
  jne r0, \tmp, std_require_mem_eq32_no_\@
  ldxdw r0, [\base + \disp + 8]
  ldxdw \tmp, [\expected + 8]
  jne r0, \tmp, std_require_mem_eq32_no_\@
  ldxdw r0, [\base + \disp + 16]
  ldxdw \tmp, [\expected + 16]
  jne r0, \tmp, std_require_mem_eq32_no_\@
  ldxdw r0, [\base + \disp + 24]
  ldxdw \tmp, [\expected + 24]
  jeq r0, \tmp, std_require_mem_eq32_ok_\@
std_require_mem_eq32_no_\@:
  std_fail \err
std_require_mem_eq32_ok_\@:
.endm

# \acct.owner == the 32 bytes at \expected. Clobbers r0 and \tmp.
.macro std_require_owner acct, expected, err, tmp
  std_require_mem_eq32 \acct, ACCT_OWNER, \expected, \err, \tmp
.endm
