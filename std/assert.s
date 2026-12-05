# std.assert — the checks that get skipped by hand and turn into audit
# findings. Every macro exits with \err on failure. All of them clobber r0.

.use std.input
.use std.error

.macro STD_FAIL err
  lddw r0, \err
  exit
.endm

.macro STD_REQUIRE_SIGNER acct, err
  ldxb r0, [\acct + ACCT_IS_SIGNER]
  jeq r0, 1, std_require_signer_ok_\@
  STD_FAIL \err
std_require_signer_ok_\@:
.endm

.macro STD_REQUIRE_WRITABLE acct, err
  ldxb r0, [\acct + ACCT_IS_WRITABLE]
  jeq r0, 1, std_require_writable_ok_\@
  STD_FAIL \err
std_require_writable_ok_\@:
.endm

.macro STD_REQUIRE_EXECUTABLE acct, err
  ldxb r0, [\acct + ACCT_IS_EXECUTABLE]
  jeq r0, 1, std_require_executable_ok_\@
  STD_FAIL \err
std_require_executable_ok_\@:
.endm

# Exactly \len bytes of account data.
.macro STD_REQUIRE_DATA_LEN acct, len, err
  ldxdw r0, [\acct + ACCT_DATA_LEN]
  jeq r0, \len, std_require_data_len_ok_\@
  STD_FAIL \err
std_require_data_len_ok_\@:
.endm

# The 32 bytes at [\base + \disp] == the four little-endian u64 immediates?
# Exit \err if not. Compared through a register — jump immediates sign-extend
# an i32, and pubkey quads use the full 64 bits. \t0 is any register but r0
# (r0 holds the loaded word; aliasing them makes every compare pass).
# Clobbers r0 and \t0.
.macro STD_REQUIRE_MEM32 base, disp, k0, k1, k2, k3, err, t0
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
  STD_FAIL \err
std_require_mem32_ok_\@:
.endm

# \acct's key == the four immediates. Clobbers r0 and \t0.
.macro STD_REQUIRE_KEY acct, k0, k1, k2, k3, err, t0
  STD_REQUIRE_MEM32 \acct, ACCT_KEY, \k0, \k1, \k2, \k3, \err, \t0
.endm

# \acct's owner == the four immediates. Clobbers r0 and \t0.
.macro STD_REQUIRE_OWNER_KEY acct, k0, k1, k2, k3, err, t0
  STD_REQUIRE_MEM32 \acct, ACCT_OWNER, \k0, \k1, \k2, \k3, \err, \t0
.endm

# The 32 bytes at [\base + \disp] == the 32 bytes at register \expected?
# Exit \err if not. Four u64 compares beats a sol_memcmp_ syscall here: no CU
# for the call, no scratch slot for its result. \tmp is any register but r0.
# Clobbers r0 and \tmp.
.macro STD_REQUIRE_MEM_EQ32 base, disp, expected, err, tmp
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
  STD_FAIL \err
std_require_mem_eq32_ok_\@:
.endm

# \acct.owner == the 32 bytes at \expected. Clobbers r0 and \tmp.
.macro STD_REQUIRE_OWNER acct, expected, err, tmp
  STD_REQUIRE_MEM_EQ32 \acct, ACCT_OWNER, \expected, \err, \tmp
.endm

# Non-failing owner check (Pinocchio v0.12 AccountView::owned_by pattern):
# compares \acct.owner in place without copying or holding a reference across
# assign/close. Sets \dst = 1 if equal, 0 otherwise.
# \dst and \tmp must be distinct registers and neither may alias \acct or
# \expected. Clobbers \dst and \tmp.
.macro STD_IS_OWNED_BY dst, acct, expected, tmp
  ldxdw \dst, [\acct + ACCT_OWNER + 0]
  ldxdw \tmp, [\expected + 0]
  jne \dst, \tmp, std_is_owned_by_no_\@
  ldxdw \dst, [\acct + ACCT_OWNER + 8]
  ldxdw \tmp, [\expected + 8]
  jne \dst, \tmp, std_is_owned_by_no_\@
  ldxdw \dst, [\acct + ACCT_OWNER + 16]
  ldxdw \tmp, [\expected + 16]
  jne \dst, \tmp, std_is_owned_by_no_\@
  ldxdw \dst, [\acct + ACCT_OWNER + 24]
  ldxdw \tmp, [\expected + 24]
  jne \dst, \tmp, std_is_owned_by_no_\@
  mov64 \dst, 1
  ja std_is_owned_by_done_\@
std_is_owned_by_no_\@:
  mov64 \dst, 0
std_is_owned_by_done_\@:
.endm

# At least \min accounts in the input buffer. Guard before walking with
# STD_ACCT_NEXT so a short account list cannot read into instruction data.
# Clobbers r0.
.macro STD_REQUIRE_NUM_ACCOUNTS input, min, err
  ldxdw r0, [\input + INPUT_NUM_ACCOUNTS]
  jge r0, \min, std_require_num_accounts_ok_\@
  STD_FAIL \err
std_require_num_accounts_ok_\@:
.endm

# Account record is real (0xff), not an 8-byte duplicate marker. Dereferencing
# fields on a duplicate reads into the following account. Clobbers r0.
.macro STD_REQUIRE_NOT_DUP acct, err
  ldxb r0, [\acct + ACCT_DUP]
  jeq r0, ACCT_NOT_DUP, std_require_not_dup_ok_\@
  STD_FAIL \err
std_require_not_dup_ok_\@:
.endm

# At least \min bytes of account data. Clobbers r0.
.macro STD_REQUIRE_DATA_LEN_MIN acct, min, err
  ldxdw r0, [\acct + ACCT_DATA_LEN]
  jge r0, \min, std_require_data_len_min_ok_\@
  STD_FAIL \err
std_require_data_len_min_ok_\@:
.endm

# Exactly \len bytes of instruction data (\data points at first data byte).
# Clobbers r0.
.macro STD_REQUIRE_IX_DATA_LEN data, len, err
  ldxdw r0, [\data - 8]
  jeq r0, \len, std_require_ix_data_len_ok_\@
  STD_FAIL \err
std_require_ix_data_len_ok_\@:
.endm

# At least \min bytes of instruction data (\data points at first data byte).
# Clobbers r0.
.macro STD_REQUIRE_IX_DATA_LEN_MIN data, min, err
  ldxdw r0, [\data - 8]
  jge r0, \min, std_require_ix_data_len_min_ok_\@
  STD_FAIL \err
std_require_ix_data_len_min_ok_\@:
.endm

# The 32 bytes at [\base + \disp] are all zero. Cheaper than STD_REQUIRE_MEM32
# with four zero quads (no lddw immediates). \tmp is any register but r0.
# Clobbers r0 and \tmp.
.macro STD_REQUIRE_ZERO32 base, disp, err, tmp
  ldxdw r0, [\base + \disp + 0]
  ldxdw \tmp, [\base + \disp + 8]
  or64 r0, \tmp
  ldxdw \tmp, [\base + \disp + 16]
  or64 r0, \tmp
  ldxdw \tmp, [\base + \disp + 24]
  or64 r0, \tmp
  jeq r0, 0, std_require_zero32_ok_\@
  STD_FAIL \err
std_require_zero32_ok_\@:
.endm

# \acct is owned by the System Program (all-zero pubkey). Clobbers r0 and \tmp.
.macro STD_REQUIRE_SYSTEM_OWNER acct, err, tmp
  STD_REQUIRE_ZERO32 \acct, ACCT_OWNER, \err, \tmp
.endm

# \acct's key is the System Program (all-zero pubkey). Clobbers r0 and \tmp.
.macro STD_REQUIRE_SYSTEM_PROGRAM acct, err, tmp
  STD_REQUIRE_ZERO32 \acct, ACCT_KEY, \err, \tmp
.endm

# \acct_a.key != \acct_b.key (prevents aliasing / self-transfer bugs).
# \tmp is any register but r0. Clobbers r0 and \tmp.
.macro STD_REQUIRE_KEY_NEQ acct_a, acct_b, err, tmp
  ldxdw r0, [\acct_a + ACCT_KEY + 0]
  ldxdw \tmp, [\acct_b + ACCT_KEY + 0]
  jne r0, \tmp, std_require_key_neq_ok_\@
  ldxdw r0, [\acct_a + ACCT_KEY + 8]
  ldxdw \tmp, [\acct_b + ACCT_KEY + 8]
  jne r0, \tmp, std_require_key_neq_ok_\@
  ldxdw r0, [\acct_a + ACCT_KEY + 16]
  ldxdw \tmp, [\acct_b + ACCT_KEY + 16]
  jne r0, \tmp, std_require_key_neq_ok_\@
  ldxdw r0, [\acct_a + ACCT_KEY + 24]
  ldxdw \tmp, [\acct_b + ACCT_KEY + 24]
  jne r0, \tmp, std_require_key_neq_ok_\@
  STD_FAIL \err
std_require_key_neq_ok_\@:
.endm

# First account data byte == \disc (also verifies data_len >= 1). Clobbers r0.
.macro STD_REQUIRE_DISC1 acct, disc, err
  ldxdw r0, [\acct + ACCT_DATA_LEN]
  jge r0, 1, std_require_disc1_len_\@
  STD_FAIL \err
std_require_disc1_len_\@:
  ldxb r0, [\acct + ACCT_DATA + 0]
  jeq r0, \disc, std_require_disc1_ok_\@
  STD_FAIL \err
std_require_disc1_ok_\@:
.endm

# First 8 account data bytes == u64 immediate \disc (Anchor discriminator;
# also verifies data_len >= 8). \tmp is any register but r0.
# Clobbers r0 and \tmp.
.macro STD_REQUIRE_DISC8 acct, disc, err, tmp
  ldxdw r0, [\acct + ACCT_DATA_LEN]
  jge r0, 8, std_require_disc8_len_\@
  STD_FAIL \err
std_require_disc8_len_\@:
  ldxdw r0, [\acct + ACCT_DATA + 0]
  lddw \tmp, \disc
  jeq r0, \tmp, std_require_disc8_ok_\@
  STD_FAIL \err
std_require_disc8_ok_\@:
.endm
