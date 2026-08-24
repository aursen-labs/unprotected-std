# Execution fixture for the std layer, run under Mollusk by tests/mollusk.rs.
#
# Accounts, both instructions: [0] owner (signer, writable), [1] vault PDA,
# [2] System program. Seeds: "vault", owner.key, bump.
#
#   init  (disc 0): canonical-bump find, PDA-signed CreateAccount of 41 bytes
#                   owned by this program, then store the bump at data[40]
#   check (disc 1): stored-bump verify via the sha256 recipe, then transfer
#                   the u64 at data[1..9] lamports from owner to vault

.use std.input : std_acct_first, std_acct_next, std_ix_data, ACCT_DATA
.use std.error : STD_ERR_INVALID_INSTRUCTION_DATA, STD_ERR_INVALID_SEEDS, STD_ERR_MISSING_REQUIRED_SIGNATURES, STD_ERR_INCORRECT_PROGRAM_ID, STD_ERR_ILLEGAL_OWNER
.use std.assert : std_fail, std_require_signer, std_require_key, std_require_owner
.use std.pda : std_pda_begin, std_pda_stage8, std_pda_seed_staged, std_pda_seed_key, std_pda_seed_bump, std_pda_check, std_pda_find, std_pda_bump, std_pda_program_id
.use std.dispatch : std_disp_require_len, std_disp_load1, std_disp_case
.use std.cpi : std_sys_transfer, std_sys_create_account

.globl entrypoint
entrypoint:
  std_ix_data r2, r1, r3, r4
  add64 r2, 8
  std_disp_require_len r2, 1, STD_ERR_INVALID_INSTRUCTION_DATA
  std_disp_load1 r3, r2
  std_disp_case r3, 0, ix_init
  std_disp_case r3, 1, ix_check
  std_fail STD_ERR_INVALID_INSTRUCTION_DATA

# r6 owner, r7 vault, r8 system program, r9 -> program id
ix_init:
  std_acct_first r6, r1
  mov64 r7, r6
  std_acct_next r7, r0
  mov64 r8, r7
  std_acct_next r8, r0
  std_require_signer r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  std_require_key r8, 0x0, 0x0, 0x0, 0x0, STD_ERR_INCORRECT_PROGRAM_ID, r3
  std_pda_program_id r9, r2, r0
  std_pda_begin r1, r2
  std_pda_stage8 r2, 0, 0x746c756176, r0
  std_pda_seed_staged r1, 0, r2, 0, 5, r0
  std_pda_seed_key r1, 16, r6, r0
  std_pda_find r1, 2, r9, r7, STD_ERR_INVALID_SEEDS, STD_ERR_INVALID_SEEDS
  std_pda_bump r5
  std_pda_begin r1, r2
  std_pda_seed_bump r1, 32, r2, 8, r5, r0
  std_sys_create_account r6, r7, r8, 10000000, 41, r9, r1, 3
  # the new account's data window is mapped after the CPI: store the bump
  std_pda_bump r5
  stxb [r7 + ACCT_DATA + 40], r5
  mov64 r0, 0
  exit

ix_check:
  std_acct_first r6, r1
  mov64 r7, r6
  std_acct_next r7, r0
  mov64 r8, r7
  std_acct_next r8, r0
  std_require_signer r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  std_pda_program_id r9, r2, r0
  std_require_owner r7, r9, STD_ERR_ILLEGAL_OWNER, r3
  # the amount lives in ix data; r0-r5 die in the PDA check, so spill it
  # into the program's own frame first (below std.pda's region)
  ldxdw r3, [r2 + 1]
  stxdw [r10 - 1128], r3
  ldxb r5, [r7 + ACCT_DATA + 40]
  std_pda_begin r1, r2
  std_pda_stage8 r2, 0, 0x746c756176, r0
  std_pda_seed_staged r1, 0, r2, 0, 5, r0
  std_pda_seed_key r1, 16, r6, r0
  std_pda_seed_bump r1, 32, r2, 8, r5, r0
  std_pda_check r1, 3, r9, r7, STD_ERR_INVALID_SEEDS
  ldxdw r9, [r10 - 1128]
  std_sys_transfer r6, r7, r8, r9
  mov64 r0, 0
  exit
