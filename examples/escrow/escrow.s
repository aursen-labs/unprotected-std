# SPL Token Escrow example on charybdis std: Make, Take, and Refund.
#
# PDA seeds: ["escrow", maker.key (32), seed (8 LE), bump (1)]
#
# Instructions (1-byte discriminator):
#   0  Make   [0, seed:u64, deposit:u64, receive:u64] (25 bytes)
#             Accounts: [0] maker (w,s), [1] escrow (w,PDA), [2] mint_a,
#                       [3] mint_b, [4] maker_ata_a (w), [5] vault (w),
#                       [6] system_program, [7] token_program
#   1  Take   [1, expected_deposit:u64, expected_receive:u64] (17 bytes)
#             Accounts: [0] taker (w,s), [1] maker (w), [2] escrow (w,PDA),
#                       [3] mint_a, [4] mint_b, [5] vault (w),
#                       [6] taker_ata_a (w), [7] taker_ata_b (w),
#                       [8] maker_ata_b (w), [9] token_program
#   2  Refund [2] (1 byte)
#             Accounts: [0] maker (w,s), [1] escrow (w,PDA), [2] mint_a,
#                       [3] vault (w), [4] maker_ata_a (w), [5] token_program

.use std.lib

# Escrow state layout (146 bytes, relative to ACCT_DATA)
.struct Escrow
  disc:    u8
  seed:    u64
  maker:   pubkey
  mint_a:  pubkey
  mint_b:  pubkey
  vault:   pubkey
  receive: u64
  bump:    u8
.end

.equ ESCROW_DISC_VAL, 1

.accounts MakeAccts
  maker
  escrow Escrow
  mint_a
  mint_b
  maker_ata_a Token
  vault Token
  system_program
  token_program
.end

.accounts TakeAccts
  taker
  maker
  escrow Escrow
  mint_a
  mint_b
  vault Token
  taker_ata_a Token
  taker_ata_b Token
  maker_ata_b Token
  token_program
.end

.accounts RefundAccts
  maker
  escrow Escrow
  mint_a
  vault Token
  maker_ata_a Token
  token_program
.end

.globl entrypoint
entrypoint:
  DISPATCH ix_make, ix_take, ix_refund

# ===========================================================================
# 0: Make — create escrow PDA (prefund-safe) and deposit Mint A into vault
# ===========================================================================
.proc ix_make, MakeAccts
  .frame
    accts:   MakeAccts
    pid:     u64
    seed:    u64
    deposit: u64
    receive: u64
    topup:   u64
  .end

  require.num_accounts r1, MakeAccts.len, err.not_enough_account_keys
  require.ix_data_len r2, 25, err.invalid_instruction_data

  stxdw [sp.accts], accts
  stxdw [sp.pid], r5

  # Parse and validate non-zero deposit & receive amounts
  ldxdw r0, [r2 + 1]
  stxdw [sp.seed], r0
  ldxdw r0, [r2 + 9]
  require.ne r0, 0, err.invalid_argument
  stxdw [sp.deposit], r0
  ldxdw r0, [r2 + 17]
  require.ne r0, 0, err.invalid_argument
  stxdw [sp.receive], r0

  acct.load accts, maker=r6, escrow=r7, mint_a=r8, mint_b=r9
  require.signer maker, err.missing_required_signatures
  require.writable maker, err.invalid_argument
  require.writable escrow, err.invalid_argument
  require.system_owner escrow, err.account_already_initialized, r4
  require.data_len escrow, 0, err.account_already_initialized
  require.key_neq mint_a, mint_b, err.invalid_argument, r4

  # Validate system_program, token_program, maker_ata_a, vault
  ldxdw sysprog=r2, [accts.system_program]
  require.system_program sysprog, err.incorrect_program_id, r4
  ldxdw tokprog=r4, [accts.token_program]
  require.token_program tokprog, err.incorrect_program_id, r2

  ldxdw maker_ata_a=r1, [accts.maker_ata_a]
  ldxdw vault=r5, [accts.vault]
  require.writable maker_ata_a, err.invalid_argument
  require.writable vault, err.invalid_argument
  require.key_neq maker_ata_a, vault, err.invalid_argument, r2

  # Vault must be an Initialized Token-owned 165-byte account with mint == mint_a,
  # owner == escrow, no delegate, and no close_authority.
  require.owner_acct vault, tokprog, err.illegal_owner, r2
  require.data_len vault, Token.size, err.invalid_account_data
  ldxb r0, [vault.data.state]
  require.eq r0, spl.state_initialized, err.invalid_account_data
  ldxw r0, [vault.data.delegate_opt]
  require.eq r0, 0, err.invalid_account_data
  ldxw r0, [vault.data.close_auth_opt]
  require.eq r0, 0, err.invalid_account_data
  require.mem_eq32 vault.data.mint, mint_a.key, err.invalid_account_data, r2
  require.mem_eq32 vault.data.owner, escrow.key, err.illegal_owner, r2

  # Find canonical PDA for ["escrow", maker.key, seed]
  ldxdw pid=r9, [sp.pid]
  pda.begin seeds=r1, stage=r2
  pda.stage8 stage, 0, "escrow", r0
  pda.seed_staged seeds, 0, stage, 0, 6, r0
  pda.seed_key seeds, 16, maker, r0
  ldxdw r0, [sp.seed]
  stxdw [stage + 8], r0
  pda.seed_staged seeds, 32, stage, 8, 8, r0
  pda.find seeds, 3, pid, escrow, err.invalid_seeds, err.invalid_seeds

  # Compute exact rent top-up = max(0, rent_min - escrow.lamports) so a
  # pre-funded PDA succeeds via CreateAccountAllowPrefund without overpaying.
  sysvar.rent MK_RENT
  sysvar.rent_min_balance rent_min=r3, Escrow.size, MK_RENT, err.arithmetic_overflow
  ldxdw r4, [escrow.lamports]
  jge r4, rent_min, mk_no_topup
  sub64 rent_min, r4
  ja mk_save_topup
mk_no_topup:
  mov64 rent_min, 0
mk_save_topup:
  stxdw [sp.topup], rent_min

  # Append bump seed and PDA-sign System CreateAccountAllowPrefund
  pda.bump bump=r5
  pda.begin seeds=r1, stage=r2
  pda.seed_bump seeds, 48, stage, 16, bump, r0
  ldxdw accts=r4, [sp.accts]
  ldxdw sysprog=r8, [accts.system_program]
  ldxdw r0, [sp.topup]
  sys.create_account_allow_prefund maker, escrow, sysprog, r0, Escrow.size, pid, seeds, 4

  # Initialize Escrow account state (including bound vault pubkey)
  stb [escrow.data.disc], ESCROW_DISC_VAL
  ldxdw r3, [sp.seed]
  stxdw [escrow.data.seed], r3
  std.memcpy32 escrow.data.maker, maker.key, r3
  ldxdw accts=r4, [sp.accts]
  ldxdw mint_a=r8, [accts.mint_a]
  ldxdw mint_b=r9, [accts.mint_b]
  std.memcpy32 escrow.data.mint_a, mint_a.key, r3
  std.memcpy32 escrow.data.mint_b, mint_b.key, r3
  ldxdw vault=r8, [accts.vault]
  std.memcpy32 escrow.data.vault, vault.key, r3
  ldxdw r3, [sp.receive]
  stxdw [escrow.data.receive], r3
  pda.bump r3
  stxb [escrow.data.bump], r3

  # Transfer deposit of Mint A from maker_ata_a to vault, signed by maker
  ldxdw maker_ata_a=r7, [accts.maker_ata_a]
  ldxdw tokprog=r9, [accts.token_program]
  ldxdw deposit=r5, [sp.deposit]
  spl.transfer maker_ata_a, vault, maker, tokprog, deposit, 0, 0

  mov64 r0, 0
  exit

# ===========================================================================
# 1: Take — verify expected price, pay Mint B, claim Mint A, close vault & escrow
# ===========================================================================
.proc ix_take, TakeAccts
  .frame
    accts:   TakeAccts
    pid:     u64
    receive: u64
    deposit: u64
  .end

  require.num_accounts r1, TakeAccts.len, err.not_enough_account_keys
  require.ix_data_len r2, 17, err.invalid_instruction_data

  stxdw [sp.accts], accts
  stxdw [sp.pid], r5

  # Expected terms signed by the taker (prevents maker Refund+Make front-running)
  ldxdw r0, [r2 + 1]
  stxdw [sp.deposit], r0
  ldxdw r0, [r2 + 9]
  stxdw [sp.receive], r0

  acct.load accts, taker=r6, maker=r7, escrow=r8
  ldxdw tokprog=r9, [accts.token_program]

  require.signer taker, err.missing_required_signatures
  require.writable maker, err.invalid_argument
  require.writable escrow, err.invalid_argument
  require.token_program tokprog, err.incorrect_program_id, r4

  # Validate escrow ownership, size, discriminator, stored pubkeys, and receive price
  require.owner escrow, r5, err.illegal_owner, r4
  require.data_len escrow, Escrow.size, err.invalid_account_data
  require.disc1 escrow, ESCROW_DISC_VAL, err.invalid_account_data

  ldxdw r0, [escrow.data.receive]
  ldxdw r1, [sp.receive]
  require.eq r0, r1, err.invalid_argument

  require.mem_eq32 escrow.data.maker, maker.key, err.invalid_account_data, r1

  ldxdw mint_a=r2, [accts.mint_a]
  require.mem_eq32 escrow.data.mint_a, mint_a.key, err.invalid_account_data, r1

  ldxdw mint_b=r2, [accts.mint_b]
  require.mem_eq32 escrow.data.mint_b, mint_b.key, err.invalid_account_data, r1

  # Validate bound vault and check its balance matches taker's expected_deposit
  ldxdw vault=r2, [accts.vault]
  require.writable vault, err.invalid_argument
  require.mem_eq32 escrow.data.vault, vault.key, err.invalid_account_data, r1
  require.owner_acct vault, tokprog, err.illegal_owner, r1
  require.data_len vault, Token.size, err.invalid_account_data
  require.mem_eq32 vault.data.mint, escrow.data.mint_a, err.invalid_account_data, r1
  require.mem_eq32 vault.data.owner, escrow.key, err.illegal_owner, r1
  ldxdw r0, [vault.data.amount]
  ldxdw r1, [sp.deposit]
  require.eq r0, r1, err.invalid_argument

  ldxdw taker_ata_a=r2, [accts.taker_ata_a]
  require.writable taker_ata_a, err.invalid_argument
  ldxdw taker_ata_b=r2, [accts.taker_ata_b]
  require.writable taker_ata_b, err.invalid_argument
  ldxdw maker_ata_b=r2, [accts.maker_ata_b]
  require.writable maker_ata_b, err.invalid_argument
  require.owner_acct maker_ata_b, tokprog, err.illegal_owner, r1
  require.data_len maker_ata_b, Token.size, err.invalid_account_data
  require.mem_eq32 maker_ata_b.data.mint, escrow.data.mint_b, err.invalid_account_data, r1
  require.mem_eq32 maker_ata_b.data.owner, maker.key, err.illegal_owner, r1

  # Fast sha256 PDA check (~150 CU) — seed array stays intact for CPI signing
  pda.begin seeds=r1, stage=r2
  pda.stage8 stage, 0, "escrow", r0
  pda.seed_staged seeds, 0, stage, 0, 6, r0
  pda.seed_key seeds, 16, maker, r0
  ldxdw r0, [escrow.data.seed]
  stxdw [stage + 8], r0
  pda.seed_staged seeds, 32, stage, 8, 8, r0
  ldxb bump=r4, [escrow.data.bump]
  pda.seed_bump seeds, 48, stage, 16, bump, r0
  ldxdw pid=r3, [sp.pid]
  pda.check seeds, 4, pid, escrow, err.invalid_seeds

  # Build PDA signer entry once on std.stack (reused by both vault CPIs)
  pda.begin seeds=r1, stage=r2
  cpi.signers_begin 1
  cpi.signer_push seeds, 4

  # 1. Transfer Mint B: taker_ata_b -> maker_ata_b, signed by taker
  ldxdw accts=r4, [sp.accts]
  ldxdw taker_ata_b=r1, [accts.taker_ata_b]
  ldxdw maker_ata_b=r2, [accts.maker_ata_b]
  ldxdw receive=r5, [sp.receive]
  spl.transfer taker_ata_b, maker_ata_b, taker, tokprog, receive, 0, 0

  # 2. Transfer Mint A: vault -> taker_ata_a, signed by escrow PDA
  ldxdw accts=r4, [sp.accts]
  ldxdw vault=r1, [accts.vault]
  ldxdw taker_ata_a=r2, [accts.taker_ata_a]
  cpi.signers_ptr signers=r5
  ldxdw r0, [sp.deposit]
  spl.transfer vault, taker_ata_a, escrow, tokprog, r0, signers, cpi.sig_n

  # 3. Close vault -> maker, signed by escrow PDA
  ldxdw accts=r4, [sp.accts]
  ldxdw vault=r1, [accts.vault]
  cpi.signers_ptr signers=r5
  spl.close_account vault, maker, escrow, tokprog, signers, cpi.sig_n

  # 4. Close escrow PDA -> maker (zeroes data, drains rent, assigns System)
  acct.close escrow, maker, err.invalid_argument

  mov64 r0, 0
  exit

# ===========================================================================
# 2: Refund — return Mint A to maker, close vault & escrow
# ===========================================================================
.proc ix_refund, RefundAccts
  .frame
    accts:   RefundAccts
    pid:     u64
    deposit: u64
  .end

  require.num_accounts r1, RefundAccts.len, err.not_enough_account_keys
  require.ix_data_len r2, 1, err.invalid_instruction_data

  stxdw [sp.accts], accts
  stxdw [sp.pid], r5

  acct.load accts, maker=r6, escrow=r7
  ldxdw vault=r8, [accts.vault]
  ldxdw tokprog=r9, [accts.token_program]

  require.signer maker, err.missing_required_signatures
  require.writable maker, err.invalid_argument
  require.writable escrow, err.invalid_argument
  require.writable vault, err.invalid_argument
  require.token_program tokprog, err.incorrect_program_id, r4

  require.owner escrow, r5, err.illegal_owner, r4
  require.data_len escrow, Escrow.size, err.invalid_account_data
  require.disc1 escrow, ESCROW_DISC_VAL, err.invalid_account_data

  require.mem_eq32 escrow.data.maker, maker.key, err.illegal_owner, r1

  ldxdw mint_a=r2, [accts.mint_a]
  require.mem_eq32 escrow.data.mint_a, mint_a.key, err.invalid_account_data, r1

  # Validate bound vault and maker_ata_a
  require.mem_eq32 escrow.data.vault, vault.key, err.invalid_account_data, r1
  require.owner_acct vault, tokprog, err.illegal_owner, r1
  require.data_len vault, Token.size, err.invalid_account_data
  require.mem_eq32 vault.data.mint, escrow.data.mint_a, err.invalid_account_data, r1
  require.mem_eq32 vault.data.owner, escrow.key, err.illegal_owner, r1
  ldxdw r0, [vault.data.amount]
  stxdw [sp.deposit], r0

  ldxdw maker_ata_a=r2, [accts.maker_ata_a]
  require.writable maker_ata_a, err.invalid_argument

  # Fast sha256 PDA check — seed array stays intact for CPI signing
  pda.begin seeds=r1, stage=r2
  pda.stage8 stage, 0, "escrow", r0
  pda.seed_staged seeds, 0, stage, 0, 6, r0
  pda.seed_key seeds, 16, maker, r0
  ldxdw r0, [escrow.data.seed]
  stxdw [stage + 8], r0
  pda.seed_staged seeds, 32, stage, 8, 8, r0
  ldxb bump=r4, [escrow.data.bump]
  pda.seed_bump seeds, 48, stage, 16, bump, r0
  ldxdw pid=r3, [sp.pid]
  pda.check seeds, 4, pid, escrow, err.invalid_seeds

  pda.begin seeds=r1, stage=r2
  cpi.signers_begin 1
  cpi.signer_push seeds, 4

  # 1. Transfer Mint A: vault -> maker_ata_a, signed by escrow PDA
  ldxdw accts=r4, [sp.accts]
  ldxdw maker_ata_a=r2, [accts.maker_ata_a]
  cpi.signers_ptr signers=r5
  ldxdw r0, [sp.deposit]
  spl.transfer vault, maker_ata_a, escrow, tokprog, r0, signers, cpi.sig_n

  # 2. Close vault -> maker, signed by escrow PDA
  cpi.signers_ptr signers=r5
  spl.close_account vault, maker, escrow, tokprog, signers, cpi.sig_n

  # 3. Close escrow PDA -> maker
  acct.close escrow, maker, err.invalid_argument

  mov64 r0, 0
  exit