# std.spl — SPL Token / Token-2022 account layouts and ready-made CPIs built
# on std.cpi's incremental builder (STD_CPI_BEGIN / PUSH / INVOKE).
#
# All CPI macros work with both SPL Token and Token-2022 (the caller supplies
# \token_prog), and accept optional PDA signer seeds (\signers, \nsigners —
# pass 0, 0 when the authority signed the transaction directly).
#
# Register budget: STD_CPI_PUSH uses r3 and r4 as scratch, and data encoding
# runs first, so account pointers and \signers may live in any of r1, r2, r5,
# r6-r9, while \amount / \decimals may be in any register or immediate < 2^31.
# Clobbers r0-r5.

.use std.cpi : STD_CPI_BEGIN, STD_CPI_PUSH, STD_CPI_INVOKE

# SPL Token Account layout (165 bytes, relative to ACCT_DATA)
.equ SPL_ACCT_MINT,             0     # Pubkey (32)
.equ SPL_ACCT_OWNER,            32    # Pubkey (32)
.equ SPL_ACCT_AMOUNT,           64    # u64 (8)
.equ SPL_ACCT_DELEGATE_OPT,     72    # COption tag (4)
.equ SPL_ACCT_DELEGATE,         76    # Pubkey (32)
.equ SPL_ACCT_STATE,            108   # u8: 0=Uninitialized, 1=Initialized, 2=Frozen
.equ SPL_ACCT_IS_NATIVE_OPT,    109   # COption tag (4)
.equ SPL_ACCT_IS_NATIVE,        113   # u64 (8)
.equ SPL_ACCT_DELEGATED_AMOUNT, 121   # u64 (8)
.equ SPL_ACCT_CLOSE_AUTH_OPT,   129   # COption tag (4)
.equ SPL_ACCT_CLOSE_AUTH,       133   # Pubkey (32)
.equ SPL_ACCT_SIZE,             165

# SPL Token Mint layout (82 bytes, relative to ACCT_DATA)
.equ SPL_MINT_AUTH_OPT,         0     # COption tag (4)
.equ SPL_MINT_AUTH,             4     # Pubkey (32)
.equ SPL_MINT_SUPPLY,           36    # u64 (8)
.equ SPL_MINT_DECIMALS,         44    # u8 (1)
.equ SPL_MINT_IS_INIT,          45    # u8 bool (1)
.equ SPL_MINT_FREEZE_AUTH_OPT,  46    # COption tag (4)
.equ SPL_MINT_FREEZE_AUTH,      50    # Pubkey (32)
.equ SPL_MINT_SIZE,             82

# SPL Token instruction discriminators
.equ SPL_IX_TRANSFER,           3
.equ SPL_IX_MINT_TO,            7
.equ SPL_IX_BURN,               8
.equ SPL_IX_CLOSE_ACCOUNT,      9
.equ SPL_IX_TRANSFER_CHECKED,   12

# Associated Token Account instruction discriminators
.equ ATA_IX_CREATE,             0
.equ ATA_IX_CREATE_IDEMPOTENT,  1

# SPL Token Transfer (disc 3): 9 bytes [u8 3, u64 amount].
# Accounts: [0] src (w), [1] dst (w), [2] auth (s).
.macro STD_SPL_TRANSFER src, dst, auth, token_prog, amount, signers, nsigners
  STD_CPI_BEGIN 3, 9
  stb [r10 - STD_CPI_DATA + 0], SPL_IX_TRANSFER
  mov64 r0, \amount
  stxdw [r10 - STD_CPI_DATA + 1], r0
  STD_CPI_PUSH \src,  1, 0, r3, r4
  STD_CPI_PUSH \dst,  1, 0, r3, r4
  STD_CPI_PUSH \auth, 0, 1, r3, r4
  STD_CPI_INVOKE \token_prog, \signers, \nsigners
.endm

# SPL Token TransferChecked (disc 12): 10 bytes [u8 12, u64 amount, u8 decimals].
# Accounts: [0] src (w), [1] mint (ro), [2] dst (w), [3] auth (s).
.macro STD_SPL_TRANSFER_CHECKED src, mint, dst, auth, token_prog, amount, decimals, signers, nsigners
  STD_CPI_BEGIN 4, 10
  stb [r10 - STD_CPI_DATA + 0], SPL_IX_TRANSFER_CHECKED
  mov64 r0, \amount
  stxdw [r10 - STD_CPI_DATA + 1], r0
  mov64 r0, \decimals
  stxb [r10 - STD_CPI_DATA + 9], r0
  STD_CPI_PUSH \src,  1, 0, r3, r4
  STD_CPI_PUSH \mint, 0, 0, r3, r4
  STD_CPI_PUSH \dst,  1, 0, r3, r4
  STD_CPI_PUSH \auth, 0, 1, r3, r4
  STD_CPI_INVOKE \token_prog, \signers, \nsigners
.endm

# SPL Token MintTo (disc 7): 9 bytes [u8 7, u64 amount].
# Accounts: [0] mint (w), [1] dst (w), [2] auth (s).
.macro STD_SPL_MINT_TO mint, dst, auth, token_prog, amount, signers, nsigners
  STD_CPI_BEGIN 3, 9
  stb [r10 - STD_CPI_DATA + 0], SPL_IX_MINT_TO
  mov64 r0, \amount
  stxdw [r10 - STD_CPI_DATA + 1], r0
  STD_CPI_PUSH \mint, 1, 0, r3, r4
  STD_CPI_PUSH \dst,  1, 0, r3, r4
  STD_CPI_PUSH \auth, 0, 1, r3, r4
  STD_CPI_INVOKE \token_prog, \signers, \nsigners
.endm

# SPL Token Burn (disc 8): 9 bytes [u8 8, u64 amount].
# Accounts: [0] acct (w), [1] mint (w), [2] auth (s).
.macro STD_SPL_BURN acct, mint, auth, token_prog, amount, signers, nsigners
  STD_CPI_BEGIN 3, 9
  stb [r10 - STD_CPI_DATA + 0], SPL_IX_BURN
  mov64 r0, \amount
  stxdw [r10 - STD_CPI_DATA + 1], r0
  STD_CPI_PUSH \acct, 1, 0, r3, r4
  STD_CPI_PUSH \mint, 1, 0, r3, r4
  STD_CPI_PUSH \auth, 0, 1, r3, r4
  STD_CPI_INVOKE \token_prog, \signers, \nsigners
.endm

# SPL Token CloseAccount (disc 9): 1 byte [u8 9].
# Accounts: [0] acct (w), [1] dst (w), [2] auth (s).
.macro STD_SPL_CLOSE_ACCOUNT acct, dst, auth, token_prog, signers, nsigners
  STD_CPI_BEGIN 3, 1
  stb [r10 - STD_CPI_DATA + 0], SPL_IX_CLOSE_ACCOUNT
  STD_CPI_PUSH \acct, 1, 0, r3, r4
  STD_CPI_PUSH \dst,  1, 0, r3, r4
  STD_CPI_PUSH \auth, 0, 1, r3, r4
  STD_CPI_INVOKE \token_prog, \signers, \nsigners
.endm

# Associated Token Account Create (disc 0): 1 byte [u8 0].
# Accounts: [0] payer (w, s), [1] ata (w), [2] owner, [3] mint,
#           [4] system_program, [5] token_program.
.macro STD_ATA_CREATE payer, ata, owner, mint, sysprog, token_prog, ata_prog
  STD_CPI_BEGIN 6, 1
  stb [r10 - STD_CPI_DATA + 0], ATA_IX_CREATE
  STD_CPI_PUSH \payer,      1, 1, r3, r4
  STD_CPI_PUSH \ata,        1, 0, r3, r4
  STD_CPI_PUSH \owner,      0, 0, r3, r4
  STD_CPI_PUSH \mint,       0, 0, r3, r4
  STD_CPI_PUSH \sysprog,    0, 0, r3, r4
  STD_CPI_PUSH \token_prog, 0, 0, r3, r4
  STD_CPI_INVOKE \ata_prog, 0, 0
.endm

# Associated Token Account CreateIdempotent (disc 1): 1 byte [u8 1].
# Accounts: [0] payer (w, s), [1] ata (w), [2] owner, [3] mint,
#           [4] system_program, [5] token_program.
.macro STD_ATA_CREATE_IDEMPOTENT payer, ata, owner, mint, sysprog, token_prog, ata_prog
  STD_CPI_BEGIN 6, 1
  stb [r10 - STD_CPI_DATA + 0], ATA_IX_CREATE_IDEMPOTENT
  STD_CPI_PUSH \payer,      1, 1, r3, r4
  STD_CPI_PUSH \ata,        1, 0, r3, r4
  STD_CPI_PUSH \owner,      0, 0, r3, r4
  STD_CPI_PUSH \mint,       0, 0, r3, r4
  STD_CPI_PUSH \sysprog,    0, 0, r3, r4
  STD_CPI_PUSH \token_prog, 0, 0, r3, r4
  STD_CPI_INVOKE \ata_prog, 0, 0
.endm
