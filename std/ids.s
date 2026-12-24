# std.ids — well-known Solana program and sysvar pubkeys as four little-endian
# u64 immediates, ready for STD_REQUIRE_KEY / STD_REQUIRE_OWNER_KEY.
#
#   .use std.ids : ID_TOKEN_0, ID_TOKEN_1, ID_TOKEN_2, ID_TOKEN_3
#   STD_REQUIRE_KEY r8, ID_TOKEN_0, ID_TOKEN_1, ID_TOKEN_2, ID_TOKEN_3, err, r3
#
# Or use the convenience STD_REQUIRE_* wrappers below.

.use std.assert : STD_REQUIRE_KEY, STD_REQUIRE_SYSTEM_PROGRAM

# System Program — 11111111111111111111111111111111
.equ ID_SYSTEM_0,                 0x0000000000000000
.equ ID_SYSTEM_1,                 0x0000000000000000
.equ ID_SYSTEM_2,                 0x0000000000000000
.equ ID_SYSTEM_3,                 0x0000000000000000

# SPL Token Program — TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
.equ ID_TOKEN_0,                  0x93a165d7e1f6dd06
.equ ID_TOKEN_1,                  0xac79ebce46e1cbd9
.equ ID_TOKEN_2,                  0x91375b5fed85b41c
.equ ID_TOKEN_3,                  0xa900ff7e85f58c3a

# SPL Token-2022 Program — TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb
.equ ID_TOKEN_2022_0,             0xde8f75eee1f6dd06
.equ ID_TOKEN_2022_1,             0xdacd6ce4bc5d4218
.equ ID_TOKEN_2022_2,             0x270db9834dfc1ab6
.equ ID_TOKEN_2022_3,             0xfc8ba1d828f9bdfe

# Associated Token Account Program — ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL
.equ ID_ATA_0,                    0xf189244e8f25978c
.equ ID_ATA_1,                    0x830d8e1429103dbb
.equ ID_ATA_2,                    0x8410ffda99135a0b
.equ ID_ATA_3,                    0x59f8e9dbd87b8e04

# Sysvar Clock — SysvarC1ock11111111111111111111111111111111
.equ ID_SYSVAR_CLOCK_0,           0xc974c71817d5a706
.equ ID_SYSVAR_CLOCK_1,           0xb65e1d6998635628
.equ ID_SYSVAR_CLOCK_2,           0x5c6d4b9ba3b85e8b
.equ ID_SYSVAR_CLOCK_3,           0x00000000215b5573

# Sysvar Rent — SysvarRent111111111111111111111111111111111
.equ ID_SYSVAR_RENT_0,            0x515c2c1917d5a706
.equ ID_SYSVAR_RENT_1,            0x7ff14a3d4cc98c21
.equ ID_SYSVAR_RENT_2,            0x44fda19b08eeda58
.equ ID_SYSVAR_RENT_3,            0x000000008ad9dbe3

# Sysvar Instructions — Sysvar1nstructions1111111111111111111111111
.equ ID_SYSVAR_INSTRUCTIONS_0,    0x66d17b1817d5a706
.equ ID_SYSVAR_INSTRUCTIONS_1,    0xc0c2fd5504d4da35
.equ ID_SYSVAR_INSTRUCTIONS_2,    0xa57556218fc624c1
.equ ID_SYSVAR_INSTRUCTIONS_3,    0x000000085fcbbadb

# Sysvar EpochSchedule — SysvarEpochSchedu1e111111111111111111111111
.equ ID_SYSVAR_EPOCH_SCHEDULE_0,  0xee3fdc1817d5a706
.equ ID_SYSVAR_EPOCH_SCHEDULE_1,  0xb0f800017fe4d302
.equ ID_SYSVAR_EPOCH_SCHEDULE_2,  0x3f1e59602e94f754
.equ ID_SYSVAR_EPOCH_SCHEDULE_3,  0x00000005a8198750

# Sysvar LastRestartSlot — SysvarLastRestartS1ot1111111111111111111111
.equ ID_SYSVAR_LAST_RESTART_SLOT_0, 0xe1dd061917d5a706
.equ ID_SYSVAR_LAST_RESTART_SLOT_1, 0xf4c8b4ca7d943fcd
.equ ID_SYSVAR_LAST_RESTART_SLOT_2, 0xb813980fad1bf5f4
.equ ID_SYSVAR_LAST_RESTART_SLOT_3, 0x0000c01f4789d200

# Sysvar SlotHashes — SysvarS1otHashes111111111111111111111111111
.equ ID_SYSVAR_SLOT_HASHES_0,       0xaf0a2f1917d5a706
.equ ID_SYSVAR_SLOT_HASHES_1,       0x7acc77fbe365f2c6
.equ ID_SYSVAR_SLOT_HASHES_2,       0x133bbed029c582da
.equ ID_SYSVAR_SLOT_HASHES_3,       0x0000002055002d6e

# BPF Loader Upgradeable — BPFLoaderUpgradeab1e11111111111111111111111
.equ ID_BPF_LOADER_UPGRADEABLE_0, 0xb0a1884e91f6a802
.equ ID_BPF_LOADER_UPGRADEABLE_1, 0x2bae63f73e1510e2
.equ ID_BPF_LOADER_UPGRADEABLE_2, 0xd224c1163db9c200
.equ ID_BPF_LOADER_UPGRADEABLE_3, 0x00008004107a53c0

# Compute Budget — ComputeBudget111111111111111111111111111111
.equ ID_COMPUTE_BUDGET_0,         0x321721e56f460603
.equ ID_COMPUTE_BUDGET_1,         0xe79bc372baadecff
.equ ID_COMPUTE_BUDGET_2,         0x6b12f7c5bbe58cbc
.equ ID_COMPUTE_BUDGET_3,         0x000000403a9b432c

# Native Loader — NativeLoader1111111111111111111111111111111
.equ ID_NATIVE_LOADER_0,          0x28a48b14bf848705
.equ ID_NATIVE_LOADER_1,          0xf1a988485712b02f
.equ ID_NATIVE_LOADER_2,          0x45c065f7ad7da053
.equ ID_NATIVE_LOADER_3,          0x0000008003979a5c

# Write a 32-byte pubkey quad to [\dst + \off]. Clobbers \t0.
.macro STD_WRITE_ID dst, off, k0, k1, k2, k3, t0
  lddw \t0, \k0
  stxdw [\dst + \off + 0], \t0
  lddw \t0, \k1
  stxdw [\dst + \off + 8], \t0
  lddw \t0, \k2
  stxdw [\dst + \off + 16], \t0
  lddw \t0, \k3
  stxdw [\dst + \off + 24], \t0
.endm

# Convenience key checks for the most common CPI targets. Clobbers r0 and \t0.
.macro STD_REQUIRE_TOKEN_PROGRAM acct, err, t0
  STD_REQUIRE_KEY \acct, ID_TOKEN_0, ID_TOKEN_1, ID_TOKEN_2, ID_TOKEN_3, \err, \t0
.endm

.macro STD_REQUIRE_TOKEN_2022_PROGRAM acct, err, t0
  STD_REQUIRE_KEY \acct, ID_TOKEN_2022_0, ID_TOKEN_2022_1, ID_TOKEN_2022_2, ID_TOKEN_2022_3, \err, \t0
.endm

.macro STD_REQUIRE_ATA_PROGRAM acct, err, t0
  STD_REQUIRE_KEY \acct, ID_ATA_0, ID_ATA_1, ID_ATA_2, ID_ATA_3, \err, \t0
.endm

.macro STD_REQUIRE_INSTRUCTIONS_SYSVAR acct, err, t0
  STD_REQUIRE_KEY \acct, ID_SYSVAR_INSTRUCTIONS_0, ID_SYSVAR_INSTRUCTIONS_1, ID_SYSVAR_INSTRUCTIONS_2, ID_SYSVAR_INSTRUCTIONS_3, \err, \t0
.endm
