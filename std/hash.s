# std.hash — Solana cryptographic hash syscalls (sol_sha256, sol_keccak256,
# sol_blake3), single-slice helpers, and sorted-pair SHA-256 Merkle proof
# verification.

.use std.stack : STD_STACK_ALLOC
.use std.mem : STD_MEMCPY32
.use std.assert : STD_REQUIRE_MEM_EQ32

# Multi-slice hashes: \slices points to \count {ptr, len} entries (16 bytes
# each); writes 32-byte digest to \out. Clobbers r0-r5.
.macro STD_SHA256 slices, count, out
  mov64 r1, \slices
  mov64 r2, \count
  mov64 r3, \out
  call sol_sha256
.endm

.macro STD_KECCAK256 slices, count, out
  mov64 r1, \slices
  mov64 r2, \count
  mov64 r3, \out
  call sol_keccak256
.endm

.macro STD_BLAKE3 slices, count, out
  mov64 r1, \slices
  mov64 r2, \count
  mov64 r3, \out
  call sol_blake3
.endm

# Single-buffer hashes: stage one {ptr, len} slice on std.stack and hash
# \len bytes at \ptr into 32 bytes at \out. Pass \ptr, \len, \out outside
# r0-r3 (or \len as immediate < 2^31). Clobbers r0-r5.
.macro STD_SHA256_1 ptr, len, out
  STD_STACK_ALLOC STD_HASH_SLICE, 16
  stxdw [r10 - STD_HASH_SLICE + 0], \ptr
  mov64 r0, \len
  stxdw [r10 - STD_HASH_SLICE + 8], r0
  mov64 r1, r10
  sub64 r1, STD_HASH_SLICE
  mov64 r2, 1
  mov64 r3, \out
  call sol_sha256
.endm

.macro STD_KECCAK256_1 ptr, len, out
  STD_STACK_ALLOC STD_HASH_SLICE, 16
  stxdw [r10 - STD_HASH_SLICE + 0], \ptr
  mov64 r0, \len
  stxdw [r10 - STD_HASH_SLICE + 8], r0
  mov64 r1, r10
  sub64 r1, STD_HASH_SLICE
  mov64 r2, 1
  mov64 r3, \out
  call sol_keccak256
.endm

.macro STD_BLAKE3_1 ptr, len, out
  STD_STACK_ALLOC STD_HASH_SLICE, 16
  stxdw [r10 - STD_HASH_SLICE + 0], \ptr
  mov64 r0, \len
  stxdw [r10 - STD_HASH_SLICE + 8], r0
  mov64 r1, r10
  sub64 r1, STD_HASH_SLICE
  mov64 r2, 1
  mov64 r3, \out
  call sol_blake3
.endm

# Verify a sorted-pair SHA-256 Merkle proof:
#   - \root_ptr:  pointer to 32-byte expected Merkle root
#   - \leaf_ptr:  pointer to 32-byte leaf hash
#   - \proof_ptr: pointer to \proof_len consecutive 32-byte sibling hashes
#   - \proof_len: number of sibling hashes (register or immediate < 2^31)
#   - \err:       exit code on verification failure
#
# At each level, compares current hash and sibling lexicographically (unsigned
# bytes) and hashes min || max with sol_sha256. Allocates 88 bytes on
# std.stack; preserves r6-r9. Pass pointer/length arguments outside r0-r1
# (e.g. r6-r9). Clobbers r0-r5.
#
# SECURITY: leaves are NOT domain-separated here (no 0x00/0x01 node prefix).
# Callers must hash raw leaf payloads with a distinct prefix (or enforce fixed
# proof depth / non-32-byte leaf preimages) so an internal node cannot be
# submitted as a forged leaf.
.macro STD_MERKLE_VERIFY_SHA256 root_ptr, leaf_ptr, proof_ptr, proof_len, err
  STD_STACK_ALLOC STD_MERKLE_CUR, 32
  STD_STACK_ALLOC STD_MERKLE_SLICES, 32
  STD_STACK_ALLOC STD_MERKLE_STATE, 24

  stxdw [r10 - STD_MERKLE_STATE + 0], \root_ptr
  stxdw [r10 - STD_MERKLE_STATE + 8], \proof_ptr
  mov64 r0, \proof_len
  stxdw [r10 - STD_MERKLE_STATE + 16], r0

  mov64 r1, r10
  sub64 r1, STD_MERKLE_CUR
  STD_MEMCPY32 r1, 0, \leaf_ptr, 0, r0

  stdw [r10 - STD_MERKLE_SLICES + 8], 32
  stdw [r10 - STD_MERKLE_SLICES + 24], 32

std_merkle_loop_\@:
  ldxdw r0, [r10 - STD_MERKLE_STATE + 16]
  jeq r0, 0, std_merkle_check_\@
  sub64 r0, 1
  stxdw [r10 - STD_MERKLE_STATE + 16], r0

  mov64 r1, r10
  sub64 r1, STD_MERKLE_CUR
  ldxdw r2, [r10 - STD_MERKLE_STATE + 8]
  mov64 r0, r2
  add64 r0, 32
  stxdw [r10 - STD_MERKLE_STATE + 8], r0

  # Byte-0 fast path resolves 255/256 random hash comparisons without loop setup
  ldxb r4, [r1 + 0]
  ldxb r5, [r2 + 0]
  jlt r4, r5, std_merkle_cur_first_\@
  jgt r4, r5, std_merkle_sib_first_\@
  mov64 r3, 1
std_merkle_cmp_\@:
  mov64 r4, r1
  add64 r4, r3
  ldxb r4, [r4 + 0]
  mov64 r5, r2
  add64 r5, r3
  ldxb r5, [r5 + 0]
  jlt r4, r5, std_merkle_cur_first_\@
  jgt r4, r5, std_merkle_sib_first_\@
  add64 r3, 1
  jlt r3, 32, std_merkle_cmp_\@

std_merkle_cur_first_\@:
  stxdw [r10 - STD_MERKLE_SLICES + 0], r1
  stxdw [r10 - STD_MERKLE_SLICES + 16], r2
  ja std_merkle_hash_\@

std_merkle_sib_first_\@:
  stxdw [r10 - STD_MERKLE_SLICES + 0], r2
  stxdw [r10 - STD_MERKLE_SLICES + 16], r1

std_merkle_hash_\@:
  mov64 r3, r1
  mov64 r1, r10
  sub64 r1, STD_MERKLE_SLICES
  mov64 r2, 2
  call sol_sha256
  ja std_merkle_loop_\@

std_merkle_check_\@:
  ldxdw r2, [r10 - STD_MERKLE_STATE + 0]
  mov64 r3, r10
  sub64 r3, STD_MERKLE_CUR
  STD_REQUIRE_MEM_EQ32 r2, 0, r3, 0, \err, r1
.endm
