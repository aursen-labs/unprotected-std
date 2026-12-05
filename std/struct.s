# std.struct — assembly-time field offset builder for account and instruction
# data layouts. Pure .equ: zero bytes, zero CU.
#
#   STD_STRUCT_BEGIN
#     STD_FIELD VAULT_DISC,  1
#     STD_FIELD VAULT_OWNER, 32
#     STD_FIELD VAULT_BUMP,  1
#   STD_STRUCT_END VAULT_SIZE
#
# Or start at a nonzero base (e.g. ACCT_DATA, or 1 after a u8 discriminator):
#
#   STD_STRUCT_BEGIN_AT ACCT_DATA
#     STD_FIELD VAULT_DISC_AT,  1
#     STD_FIELD VAULT_OWNER_AT, 32
#     STD_FIELD VAULT_BUMP_AT,  1
#   STD_STRUCT_END VAULT_END_AT
#
# Use STD_FIELD_ALIGNED for aligned structs (e.g. C / bytemuck layouts).
# One operator per .equ — see the evaluator note in std/stack.s.

.equ STD_STRUCT_OFF, 0

.macro STD_STRUCT_BEGIN
  .equ STD_STRUCT_OFF, 0
.endm

.macro STD_STRUCT_BEGIN_AT base
  .equ STD_STRUCT_OFF, \base
.endm

.macro STD_FIELD name, size
  .equ \name, STD_STRUCT_OFF
  .equ STD_STRUCT_OFF, STD_STRUCT_OFF + \size
.endm

# Round STD_STRUCT_OFF up to a multiple of \align (positive integer), assign
# \name, and advance by \size.
.macro STD_FIELD_ALIGNED name, size, align
  .equ STD_STRUCT_PAD, \align - 1
  .equ STD_STRUCT_OFF, STD_STRUCT_OFF + STD_STRUCT_PAD
  .equ STD_STRUCT_OFF, STD_STRUCT_OFF / \align
  .equ STD_STRUCT_OFF, STD_STRUCT_OFF * \align
  .equ \name, STD_STRUCT_OFF
  .equ STD_STRUCT_OFF, STD_STRUCT_OFF + \size
.endm

.macro STD_STRUCT_END size_name
  .equ \size_name, STD_STRUCT_OFF
.endm
