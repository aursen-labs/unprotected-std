# std.str — byte strings in .rodata with an assemble-time length.
#
#   .rodata
#     DEF_STR msg, "hello"
#
# defines `msg` at the first byte and `msg_end` one past the last, so
# `msg_end - msg` is the length as a constant:
#
#   lddw r1, msg
#   mov64 r2, msg_end - msg
#   call sol_log_

.macro DEF_STR name, text
  \name:
    .ascii \text
  \name\()_end:
.endm
