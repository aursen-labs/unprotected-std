# std — the whole library. `.use std.lib` pulls everything; prefer naming the
# modules you actually want, so the unused-import warning can do its job.

.use std.input
.use std.error
.use std.assert
.use std.cpi
