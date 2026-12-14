# D-23 — HTTP server: hyper 1.x; executor migration tracked

Context: rev3 section 12.2 specifies hyper (`http1` + `server`) on the
project's own single-threaded io_uring executor (`src/io/exec.rs`) with
hand-written `hyper::rt` Read/Write/Timer adapters, no tokio runtime and no
`hyper-util`.
Decision: hyper 1.x is the HTTP server (chosen over an own `httparse`
parser). Current shipped `dnxapi` runs hyper connections on tokio via
`hyper-util` adapters; that is a documented interim deviation (see
`docs/io-uring.md`), confined to `dnxapi`. The executor migration (buffers
in the reactor slab, cancel-on-drop, slot freed on CQE) is the Phase 1/2
gate before the syscall-allowlist claim extends to `dnxapi`.
