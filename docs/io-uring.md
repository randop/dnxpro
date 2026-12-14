<!-- coderabbit-ai-generated:v1 -->

# I/O ownership and unsafe boundaries

The reactor holds each network or waiter allocation through the matching completion, including after cancellation. A generation identifies each occupied slot. A short stream write advances the offset and resubmits the remainder before notifying the caller. Teardown drops the ring before the slots and handlers.

`io/sys.rs` owns Linux ABI conversions. Socket address storage is initialized and aligned for either IP family; decoding checks both family and length before reading the typed view. Empty message headers contain null pointers until their backing allocations are attached. Interface enumeration uses the OS list only until `freeifaddrs`; filesystem probes and socket name lookups inspect output only after success. UID, creation mask and errno access stay at this boundary. The control listener temporarily restricts the creation mask, restores it after bind and verifies the socket path before listening.

The address round trip runs under Miri. Kernel operations require Linux integration tests.