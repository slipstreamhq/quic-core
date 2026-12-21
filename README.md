# quic-core

Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, sans-IO **QUIC v1 (RFC 9000 / 9001 / 9002)** and **HTTP/3 (RFC 9114 / 9204)** protocol core for bare-metal unikernels and thread-per-core runtimes.

## Features

- **Zero OS calls & zero C dependencies:** Driven strictly by caller-supplied monotonic microsecond timestamps (`u64`) and UDP datagram slices.
- **RFC 9001 `#![no_std]` TLS 1.3 handshake:** Built-in Server and Client QUIC-TLS 1.3 handshake (`X25519`, `Ed25519`, HelloRetryRequest fallback for post-quantum clients, Initial/Handshake/1-RTT packet + header protection, 1-RTT KeyUpdate).
- **Pluggable hardware crypto (`QuicCryptoProvider`):** Pure-Rust constant-time software defaults (`SoftQuicCryptoProvider`), ready to plug into hardware AES-NI / PCLMULQDQ / AVX2 / SHA-NI (`x86_64`) and ARMv8 AES / PMULL / SHA2 (`aarch64`) kernels.
- **RFC 9002 + RFC 9438 CUBIC:** Integer CUBIC congestion control (zero floating-point libm), burst pacing, packet/time-threshold loss detection, and PTO probes.
- **Per-core RSS CID encoding:** `Cid::encode_rss` / `Cid::decode_rss` embed `(core_id, slot)` into server Connection IDs for lock-free thread-per-core demultiplexing.
- **RFC 9114 HTTP/3 + Static QPACK (`h3` feature):** Control + QPACK streams, `SETTINGS` / `HEADERS` / `DATA` framing, and full RFC 7541 Appendix B Huffman decoding.

## Verification

```bash
cargo test --no-default-features --features h3
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
```

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
