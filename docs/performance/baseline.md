# Baseline

Apple M1 Pro, macOS 26.6.2, Rust 1.99.0, 2026-11-30, one run of
`cargo bench -p denk-capture` on a machine in normal use. Criterion estimates
with their confidence bounds:

| Benchmark | Lower | Estimate | Upper |
|---|---:|---:|---:|
| `decode_udp_ipv4` (242-byte packet) | 29.0 ns | 29.5 ns | 30.2 ns |
| `import/read_and_decode_10k` (10,000 packets from memory) | 440 µs | 470 µs | 513 µs |

Both had 8% outliers. These measure parsing only. They exclude disk, connection
tracking, and network, and say nothing about gateway or end-to-end latency.
