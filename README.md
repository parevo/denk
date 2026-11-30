<p align="center"><img src="assets/logo.svg" width="96" alt="Denk logo"></p>

# Denk

**Different Platforms. One Game.**

[![CI](https://github.com/parevo/denk/actions/workflows/ci.yml/badge.svg)](https://github.com/parevo/denk/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Denk is an open-source Rust networking interoperability project exploring how
incompatible multiplayer game platforms can communicate through an independent,
high-performance compatibility layer.

## Why

Two builds of the same game may be unable to play together because they use
different backends, authentication, matchmaking, protocols, versions, or
simulations. Each is a different problem, and some may have no acceptable
solution. Denk starts by finding out which one applies, from evidence.

## Status

Phase 1: **Network Inspector**, experimental, version 0.1.0, unreleased.

| Component | Status |
|---|---|
| PCAP and PCAPNG import | Implemented |
| TCP and UDP connection tracking, timelines | Implemented |
| Capture comparison, JSON export, anonymization | Implemented |
| Live capture (macOS, Linux) | Implemented; loopback verified in CI, Wi-Fi verified on one Mac |
| AoE2 recording procedure and script | In use; first macOS recordings made |
| Payload and protocol decoding | Not started |
| Compatibility layer, gateway | Not started; depends on research |

| Target | Status |
|---|---|
| Inspector on macOS | Development platform; tested in CI (ARM64, x86_64) |
| Inspector on Linux | Built and tested in CI (x86_64, ARM64) |
| Inspector on Windows | File import only; tested in CI (x86_64) |
| AoE2:DE macOS ↔ Windows | **Not supported**; not feasible natively on current evidence. See [research notes](docs/research/aoe2.md) |

Known limitations: payloads are not decoded beyond TLS SNI and DNS answers, QUIC
and encrypted DNS names are not read, TLS Encrypted ClientHello hides the real name, IP fragments are not reassembled,
tunnels are not unwrapped, and TCP retransmissions are counted as payload.

## Architecture

```mermaid
flowchart LR
  F[PCAP / PCAPNG file] --> C[denk-capture]
  N[Network interface] --> C
  C --> I[denk-inspector]
  I --> L[denk-cli]
  I -.-> P[Protocol research - proposed]
  P -.-> G[Compatibility and gateway - proposed]
```

Solid parts exist; dashed parts are proposals. See the
[overview](docs/architecture/overview.md) and [decisions](docs/decisions).

Built with Rust, [etherparse](https://crates.io/crates/etherparse) (headers),
libpcap (live capture), and clap (CLI).

## Build

Requires [rustup](https://rustup.rs). Linux also needs `libpcap-dev`; macOS
includes libpcap. To build without libpcap, add `--no-default-features`.

```sh
git clone https://github.com/parevo/denk
cd denk
cargo build --release
```

## Quick start

Generate synthetic captures and inspect them. No network access is needed.

```sh
mkdir -p target/demo
cargo run --example make_demo -- target/demo
cargo run -- summary target/demo/demo-a.pcap
cargo run -- compare target/demo/demo-a.pcap target/demo/demo-b.pcap
```

The second command prints:

```text
Start            2023-11-14T22:13:20.015000000Z
End              2023-11-14T22:13:20.390000000Z
Duration         375.000 ms
Packets          12
TCP connections  1
UDP flows        1
```

## Usage

| Command | Purpose |
|---|---|
| `denk doctor` | Check readiness to record: interface, VPN, permission, LAN port |
| `denk interfaces` | List capture interfaces |
| `denk capture -i en0 -w new.pcap -f "udp" --duration 60` | Record traffic |
| `denk summary FILE` | Totals and time range |
| `denk connections FILE` | Connections and flows |
| `denk servers FILE` | Contacted servers by name, from clear-text TLS SNI and DNS |
| `denk packets FILE` | Packet timestamps, sizes, and flags, by connection |
| `denk timeline FILE --id 0` | One connection, packet by packet |
| `denk compare A B [--by endpoint\|name] [--json]` | Differences by service |
| `denk export FILE [--anonymize] [-o OUT]` | JSON for research |

Capture only traffic you are authorized to observe. Live capture usually needs
`sudo`. Capture files contain payloads and may contain credentials: never share
them. Anonymized exports contain no addresses, server names, or payloads, but ports, sizes,
and timing remain and can still be identifying.

## Research

Denk's first target is Age of Empires II: DE. Whether macOS and Windows can play
together was the question. In one run on each, at the same game version, the two builds used different game
servers and PlayFab titles. Replays from the other backend also went out of sync on
macOS, so no network layer can bridge them ([decision](docs/decisions/0004-aoe2-official-servers.md)).
[games/aoe2](games/aoe2/README.md) describes how to record scenarios;
[docs/research/aoe2.md](docs/research/aoe2.md) separates what is reported from
what is known. **Next milestone:** compare the game data of both builds, and choose a next target.

## Performance

[Baseline measurements and method](docs/performance/baseline.md). There is no
gateway yet, so Denk makes no latency claims.

## Project

[Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) ·
[Governance](GOVERNANCE.md) · [Support](SUPPORT.md) ·
[Security](SECURITY.md) · [Changelog](CHANGELOG.md)

## Disclaimer

Denk is independent and is not affiliated with Microsoft, Xbox Game Studios,
Forgotten Empires, World's Edge, Feral Interactive, or any other referenced
publisher or developer. Trademarks belong to their respective owners. Denk
contains no game code or assets and does not bypass DRM, authentication,
encryption, or access controls. Its license grants no rights to third-party
software or protocols.

## License

[Apache-2.0](LICENSE)

---

Denk — Different Platforms. One Game.
