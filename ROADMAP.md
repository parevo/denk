# Roadmap

Each phase proceeds only if the previous one justifies it.

- [x] **0 Foundation** — workspace, tests, CI definition, documentation.
- [ ] **1 Network Inspector** — implemented and passing CI. Live capture
  is verified on Wi-Fi on macOS; open until it is on Linux hardware.
- [ ] **2 Protocol intelligence** — DNS and TLS metadata, framing, fixtures.
- [ ] **3 Compatibility core** — adapters and synthetic protocols.
- [ ] **4 Gateway** — forwarding, backpressure, measured latency.
- [ ] **5 AoE2 feasibility** — a documented go or no-go decision.
- [ ] **6 Integration** — only if feasible and legally permissible.
- [ ] **7 Framework expansion**

Reported evidence suggests AoE2:DE may be blocked by separate backends rather
than by packet formats ([notes](docs/research/aoe2.md)). The capture work of
phase 5 should therefore run before investing in phases 3 and 4.
