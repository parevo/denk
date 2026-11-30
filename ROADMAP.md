# Roadmap

Each phase proceeds only if the previous one justifies it.

- [x] **0 Foundation** — workspace, tests, CI definition, documentation.
- [ ] **1 Network Inspector** — implemented and passing CI. Live capture
  is verified on Wi-Fi on macOS; open until it is on Linux hardware.
- [ ] **2 Protocol intelligence** — DNS and TLS metadata, framing, fixtures.
- [ ] **3 Compatibility core** — adapters and synthetic protocols.
- [ ] **4 Gateway** — forwarding, backpressure, measured latency.
- [x] **5 AoE2 feasibility** — no-go for native macOS ↔ Windows ([decision](docs/decisions/0004-aoe2-official-servers.md)).
- [ ] **6 Integration** — only if feasible and legally permissible.
- [ ] **7 Framework expansion**

Phases 3 and 4 wait for a target whose sessions do not depend on separate
official servers and whose builds simulate identically. Phase 6 does not apply to AoE2:DE
unless the decision changes.
