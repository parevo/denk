# 4. Do not build an AoE2:DE macOS ↔ Windows bridge

**Status:** Accepted

**Context:** The purpose of phase 5 is a feasibility decision. Observed on one machine
per platform, the native macOS and Windows builds use different World's Edge hosts
and different PlayFab hosts, at the same game version 101.103.57257.0 ([finding](../../games/aoe2/findings/2026-11-30-windows-servers.md)).
Sessions are created by those services. Independently of servers, two replays
recorded on the other backend went out of sync on macOS at the same build, while a
replay recorded on the Mac played to the end
([finding](../../games/aoe2/findings/2026-12-01-simulation.md)). An earlier version
of this record said that no server-independent path was known. That was wrong:
third-party servers exist, but they cannot help if the simulations differ.

**Decision:** Do not build adapters, a gateway, or a session server for native
macOS ↔ Windows play in AoE2:DE. Ask the operators instead ([request](../research/aoe2-crossplay-request.md)).

**Alternatives:**

- *Translate packets between clients:* does not create a session that both
  services accept.
- *Present one platform's client as the other's:* circumvents authentication and
  access control, which Denk excludes.
- *Network-level changes of any kind:* cannot make two simulations agree.
- *Modifying the game or its data:* excluded by the project rules.
- *Private replacement servers:* would replace the game's login and needs legal
  advice, and preferably the publisher's permission. Not started.

**Consequences:** Phases 3 and 4 wait for a target that justifies them. The
decision rests on little data and is reconsidered if repeated runs
contradict it, if a comparison shows that only the game data differs and the
operators align it, if the operators enable crossplay or provide an
authorized interface, or if a server-independent mode turns out to exist. It says
nothing about other games.
