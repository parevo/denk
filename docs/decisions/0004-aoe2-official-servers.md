# 4. Do not build an AoE2:DE bridge for the official servers

**Status:** Accepted

**Context:** The purpose of phase 5 is a feasibility decision. Observed on one machine
per platform, the native macOS and Windows builds use different World's Edge hosts
and different PlayFab hosts, at the same game version 101.103.57257.0 ([finding](../../games/aoe2/findings/2026-11-30-windows-servers.md)).
Sessions are created by those services. The macOS build was reported to offer no
LAN entry, so no server-independent path is known.

**Decision:** Do not build adapters or a gateway for AoE2:DE on the official
servers. Ask the operators instead ([request](../research/aoe2-crossplay-request.md)).

**Alternatives:**

- *Translate packets between clients:* does not create a session that both
  services accept.
- *Present one platform's client as the other's:* circumvents authentication and
  access control, which Denk excludes.
- *Private replacement servers:* would replace the game's login and needs legal
  advice, and preferably the publisher's permission. Not started.

**Consequences:** Phases 3 and 4 wait for a target that justifies them. The
decision rests on little data and is reconsidered if repeated runs
contradict it, if the operators enable crossplay or provide an
authorized interface, or if a server-independent mode turns out to exist. It says
nothing about other games.
