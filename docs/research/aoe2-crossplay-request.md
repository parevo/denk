# Crossplay request (draft, not sent)

Post by hand to the Age of Empires forum, or send to Age of Empires Support and
Feral Interactive Support. Fill in the macOS in-game version first.

---

**Title:** macOS ↔ Windows crossplay in AoE2:DE: could you share what blocks it?

Hello,

I play AoE2:DE on an Apple Silicon Mac (native version, Steam) and would like to
play with friends on Windows. Support has been quoted here as saying that
crossplay is not available and that there are currently no plans for it.

To understand the situation I looked, without decrypting traffic or modifying the
game, at which servers each version contacts (one Mac, one Windows PC, 30 November
2026):

- macOS (Feral 1.3, Steam build 26272505, in-game version ____):
  arthurlive-release1-api.worldsedgelink.com and PlayFab host 1db738
- Windows (file version 101.103.57257.0):
  pb-live-release6-api.worldsedgelink.com and PlayFab host 5f5b4
- Both: the same api.ageofempires.com and title.mgt.xboxlive.com hosts

It appears that the two versions use separate game services. I may be wrong, as I
can only see host names, from a single run on each.

My questions:

1. Are the services separate by design, and is that the reason for no crossplay?
2. Do both versions produce identical simulation results, or would crossplay
   desync today?
3. If full crossplay is not planned, would private, unranked, password-protected
   lobbies between macOS and Windows be possible?
4. Could store pages state that the macOS version plays only with macOS?

I am happy to test builds or provide more detail. Thank you.
