# Crossplay request (draft, not sent)

Post by hand to the Age of Empires forum, or send to Age of Empires Support and
Feral Interactive Support.

---

**Title:** [Mac] Replays from Windows matches go out of sync at the same build (188329)

Hello,

I play the native macOS version (Steam, Feral 1.3, Apple M1 Pro, macOS 26.6.2) and
would like to play with friends on Windows. I understand that crossplay is not
available and that there are currently no plans for it. While looking into why, I
found something reproducible that may help you.

**Steps to reproduce**

1. On the macOS version, build 188329 (101.103.57257.0), download the public replay
   of ranked match 523158103 or 523154881 (both build 188329).
2. Put it in the savegame folder and open it under Load Game > Replays.

**Result**

- 523158103 (Atacama): "Out of sync replaying game", worldtime 94796
- 523154881 (Arabian Desert): "Out of sync replaying game", worldtime 45877

Both times are sync checkpoints stored in the recordings. The earlier checkpoints
raised no error. A skirmish recorded on the same Mac, with the same mods enabled
(map scripts and a menu background only), replays to the end.

So the macOS build does not appear to reproduce matches from the other platform at
the same build number. I have not played these files on Windows for comparison.
SHA-1 of my `empires2_x2_p1.dat`: `6a573ddbf623db74279aa45fbb738728790f4568`

The two versions also contact different services (macOS:
arthurlive-release1-api.worldsedgelink.com; Windows:
pb-live-release6-api.worldsedgelink.com), as seen from host names only.

**Questions**

1. Is this divergence known, and is it caused by game data or by the simulation?
2. If it were fixed, would private, unranked, password-protected lobbies between
   macOS and Windows be possible?
3. Until then, could store pages state that macOS plays only with macOS?

I am happy to test builds or provide the recordings. Thank you.
