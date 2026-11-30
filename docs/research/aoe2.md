# Age of Empires II: DE, macOS ↔ Windows

**Conclusion:** on current evidence, Denk cannot connect macOS and Windows players
natively ([decision](../decisions/0004-aoe2-official-servers.md)).
The builds use different servers, and replays from the other backend desync on macOS.
Based on few runs. Last reviewed 2026-12-01.

## Observed by Denk

On one Mac, in one run ([details](../../games/aoe2/findings/2026-11-30-macos-servers.md)):

1. The native build contacts `arthurlive-release1-api.worldsedgelink.com`, as
   well as Age of Empires, PlayFab (`1db738`), Xbox Live, and Feral hosts.
2. It listens on UDP port 9999. The operator found no LAN entry when creating a lobby.

3. On one Windows PC, the game contacts `pb-live-release6-api.worldsedgelink.com`
   and PlayFab `5f5b4` instead, with the Age of Empires and Xbox title management
   hosts in common ([details](../../games/aoe2/findings/2026-11-30-windows-servers.md)).

This matches the macOS half of reports 3 and 4 below. The host seen on Windows is
not the one report 3 names, but it does differ from the macOS one.

## Reported by others, not verified by Denk

1. A player quotes an Age of Empires Support email saying crossplay is not
   available for the Mac version and that there are currently no plans for it. [1]
2. The same player reports the same build number (101.103.57257.0) on both platforms. [1]
3. They report different service hosts, and Feral-specific authentication on
   macOS, and infer that separation happens in the backend. [1]
4. They report that the Windows LAN host broadcasts 56 bytes to UDP port 9999
   about every 10 seconds, and that the Mac game listens on that port but shows
   no game, although a packet capture shows the broadcasts arriving at the Mac. [1]
5. A player relays that Feral said crossplay is possible only among Mac users. [2]

We found no official technical explanation. The replay test shows a divergence
but not its cause; floating-point differences remain speculation.

[1]: https://forums.ageofempires.com/t/mac-mac-version-cannot-play-with-windows-at-all-not-even-on-lan-and-buyers-are-not-told-before-purchase/290942
[2]: https://forums.ageofempires.com/t/crossplay-in-macos-version/286450

## What this implies if true

Online play may be out of reach: bridging separate authenticated backends would
need their operators' cooperation, and bypassing authentication is outside
Denk's boundaries. LAN play looked more promising, but the macOS build appears to offer no
way to host it, and report 4 suggests that it ignores Windows hosts. Even with a
shared session, matching build numbers do not prove matching simulations.

Windows was seen contacting different World's Edge and PlayFab hosts. Only the
operators can change that, and Denk does not attempt to circumvent it. Replacing the official servers with private
ones raises authentication and licensing questions that need legal advice, and
preferably the publisher's permission, before any work starts.

## Open questions

| # | Question | Evidence needed |
|---|---|---|
| 1 | Can the Mac build host or join LAN games at all? | Screenshots of both server lists |
| 2 | Why does the Mac not show a Windows LAN game whose broadcasts reportedly arrive? | Capture of both on one network |
| 3 | Are LAN sessions authenticated by a backend? | LAN captures, with and without internet |
| 4 | Is gameplay traffic encrypted? | Same-platform match capture |
| 5 | Why do the simulations differ? | SHA-1 of `empires2_x2_p1.dat` on Windows; more replays ([finding](../../games/aoe2/findings/2026-12-01-simulation.md)) |
| 6 | Are the differing hosts stable across runs, machines, and stores? | Repeated runs with versions noted |

## Method

Use lawfully obtained copies, your own machines, and consenting participants.
Do not modify the game, intercept TLS, or use others' accounts. Before starting,
check the applicable license terms and obtain legal advice where needed.

Follow the [recording procedure](../../games/aoe2/README.md): one capture per
scenario and platform, three runs each, to separate behavior from noise.

Keep captures private; publish only
reviewed, anonymized exports. Label every finding observed, reported, or assumed.
