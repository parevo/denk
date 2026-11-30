# Age of Empires II: DE, macOS ↔ Windows

**Conclusion so far: none.** Denk has observed no game traffic. Last reviewed 2026-11-30.

## Reported by others, not verified by Denk

1. A player quotes an Age of Empires Support email saying crossplay is not
   available for the Mac version and that there are currently no plans for it. [1]
2. The same player reports the same build number (101.103.57257.0) on both platforms. [1]
3. They report different service hosts, and Feral-specific authentication on
   macOS, and infer that separation happens in the backend. [1]
4. They report that the Windows LAN host broadcasts 56 bytes to UDP port 9999
   about every 10 seconds, and that the Mac game listens on that port but shows
   no game. [1]
5. A player relays that Feral said crossplay is possible only among Mac users. [2]

We found no official technical explanation. Claims about simulation or
floating-point differences are speculation.

[1]: https://forums.ageofempires.com/t/mac-mac-version-cannot-play-with-windows-at-all-not-even-on-lan-and-buyers-are-not-told-before-purchase/290942
[2]: https://forums.ageofempires.com/t/crossplay-in-macos-version/286450

## What this implies if true

Online play may be out of reach: bridging separate authenticated backends would
need their operators' cooperation, and bypassing authentication is outside
Denk's boundaries. LAN play is the more promising question, because discovery
may not depend on a backend. Even then, matching build numbers do not prove
matching simulations.

## Open questions

| # | Question | Evidence needed |
|---|---|---|
| 1 | Does a Mac LAN host broadcast like a Windows one? | Discovery captures of both |
| 2 | Does the broadcast reach the Mac, or does a firewall or macOS local-network permission stop it? | Capture on the Mac |
| 3 | Are LAN sessions authenticated by a backend? | LAN captures, with and without internet |
| 4 | Is gameplay traffic encrypted? | Same-platform match capture |
| 5 | Are the simulations identical? | Needs a joint session; may be untestable |

## Method

Use lawfully obtained copies, your own machines, and consenting participants.
Do not modify the game, intercept TLS, or use others' accounts. Before starting,
check the applicable license terms and obtain legal advice where needed.

Record each step separately on each platform, starting before the action: launch,
main menu, multiplayer menu, LAN discovery, hosting, joining, readiness, match
start, gameplay, match end, disconnect, reconnect. Repeat three times to separate
behavior from noise.

```sh
sudo denk capture -i en0 -w mac-lan-host-1.pcap --duration 60
denk compare mac-lan-host-1.pcap windows-lan-host-1.pcap
```

Record Windows with Wireshark or `dumpcap`. Keep captures private; publish only
reviewed, anonymized exports. Label every finding observed, reported, or assumed.
