# Servers contacted by the native macOS build

- **Question:** which online services the macOS build uses (6), and LAN behavior (1)
- **Date:** 2026-11-30
- **Build:** Feral 1.3 (493785.110040), Steam build 26272505, arm64 only;
  macOS 26.6.2 on Apple M1 Pro, Wi-Fi. Game version 101.103.57257.0, read afterwards
  from the executable and the local files of the game.
- **Runs:** one of each recording
- **Denk commit:** `feat/server-names` branch for server names; `feat/doctor` branch for the UDP recording

## Observed

### Server names

`lobby-create`, filter `tcp port 443 or udp port 53`, 240 seconds, started before
Steam and the game. 7,569 packets, 85 TCP connections. Names come from the
clear-text TLS server name; nothing was decrypted. Times are first contact.

| Time | Server name | Connections | Attribution |
|---:|---|---:|---|
| 20 s | `u1.feralinteractive.com` | 2 | Game process |
| 22 s | `support.feralinteractive.com` | 2 | Name and timing only |
| 26 s | `title.mgt.xboxlive.com` | 1 | Game process, earlier run |
| 26 s | `api.ageofempires.com` | 2 | Game process |
| 27 s | `arthurlive-release1-api.worldsedgelink.com` | 4 | Game process |
| 29 s | `1db738.playfabapi.com` | 2 | Name and timing only |
| 37 s | `cdn.ageofempires.com` | 1 | Name and timing only |
| 40 s | `westus.tts.speech.microsoft.com` | 1 | Game process |
| 74 s | `c1.feralinteractive.com` | 1 | Game process |

"Game process" means that the OS listed a socket of the game to the same address.
PlayFab and `cdn.ageofempires.com` shared an address, so the socket seen there
cannot be assigned to one of them.

### Local network

- The game process had UDP port 9999 open on all IPv4 interfaces.
- A 60-second UDP recording with the game open had no packet on port 9999.
- The operator reports that the Create Lobby server list offers no LAN entry.
  No LAN lobby was therefore created, and the recording says nothing about what
  hosting one would send. It is stored under a `lan-host` name that does not fit.

## Assumed

- The `arthurlive-release1-api` host handles login and lobbies, judging by its name
  and by four connections over the session. Reading the content would be needed
  to confirm it, and is out of bounds.
- `1db738` is a PlayFab title ID, following PlayFab's documented host format.
- The macOS build is not an entirely separate Feral system, since it contacts
  World's Edge and Microsoft hosts. A different host name on Windows would not by
  itself prove separate backends: `release1` could name a platform or a release.

## Limitations

- One machine, one run, no Windows data. Nothing here shows whether the backends
  are shared or why crossplay is unavailable.
- Other applications were running; unrelated hosts were excluded by name and timing.
- The lobby was created by the operator; the recording itself cannot confirm it.
- UDP was recorded in a different session and only DNS was recorded in this one,
  so game and relay traffic over UDP, including QUIC, is not covered.
