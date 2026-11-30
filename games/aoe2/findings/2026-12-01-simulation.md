# Replays recorded on the other backend desync on macOS

- **Question:** 5, whether the simulations are identical
- **Date:** 2026-12-01
- **Build:** native macOS build 188329 (101.103.57257.0), Apple M1 Pro, macOS 26.6.2
- **Runs:** two downloaded replays, opened once each; one control match

## Method

AoE2:DE replays store commands, and playing one recomputes the match. They also
store checkpoints, about every 6.5 seconds in the parts examined, with a checksum
and per-player totals calculated by the recording client. Playback stops with an
error when the local result differs.

Two ranked 1v1 replays of the same build were obtained from the public replay
download of the game. Checkpoints were read with the `mgz` 1.8.51 parser, whose
field meanings are partly guesses. Replay files are not part of this repository.

## Observed

| Recording | Map | Checkpoints before the error | Result on macOS |
|---|---|---|---|
| Match 523158103 | Atacama | 52.000, 81.796, 88.296 s | Out of sync at 94.796 s |
| Match 523154881 | Arabian Desert | 19.877, 26.377, 32.877, 39.377 s | Out of sync at 45.877 s |
| Control: skirmish against the AI, recorded on the same Mac, 187 s, 22 checkpoints | Not recorded | All | Played to the end |

- The dialog reads "Out of sync replaying game. This is usually caused by
  incompatible game version or data being used. Replaying stopped." The world time
  it shows equals a checkpoint of the recording to the millisecond, in both cases.
- All three recordings carry build number 188329.
- At the second failure the displayed player had 450 resources in total on macOS,
  the value stored in the recording for that checkpoint. The divergence was not
  visible in that total.
- The result of the control was reported by the operator. Two mods were enabled in
  all runs; they contain random-map scripts for other maps and menu images, and no
  unit data, scripts, or AI files.
- SHA-1 of the macOS `empires2_x2_p1.dat`: `6a573ddbf623db74279aa45fbb738728790f4568`

## Assumed

- The recordings come from Windows or Xbox clients, because the matches are from a
  service the macOS build does not use, and the players have Steam identities,
  which points to Windows. The files do not state the platform.
- Earlier checkpoints matched, since playback did not stop at them.
- The same commands lead to different state on macOS and Windows. Possible causes,
  not distinguished here: differing game data, differing floating-point results
  between ARM64 and x86-64, or other platform-specific code.
- A live match relies on the same agreement and would desync early. The
  documentation of ageServer, a third-party server, says the same about native
  macOS against Windows. [1]

[1]: https://github.com/luskaner/ageServer/wiki/Troubleshooting

## Limitations

- One Mac and two foreign replays. They were not played on Windows for comparison.
- The control was single-player and short, and did not cover the same maps.
- The Windows data file has not been compared; matching hashes would rule out one
  of the causes.
