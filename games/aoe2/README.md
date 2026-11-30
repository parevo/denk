# Age of Empires II: DE research

**Status: server names recorded on one Mac and one Windows PC; they differ.
Replays from the other backend desync on macOS.**
See [findings](findings) and the [decision](../../docs/decisions/0004-aoe2-official-servers.md). Background, open questions, and
rules are in [docs/research/aoe2.md](../../docs/research/aoe2.md).

| Path | Content |
|---|---|
| [scenarios.txt](scenarios.txt) | Scenario names accepted by the capture script |
| [findings/TEMPLATE.md](findings/TEMPLATE.md) | Format for recording a result |
| `/captures/` | Local recordings, ignored by Git. Never publish them |

## Recording

Close other network applications first: without a filter, everything on the
interface is recorded. Start recording before performing the action.

macOS and Linux, from the repository root:

```sh
cargo build --release
scripts/capture-scenario.sh macos lan-host 1 en0 --duration 60
```

This writes `captures/aoe2/macos/lan-host-1.pcap`. Arguments after the interface
go to `denk capture`.

Windows, with Wireshark installed (this command has not been tested by the project):

```bat
dumpcap -i Ethernet -a duration:60 -w windows-lan-host-1.pcapng
```

Record every scenario three times on each platform, then compare:

```sh
target/release/denk compare captures/aoe2/macos/lan-host-1.pcap windows-lan-host-1.pcapng
```

Start with `idle` and `lobby-create`: they address the open question of which
servers each platform uses. `idle`, recorded without the game, shows what to disregard.
