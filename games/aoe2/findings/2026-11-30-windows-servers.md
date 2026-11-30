# Servers contacted by the Windows build, compared with macOS

- **Question:** 6, whether both platforms use the same hosts
- **Date:** 2026-11-30
- **Build:** Windows file version 101.103.57257.0. The in-game version of the
  [macOS build](2026-11-30-macos-servers.md) was not recorded, so whether the two
  are the same game version is unknown.
- **Runs:** one, on one PC, by a consenting participant, on another network
- **Method:** `scripts/windows/denk-sunucu-kontrol.bat`, five minutes: game-related
  names in the Windows DNS cache, and remote addresses of the game's connections

## Observed

| Role by name | macOS | Windows |
|---|---|---|
| World's Edge API | `arthurlive-release1-api.worldsedgelink.com` | `pb-live-release6-api.worldsedgelink.com` |
| PlayFab | `1db738.playfabapi.com` | `5f5b4.playfabapi.com` |
| Age of Empires API | `api.ageofempires.com` | Same name and address |
| Xbox title management | `title.mgt.xboxlive.com` | Same name and address |
| Feral | Three hosts | None seen |

The two World's Edge hosts had different addresses, and on each platform the game
process itself held a connection to its own host's address. The Windows game also
held connections to the addresses of the Age of Empires and Xbox title management
hosts. Its PlayFab host shared an address with `cdn.ageofempires.com`, so that
connection cannot be assigned to one of them.

The Windows host is not the `arthurlive-api` host that a forum post names for
Windows. The reason is unknown.

## Assumed

- The different PlayFab hosts mean different title IDs. Microsoft describes a
  title as "an isolated PlayFab resource for a game or game environment", while
  player identity can be shared between titles of one namespace. [1]
- Lobbies of one platform are therefore probably not visible on the other.
  Whether lobbies live in PlayFab or in the World's Edge API is unknown.
- `release1` and `release6` may be deployment or version labels. A difference in
  game version could explain different World's Edge hosts, and would be a weaker
  explanation for different PlayFab titles.

[1]: https://learn.microsoft.com/en-us/xbox/playfab/live-service-management/game-configuration/entities/available-built-in-entity-types

## Limitations

- One run per platform, with different methods. The Windows DNS cache covers the
  whole PC, and a name missing from it proves nothing.
- Entry points were compared, not services: the operators could connect both
  behind them, and nothing seen from outside can exclude that.
- Nothing is known about the simulations.
