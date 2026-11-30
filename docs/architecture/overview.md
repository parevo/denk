# Architecture

| Crate | Responsibility |
|---|---|
| `denk-capture` | Read and write capture files, capture live, decode headers |
| `denk-inspector` | Track connections, compare captures, build exports |
| `denk-cli` | The `denk` command |

Packets stream through one reused buffer and are decoded in place. The tracker
keeps metadata only. Payloads are examined for clear-text server names (TLS SNI, DNS
answers); at most 16 KiB of a connection is held until its name is found. Analysis is
single-threaded and synchronous ([ADR 2](../decisions/0002-synchronous-inspector.md)).

## Tracking rules

- A connection is a protocol and an unordered pair of endpoints.
- A SYN with a new sequence number starts a new TCP connection on the same
  endpoints. A repeated SYN is a retransmission.
- Two minutes of silence, configurable, splits a UDP flow.
- TCP roles come from the handshake when seen, and from the first packet otherwise.

Further crates in the long-term plan are created when they have content.
