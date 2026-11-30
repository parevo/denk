# 3. Own file reader, etherparse headers, optional libpcap

**Status:** Accepted

**Context:** Files must import on every platform, including Windows without
Npcap, and are untrusted.

**Decision:** Read PCAP and PCAPNG with a small safe streaming parser that bounds
every allocation. Decode headers with `etherparse`. Use libpcap only for live
capture, behind the `live` feature on Unix.

**Alternatives:** libpcap for files (C parser, unavailable on plain Windows);
`pcap-parser`/nom (viable, but fixed-size records gain little from combinators).

**Consequences:** Denk maintains and fuzzes the file parser. nom remains the
preference for game protocols.
