# 1. Start with three crates

**Status:** Accepted

**Context:** The target architecture names thirteen crates; one feature exists.

**Decision:** Create `denk-capture`, `denk-inspector`, and `denk-cli`. Add others
when they have real content.

**Alternatives:** One crate (mixes libpcap with pure analysis); all thirteen
(empty crates and speculative interfaces).

**Consequences:** Some code will move as the project grows.
