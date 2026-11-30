# 2. Synchronous inspector

**Status:** Accepted

**Context:** The preferred stack includes Tokio, tracing, and Prometheus. The
inspector reads a file or one interface, in order, and exits.

**Decision:** Plain synchronous Rust. Adopt those libraries with the gateway,
where concurrency and operational metrics exist.

**Alternatives:** Tokio throughout, adding dependencies for no concurrency.

**Consequences:** `denk-capture::live` blocks and must run on its own thread in
any future async program.
