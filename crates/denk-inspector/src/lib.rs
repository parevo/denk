//! Connection tracking, timelines, export, and capture comparison.
//!
//! Keeps metadata only. Payloads are examined just for clear-text server names
//! (TLS SNI and DNS answers), and no other payload content is kept or exported.

mod compare;
mod export;
pub mod names;
mod servers;
mod stats;
mod tracker;

pub use compare::{Comparison, GroupBy, GroupReport, GroupStats, compare};
pub use export::{Export, ExportConnection, ExportEvent, SCHEMA, export};
pub use servers::{NameSource, Server, servers};
pub use stats::Percentiles;
pub use tracker::{
    Analysis, Connection, Counters, Direction, Event, Limits, RoleBasis, State, Totals, Tracker,
    analyze,
};
