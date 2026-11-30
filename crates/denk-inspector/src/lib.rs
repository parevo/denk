//! Connection tracking, timelines, export, and capture comparison.
//!
//! Works on headers only: payload bytes are never stored or exported.

mod compare;
mod export;
mod stats;
mod tracker;

pub use compare::{Comparison, GroupBy, GroupReport, GroupStats, compare};
pub use export::{Export, ExportConnection, ExportEvent, SCHEMA, export};
pub use stats::Percentiles;
pub use tracker::{
    Analysis, Connection, Counters, Direction, Event, Limits, RoleBasis, State, Totals, Tracker,
    analyze,
};
