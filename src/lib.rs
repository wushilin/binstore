//! binstore — a small self-hosted binary store.
//!
//! Metadata lives in SlateDB; blobs live as content-addressed objects in the
//! same bucket. See `docs/superpowers/specs` for the design.

pub mod api;
pub mod arch;
pub mod auth;
pub mod client;
pub mod config;
pub mod generate;
pub mod keys;
pub mod manifest;
pub mod model;
pub mod range;
pub mod store;
pub mod ui;

pub const BUILD_ID: &str = env!("BINSTORE_BUILD_ID");

use chrono::{TimeZone, Utc};

/// Current wall-clock time in milliseconds since the epoch.
///
/// Only the server calls this: `build_time_ms` is server-assigned so it cannot
/// be forged or skewed by a client with a bad clock.
pub fn now_ms() -> u64 {
    Utc::now().timestamp_millis().max(0) as u64
}

/// Format an epoch-millis timestamp as `2026-08-08T14:23:07.412Z`.
pub fn fmt_time(ms: u64) -> String {
    match Utc.timestamp_millis_opt(ms as i64).single() {
        Some(dt) => dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        None => "unknown".into(),
    }
}

/// Human-friendly age, e.g. `3m ago`. Listings lead with build time because it
/// is the field operators actually reason about.
pub fn fmt_age(ms: u64, now: u64) -> String {
    if ms == 0 || ms > now {
        return "just now".into();
    }
    let secs = (now - ms) / 1000;
    match secs {
        0..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fmt_time_has_millisecond_precision() {
        // Cross-checked against `date -u -d @1786312987.412`.
        assert_eq!(fmt_time(1786312987412), "2026-08-09T22:03:07.412Z");
    }

    #[test]
    fn fmt_age_scales_units() {
        let now = 1_000_000_000;
        assert_eq!(fmt_age(now - 5_000, now), "5s ago");
        assert_eq!(fmt_age(now - 180_000, now), "3m ago");
        assert_eq!(fmt_age(now - 7_200_000, now), "2h ago");
        assert_eq!(fmt_age(now - 172_800_000, now), "2d ago");
    }
}
