//! binstore — a small self-hosted binary store.
//!
//! Metadata lives in SlateDB; blobs live as content-addressed objects in the
//! same bucket. See `docs/superpowers/specs` for the design.

pub mod keys;
pub mod model;
