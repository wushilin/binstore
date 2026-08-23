//! HTTP `Range` header parsing (RFC 9110 §14).
//!
//! Kept pure and separate from the handler so the fiddly boundary arithmetic —
//! inclusive header offsets versus half-open internal ranges, suffix ranges,
//! ranges that run past the end — is testable without a server.

use std::ops::Range;

/// A single requested byte range, before it is resolved against a known length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeSpec {
    /// `bytes=start-end`, both inclusive.
    Bounded { start: u64, end: u64 },
    /// `bytes=start-` — everything from `start` onwards.
    Offset(u64),
    /// `bytes=-n` — the last `n` bytes.
    Suffix(u64),
}

/// Outcome of interpreting a `Range` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeRequest {
    /// No `Range` header, or one we deliberately decline to honour. Serve the
    /// whole object with `200`.
    Whole,
    /// Serve `206` with this half-open range.
    Partial(Range<u64>),
    /// Serve `416` with `Content-Range: bytes */len`.
    Unsatisfiable,
}

/// Parse a `Range` header value into a single spec.
///
/// Returns `None` for anything malformed, for units other than `bytes`, and for
/// multi-range requests. RFC 9110 permits a server to ignore a `Range` it does
/// not wish to honour, and serving one `200` beats emitting a multipart
/// response no client of this store will ever ask for twice.
pub fn parse(header: &str) -> Option<RangeSpec> {
    let spec = header.trim().strip_prefix("bytes=")?.trim();
    if spec.contains(',') {
        return None; // multi-range: decline, caller serves the whole object
    }
    let (start, end) = spec.split_once('-')?;
    let (start, end) = (start.trim(), end.trim());

    match (start.is_empty(), end.is_empty()) {
        // "bytes=-n"
        (true, false) => end.parse().ok().map(RangeSpec::Suffix),
        // "bytes=n-"
        (false, true) => start.parse().ok().map(RangeSpec::Offset),
        // "bytes=a-b"
        (false, false) => {
            let start: u64 = start.parse().ok()?;
            let end: u64 = end.parse().ok()?;
            if end < start {
                return None;
            }
            Some(RangeSpec::Bounded { start, end })
        }
        // "bytes=-" is meaningless
        (true, true) => None,
    }
}

/// Resolve a spec against the object's length, converting inclusive header
/// offsets into a half-open range.
pub fn resolve(spec: RangeSpec, len: u64) -> RangeRequest {
    if len == 0 {
        return RangeRequest::Unsatisfiable;
    }
    match spec {
        RangeSpec::Bounded { start, end } => {
            if start >= len {
                return RangeRequest::Unsatisfiable;
            }
            // A range running past the end is clamped, not rejected.
            let end = end.min(len - 1);
            RangeRequest::Partial(start..end + 1)
        }
        RangeSpec::Offset(start) => {
            if start >= len {
                return RangeRequest::Unsatisfiable;
            }
            RangeRequest::Partial(start..len)
        }
        RangeSpec::Suffix(n) => {
            if n == 0 {
                return RangeRequest::Unsatisfiable;
            }
            // More bytes requested than exist means the whole object.
            RangeRequest::Partial(len.saturating_sub(n)..len)
        }
    }
}

/// Interpret an optional `Range` header against a known length.
pub fn evaluate(header: Option<&str>, len: u64) -> RangeRequest {
    match header {
        None => RangeRequest::Whole,
        Some(h) => match parse(h) {
            None => RangeRequest::Whole,
            Some(spec) => resolve(spec, len),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_three_forms() {
        assert_eq!(
            parse("bytes=0-9"),
            Some(RangeSpec::Bounded { start: 0, end: 9 })
        );
        assert_eq!(parse("bytes=100-"), Some(RangeSpec::Offset(100)));
        assert_eq!(parse("bytes=-500"), Some(RangeSpec::Suffix(500)));
        assert_eq!(
            parse(" bytes=0-9 "),
            Some(RangeSpec::Bounded { start: 0, end: 9 })
        );
    }

    #[test]
    fn declines_what_it_will_not_honour() {
        assert_eq!(parse("bytes=0-9,20-29"), None, "multi-range");
        assert_eq!(parse("items=0-9"), None, "wrong unit");
        assert_eq!(parse("bytes=-"), None);
        assert_eq!(parse("bytes=9-0"), None, "reversed");
        assert_eq!(parse("bytes=abc-def"), None);
        assert_eq!(parse("garbage"), None);
        assert_eq!(parse(""), None);
    }

    #[test]
    fn bounded_ranges_convert_to_half_open() {
        // bytes=0-9 is ten bytes, indices 0..10.
        assert_eq!(
            resolve(RangeSpec::Bounded { start: 0, end: 9 }, 100),
            RangeRequest::Partial(0..10)
        );
        assert_eq!(
            resolve(RangeSpec::Bounded { start: 5, end: 5 }, 100),
            RangeRequest::Partial(5..6),
            "a single byte"
        );
    }

    #[test]
    fn a_range_past_the_end_is_clamped_not_rejected() {
        assert_eq!(
            resolve(
                RangeSpec::Bounded {
                    start: 90,
                    end: 999
                },
                100
            ),
            RangeRequest::Partial(90..100)
        );
        assert_eq!(
            resolve(RangeSpec::Offset(90), 100),
            RangeRequest::Partial(90..100)
        );
    }

    #[test]
    fn a_start_at_or_past_the_end_is_unsatisfiable() {
        assert_eq!(
            resolve(
                RangeSpec::Bounded {
                    start: 100,
                    end: 200
                },
                100
            ),
            RangeRequest::Unsatisfiable
        );
        assert_eq!(
            resolve(RangeSpec::Offset(100), 100),
            RangeRequest::Unsatisfiable
        );
        assert_eq!(
            resolve(RangeSpec::Offset(0), 0),
            RangeRequest::Unsatisfiable,
            "an empty object has no satisfiable range"
        );
    }

    #[test]
    fn suffix_ranges_count_back_from_the_end() {
        assert_eq!(
            resolve(RangeSpec::Suffix(10), 100),
            RangeRequest::Partial(90..100)
        );
        assert_eq!(
            resolve(RangeSpec::Suffix(500), 100),
            RangeRequest::Partial(0..100),
            "asking for more than exists yields everything"
        );
        assert_eq!(
            resolve(RangeSpec::Suffix(0), 100),
            RangeRequest::Unsatisfiable
        );
    }

    #[test]
    fn evaluate_falls_back_to_whole_object() {
        assert_eq!(evaluate(None, 100), RangeRequest::Whole);
        assert_eq!(evaluate(Some("bytes=0-9,20-29"), 100), RangeRequest::Whole);
        assert_eq!(evaluate(Some("nonsense"), 100), RangeRequest::Whole);
        assert_eq!(
            evaluate(Some("bytes=0-9"), 100),
            RangeRequest::Partial(0..10)
        );
    }

    /// Resuming an interrupted download is the case that matters in practice:
    /// `curl -C -` sends `bytes=<already-have>-`.
    #[test]
    fn curl_resume_pattern_works() {
        assert_eq!(
            evaluate(Some("bytes=30-"), 100),
            RangeRequest::Partial(30..100)
        );
        // Already complete: a resume of a finished file is unsatisfiable, which
        // is exactly how curl detects "nothing left to do".
        assert_eq!(
            evaluate(Some("bytes=100-"), 100),
            RangeRequest::Unsatisfiable
        );
    }
}
