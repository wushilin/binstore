//! SlateDB key encoding.
//!
//! Numeric components are zero-padded to a fixed width so that byte order
//! matches numeric order — without this, `5.0.10` would sort below `5.0.9` and
//! pin resolution would silently pick the wrong build.

use crate::model::{Coords, Ident, ParseError, Pin, Version};

/// Width of a zero-padded numeric component. `u64::MAX` is 20 digits.
const W: usize = 20;

pub const ART_PREFIX: &str = "art/";
pub const SEQMAX_PREFIX: &str = "seqmax/";

fn pad(n: u64) -> String {
    format!("{n:0W$}")
}

/// `art/{group}/{name}/{arch}/`
pub fn coords_prefix(c: &Coords) -> String {
    format!("{ART_PREFIX}{}/{}/{}/", c.group, c.name, c.arch)
}

/// `art/{group}/{name}/{arch}/{major}.{minor}.{patch}/`
pub fn version_prefix(c: &Coords, v: &Version) -> String {
    format!(
        "{}{}.{}.{}/",
        coords_prefix(c),
        pad(v.major),
        pad(v.minor),
        pad(v.patch)
    )
}

/// Full key for one build.
pub fn build_key(c: &Coords, v: &Version, seq: u64) -> String {
    format!("{}{}", version_prefix(c, v), pad(seq))
}

/// The narrowest key prefix that still contains every build a pin could select.
///
/// Prefixes are built from fully padded components, so a pin component is always
/// compared whole — `5.0.1.12` can never partially match seq `124`.
pub fn pin_prefix(c: &Coords, pin: &Pin) -> String {
    let p = pin.components();
    let mut s = coords_prefix(c);
    for (i, comp) in p.iter().enumerate() {
        s.push_str(&pad(*comp));
        // major and minor are followed by '.', patch closes the version segment
        s.push(if i < 2 {
            '.'
        } else if i == 2 {
            '/'
        } else {
            // the fourth component is the sequence and ends the key
            return s;
        });
    }
    s
}

/// Monotonic sequence allocator key. Never deleted, so sequence numbers are
/// never reused even after every build of a version is removed.
pub fn seqmax_key(c: &Coords, v: &Version) -> String {
    format!(
        "{SEQMAX_PREFIX}{}/{}/{}/{}.{}.{}",
        c.group,
        c.name,
        c.arch,
        pad(v.major),
        pad(v.minor),
        pad(v.patch)
    )
}

/// Inverse of [`build_key`], for validation and debugging.
pub fn parse_build_key(key: &str) -> Result<(Coords, Version, u64), ParseError> {
    let rest = key
        .strip_prefix(ART_PREFIX)
        .ok_or_else(|| ParseError::VersionShape(key.to_string()))?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 5 {
        return Err(ParseError::VersionShape(key.to_string()));
    }
    let coords = Coords {
        group: Ident::new(parts[0])?,
        name: Ident::new(parts[1])?,
        arch: Ident::new(parts[2])?,
    };
    let vparts: Vec<&str> = parts[3].split('.').collect();
    if vparts.len() != 3 {
        return Err(ParseError::VersionShape(parts[3].to_string()));
    }
    let unpad = |s: &str| -> Result<u64, ParseError> {
        if s.len() != W || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ParseError::NotNumeric(s.to_string()));
        }
        s.parse().map_err(|_| ParseError::OutOfRange(s.to_string()))
    };
    let version = Version::new(unpad(vparts[0])?, unpad(vparts[1])?, unpad(vparts[2])?);
    Ok((coords, version, unpad(parts[4])?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coords() -> Coords {
        Coords {
            group: Ident::new("tools").unwrap(),
            name: Ident::new("tlsproxy").unwrap(),
            arch: Ident::new("amd64").unwrap(),
        }
    }

    fn v(s: &str) -> Version {
        s.parse().unwrap()
    }

    #[test]
    fn build_key_roundtrips() {
        let c = coords();
        let key = build_key(&c, &v("5.0.1"), 131);
        let (c2, v2, seq) = parse_build_key(&key).unwrap();
        assert_eq!(c2, c);
        assert_eq!(v2, v("5.0.1"));
        assert_eq!(seq, 131);
    }

    #[test]
    fn byte_order_matches_numeric_order() {
        // The whole reason for zero-padding: lexicographically "10" < "9".
        let c = coords();
        assert!(build_key(&c, &v("5.0.10"), 0) > build_key(&c, &v("5.0.9"), 0));
        assert!(build_key(&c, &v("5.0.1"), 10) > build_key(&c, &v("5.0.1"), 9));
        assert!(build_key(&c, &v("10.0.0"), 0) > build_key(&c, &v("9.0.0"), 0));
    }

    #[test]
    fn byte_order_matches_numeric_order_over_many_pairs() {
        // Property check with a deterministic LCG so failures are reproducible.
        let c = coords();
        let mut state: u64 = 0x2545F4914F6CDD1D;
        let mut next = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (state >> 33) % 1000
        };
        for _ in 0..5000 {
            let (a, b) = (
                Version::new(next(), next(), next()),
                Version::new(next(), next(), next()),
            );
            let (sa, sb) = (next(), next());
            let numeric = (a.components(), sa).cmp(&(b.components(), sb));
            let bytes = build_key(&c, &a, sa).cmp(&build_key(&c, &b, sb));
            assert_eq!(numeric, bytes, "mismatch for {a} #{sa} vs {b} #{sb}");
        }
    }

    #[test]
    fn pin_prefix_narrows_with_each_component() {
        let c = coords();
        let p = |s: &str| pin_prefix(&c, &s.parse().unwrap());
        assert_eq!(p(""), "art/tools/tlsproxy/amd64/");
        assert!(p("5").starts_with(&p("")));
        assert!(p("5.0").starts_with(&p("5")));
        assert!(p("5.0.1").starts_with(&p("5.0")));
        assert!(p("5.0.1.131").starts_with(&p("5.0.1")));
        // A four-component pin is the exact key of one build.
        assert_eq!(p("5.0.1.131"), build_key(&c, &v("5.0.1"), 131));
    }

    #[test]
    fn pin_prefix_selects_exactly_the_matching_keys() {
        let c = coords();
        let keys: Vec<(Version, u64)> = vec![
            (v("5.0.1"), 1),
            (v("5.0.1"), 131),
            (v("5.0.2"), 4),
            (v("5.1.0"), 9),
            (v("6.0.0"), 2),
        ];
        let selected = |pin: &str| -> Vec<String> {
            let pre = pin_prefix(&c, &pin.parse().unwrap());
            keys.iter()
                .map(|(ver, s)| build_key(&c, ver, *s))
                .filter(|k| k.starts_with(&pre))
                .collect()
        };
        assert_eq!(selected("").len(), 5);
        assert_eq!(selected("5").len(), 4);
        assert_eq!(selected("5.0").len(), 3);
        assert_eq!(selected("5.0.1").len(), 2);
        assert_eq!(selected("5.0.1.131").len(), 1);
        assert_eq!(selected("7").len(), 0);
    }

    #[test]
    fn seq_prefix_cannot_partially_match_a_longer_seq() {
        // Pin 5.0.1.13 must not select build 131.
        let c = coords();
        let pre = pin_prefix(&c, &"5.0.1.13".parse().unwrap());
        assert!(!build_key(&c, &v("5.0.1"), 131).starts_with(&pre));
        assert!(build_key(&c, &v("5.0.1"), 13).starts_with(&pre));
    }

    #[test]
    fn seqmax_key_is_outside_the_art_namespace() {
        let k = seqmax_key(&coords(), &v("5.0.1"));
        assert!(k.starts_with(SEQMAX_PREFIX));
        assert!(!k.starts_with(ART_PREFIX));
    }
}
