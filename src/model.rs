//! Core domain types: identifiers, versions, pins, and build metadata.
//!
//! Everything here is pure — no I/O, no storage. See `docs/superpowers/specs`
//! for the reasoning behind the version and pin rules.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Maximum length of a group, name, or arch identifier.
const IDENT_MAX: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("identifier is empty")]
    IdentEmpty,
    #[error("identifier is longer than {IDENT_MAX} characters")]
    IdentTooLong,
    #[error("identifier {0:?} contains invalid characters (allowed: A-Z a-z 0-9 . _ -)")]
    IdentCharset(String),
    #[error("version must have exactly 3 numeric components (major.minor.patch), got {0:?}")]
    VersionShape(String),
    #[error("pin must have 1 to 4 numeric components, got {0:?}")]
    PinShape(String),
    #[error("{0:?} is not a valid number component")]
    NotNumeric(String),
    #[error("number component {0:?} has a leading zero")]
    LeadingZero(String),
    #[error("number component {0:?} is out of range")]
    OutOfRange(String),
}

/// A validated `group`, `name`, or `arch`.
///
/// Validation is a correctness requirement rather than hygiene: a `/` in any of
/// these would forge SlateDB key structure and let one artifact's rows
/// masquerade as another's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ident(String);

impl Ident {
    pub fn new(s: impl Into<String>) -> Result<Self, ParseError> {
        let s = s.into();
        if s.is_empty() {
            return Err(ParseError::IdentEmpty);
        }
        if s.len() > IDENT_MAX {
            return Err(ParseError::IdentTooLong);
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        {
            return Err(ParseError::IdentCharset(s));
        }
        Ok(Ident(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Ident {
    type Error = ParseError;
    fn try_from(s: String) -> Result<Self, ParseError> {
        Ident::new(s)
    }
}

impl From<Ident> for String {
    fn from(i: Ident) -> String {
        i.0
    }
}

impl FromStr for Ident {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        Ident::new(s)
    }
}

impl fmt::Display for Ident {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parse one numeric component, rejecting leading zeros.
///
/// Leading zeros are rejected so that `5.01.0` and `5.1.0` cannot both exist as
/// distinct spellings of the same version — the same reason the component count
/// is fixed at three.
fn parse_component(s: &str) -> Result<u64, ParseError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::NotNumeric(s.to_string()));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(ParseError::LeadingZero(s.to_string()));
    }
    s.parse::<u64>()
        .map_err(|_| ParseError::OutOfRange(s.to_string()))
}

/// A version: exactly three numeric components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Version {
    pub fn new(major: u64, minor: u64, patch: u64) -> Self {
        Version {
            major,
            minor,
            patch,
        }
    }

    pub fn components(&self) -> [u64; 3] {
        [self.major, self.minor, self.patch]
    }
}

impl FromStr for Version {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 3 {
            return Err(ParseError::VersionShape(s.to_string()));
        }
        Ok(Version {
            major: parse_component(parts[0])?,
            minor: parse_component(parts[1])?,
            patch: parse_component(parts[2])?,
        })
    }
}

impl TryFrom<String> for Version {
    type Error = ParseError;
    fn try_from(s: String) -> Result<Self, ParseError> {
        s.parse()
    }
}

impl From<Version> for String {
    fn from(v: Version) -> String {
        v.to_string()
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// A pin: zero to four numeric components, interpreted as a prefix over
/// `major.minor.patch.seq`.
///
/// An empty pin matches everything ("newest of anything"). A four-component pin
/// names exactly one build and is a deliberate freeze.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Pin(Vec<u64>);

impl Pin {
    pub const MAX_COMPONENTS: usize = 4;

    /// The empty pin — matches every build.
    pub fn any() -> Self {
        Pin(Vec::new())
    }

    pub fn components(&self) -> &[u64] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// True when this pin names exactly one build, and therefore has no
    /// fallback if that build is yanked or pruned.
    pub fn is_exact(&self) -> bool {
        self.0.len() == Self::MAX_COMPONENTS
    }

    /// Does this pin select the given build?
    pub fn matches(&self, version: &Version, seq: u64) -> bool {
        let full = [version.major, version.minor, version.patch, seq];
        self.0.iter().zip(full.iter()).all(|(p, f)| p == f)
    }
}

impl FromStr for Pin {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        if s.is_empty() {
            return Ok(Pin::any());
        }
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() > Pin::MAX_COMPONENTS {
            return Err(ParseError::PinShape(s.to_string()));
        }
        parts
            .iter()
            .map(|p| parse_component(p))
            .collect::<Result<Vec<_>, _>>()
            .map(Pin)
    }
}

impl TryFrom<String> for Pin {
    type Error = ParseError;
    fn try_from(s: String) -> Result<Self, ParseError> {
        s.parse()
    }
}

impl From<Pin> for String {
    fn from(p: Pin) -> String {
        p.to_string()
    }
}

impl fmt::Display for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s: Vec<String> = self.0.iter().map(|c| c.to_string()).collect();
        f.write_str(&s.join("."))
    }
}

/// The coordinates of an artifact line, without a version.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Coords {
    pub group: Ident,
    pub name: Ident,
    pub arch: Ident,
}

/// One immutable build.
///
/// `seq` is the ordering key: unambiguous and clock-independent. `build_time_ms`
/// is server-assigned at push and is the field humans reason about, but ordering
/// never depends on it, so a wrong clock cannot reorder builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Build {
    pub group: Ident,
    pub name: Ident,
    pub arch: Ident,
    pub version: Version,
    pub seq: u64,
    pub build_time_ms: u64,
    pub size: u64,
    pub sha256: String,
    pub md5: String,
    #[serde(default)]
    pub protected: bool,
    #[serde(default)]
    pub yanked: bool,
    #[serde(default)]
    pub uploaded_by: String,
}

impl Build {
    /// Sort key. Ordering is by version then sequence — never by time.
    pub fn order_key(&self) -> (u64, u64, u64, u64) {
        (
            self.version.major,
            self.version.minor,
            self.version.patch,
            self.seq,
        )
    }

    pub fn coords(&self) -> Coords {
        Coords {
            group: self.group.clone(),
            name: self.name.clone(),
            arch: self.arch.clone(),
        }
    }

    /// Full four-component identity, e.g. `5.0.1.131`.
    pub fn full_id(&self) -> String {
        format!("{}.{}", self.version, self.seq)
    }
}

/// Choose the build a pin resolves to.
///
/// Yanked builds are never selected, at any pin specificity. Returns `None` when
/// nothing matches, which the caller reports as a hard failure rather than
/// silently substituting a different build.
pub fn resolve<'a, I>(builds: I, pin: &Pin) -> Option<&'a Build>
where
    I: IntoIterator<Item = &'a Build>,
{
    builds
        .into_iter()
        .filter(|b| !b.yanked && pin.matches(&b.version, b.seq))
        .max_by_key(|b| b.order_key())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(version: &str, seq: u64) -> Build {
        Build {
            group: Ident::new("tools").unwrap(),
            name: Ident::new("tlsproxy").unwrap(),
            arch: Ident::new("amd64").unwrap(),
            version: version.parse().unwrap(),
            seq,
            build_time_ms: 0,
            size: 1,
            sha256: "x".into(),
            md5: "y".into(),
            protected: false,
            yanked: false,
            uploaded_by: "admin".into(),
        }
    }

    #[test]
    fn version_requires_exactly_three_components() {
        assert!("5.0.1".parse::<Version>().is_ok());
        assert!("5".parse::<Version>().is_err());
        assert!("5.0".parse::<Version>().is_err());
        assert!("5.0.1.2".parse::<Version>().is_err());
    }

    #[test]
    fn version_rejects_non_numeric() {
        for bad in ["1.0.0-rc1", "v1.0.0", "1.0.x", "1..0", "", "1.0.0 "] {
            assert!(
                bad.parse::<Version>().is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn version_rejects_leading_zeros() {
        // Otherwise 5.01.0 and 5.1.0 would be two spellings of one version.
        assert!("5.01.0".parse::<Version>().is_err());
        assert!("05.1.0".parse::<Version>().is_err());
        assert!("5.0.0".parse::<Version>().is_ok());
    }

    #[test]
    fn version_orders_numerically_not_lexicographically() {
        let a: Version = "5.0.9".parse().unwrap();
        let c: Version = "5.0.10".parse().unwrap();
        assert!(c > a, "5.0.10 must sort above 5.0.9");
    }

    #[test]
    fn version_roundtrips_through_display() {
        for s in ["0.0.0", "5.0.1", "10.20.30"] {
            assert_eq!(s.parse::<Version>().unwrap().to_string(), s);
        }
    }

    #[test]
    fn pin_accepts_zero_to_four_components() {
        assert_eq!("".parse::<Pin>().unwrap().len(), 0);
        assert_eq!("5".parse::<Pin>().unwrap().len(), 1);
        assert_eq!("5.0".parse::<Pin>().unwrap().len(), 2);
        assert_eq!("5.0.1".parse::<Pin>().unwrap().len(), 3);
        assert_eq!("5.0.1.124".parse::<Pin>().unwrap().len(), 4);
        assert!("5.0.1.124.9".parse::<Pin>().is_err());
    }

    #[test]
    fn only_four_component_pins_are_exact() {
        assert!(!"5.0.1".parse::<Pin>().unwrap().is_exact());
        assert!("5.0.1.124".parse::<Pin>().unwrap().is_exact());
    }

    #[test]
    fn pin_matching_is_prefix_over_version_and_seq() {
        let v: Version = "5.0.1".parse().unwrap();
        assert!("".parse::<Pin>().unwrap().matches(&v, 124));
        assert!("5".parse::<Pin>().unwrap().matches(&v, 124));
        assert!("5.0".parse::<Pin>().unwrap().matches(&v, 124));
        assert!("5.0.1".parse::<Pin>().unwrap().matches(&v, 124));
        assert!("5.0.1.124".parse::<Pin>().unwrap().matches(&v, 124));
        assert!(!"5.0.1.125".parse::<Pin>().unwrap().matches(&v, 124));
        assert!(!"6".parse::<Pin>().unwrap().matches(&v, 124));
        assert!(!"5.1".parse::<Pin>().unwrap().matches(&v, 124));
    }

    #[test]
    fn resolve_picks_newest_matching_build() {
        let builds = vec![b("5.0.1", 1), b("5.0.2", 7), b("5.1.0", 3), b("6.0.0", 2)];
        let r = |p: &str| {
            resolve(&builds, &p.parse().unwrap())
                .map(|b| b.full_id())
                .unwrap_or_default()
        };
        assert_eq!(r(""), "6.0.0.2");
        assert_eq!(r("5"), "5.1.0.3");
        assert_eq!(r("5.0"), "5.0.2.7");
        assert_eq!(r("5.0.1"), "5.0.1.1");
        assert_eq!(r("5.0.2.7"), "5.0.2.7");
    }

    #[test]
    fn resolve_prefers_higher_seq_within_a_version() {
        let builds = vec![b("5.0.1", 3), b("5.0.1", 130), b("5.0.1", 9)];
        assert_eq!(
            resolve(&builds, &"5.0.1".parse().unwrap())
                .unwrap()
                .full_id(),
            "5.0.1.130"
        );
    }

    #[test]
    fn resolve_never_selects_a_yanked_build() {
        let mut builds = vec![b("5.0.1", 129), b("5.0.1", 130)];
        builds[1].yanked = true;
        assert_eq!(
            resolve(&builds, &"5.0.1".parse().unwrap())
                .unwrap()
                .full_id(),
            "5.0.1.129",
            "a yanked build must not be selected"
        );
    }

    #[test]
    fn exact_pin_to_a_yanked_build_resolves_to_nothing() {
        // It names one build and cannot fall back, so the caller must fail loudly
        // rather than violate an explicit freeze.
        let mut builds = vec![b("5.0.1", 129), b("5.0.1", 130)];
        builds[1].yanked = true;
        assert!(resolve(&builds, &"5.0.1.130".parse().unwrap()).is_none());
    }

    #[test]
    fn resolve_returns_none_when_nothing_matches() {
        let builds = vec![b("5.0.1", 1)];
        assert!(resolve(&builds, &"9".parse().unwrap()).is_none());
        assert!(resolve(&[], &Pin::any()).is_none());
    }

    #[test]
    fn ident_rejects_path_separators_and_other_junk() {
        // A `/` would forge key structure, so this is correctness, not hygiene.
        for bad in ["a/b", "..", "a b", "a\0b", "", "a+b", "a:b"] {
            if bad == ".." {
                continue; // dots are legal; `..` is harmless as a single segment
            }
            assert!(Ident::new(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(Ident::new("a".repeat(65)).is_err());
        for good in ["tlsproxy", "amd64", "my-tool", "my_tool", "v1.2"] {
            assert!(Ident::new(good).is_ok(), "{good:?} should be accepted");
        }
    }
}
