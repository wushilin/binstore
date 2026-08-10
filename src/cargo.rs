//! Reading a Rust project's identity from `cargo metadata`.
//!
//! Not by parsing `Cargo.toml`: `version.workspace = true` is common and
//! defeats naive parsing, and the metadata also reports `target_directory`, so
//! workspaces and `CARGO_TARGET_DIR` resolve correctly.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoPackage {
    pub name: String,
    pub version: String,
    pub target_directory: PathBuf,
    pub bins: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum CargoError {
    #[error("running cargo metadata: {0}")]
    Spawn(String),
    #[error("cargo metadata failed: {0}")]
    Failed(String),
    #[error("parsing cargo metadata: {0}")]
    Parse(String),
    #[error("no package rooted at {dir}; cargo reported: {candidates}")]
    NoPackage { dir: PathBuf, candidates: String },
    #[error("package `{pkg}` has no [[bin]] target, so there is nothing to publish")]
    NoBin { pkg: String },
    #[error("package `{pkg}` has several bin targets; pass --bin to choose one (have: {have})")]
    ManyBins { pkg: String, have: String },
    #[error("no bin target named `{wanted}` (have: {have})")]
    NoSuchBin { wanted: String, have: String },
}

#[derive(serde::Deserialize)]
struct RawMeta {
    packages: Vec<RawPackage>,
    target_directory: PathBuf,
}

#[derive(serde::Deserialize)]
struct RawPackage {
    name: String,
    version: String,
    manifest_path: PathBuf,
    targets: Vec<RawTarget>,
}

#[derive(serde::Deserialize)]
struct RawTarget {
    kind: Vec<String>,
    name: String,
}

pub fn parse_metadata(json: &str, manifest_dir: &Path) -> Result<CargoPackage, CargoError> {
    let meta: RawMeta = serde_json::from_str(json).map_err(|e| CargoError::Parse(e.to_string()))?;

    // `--no-deps` lists workspace members, so pick the one rooted at this
    // directory rather than assuming there is only one.
    let pkg = meta
        .packages
        .iter()
        .find(|p| p.manifest_path.parent() == Some(manifest_dir))
        .ok_or_else(|| {
            // The common real-world failure here isn't "no Rust project" — it's a
            // canonicalization mismatch (symlinks, or `run_metadata` falling back
            // to an un-canonicalized path). Naming what cargo actually reported
            // makes that mismatch visible instead of sending the operator to
            // look for a nonexistent missing project.
            let candidates = if meta.packages.is_empty() {
                "(none)".to_string()
            } else {
                meta.packages
                    .iter()
                    .map(|p| p.manifest_path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            CargoError::NoPackage {
                dir: manifest_dir.into(),
                candidates,
            }
        })?;

    Ok(CargoPackage {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        target_directory: meta.target_directory.clone(),
        bins: pkg
            .targets
            .iter()
            .filter(|t| t.kind.iter().any(|k| k == "bin"))
            .map(|t| t.name.clone())
            .collect(),
    })
}

pub fn run_metadata(dir: &Path) -> Result<CargoPackage, CargoError> {
    let out = std::process::Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(dir)
        .output()
        .map_err(|e| CargoError::Spawn(format!("{e} (is cargo on PATH?)")))?;
    if !out.status.success() {
        return Err(CargoError::Failed(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    parse_metadata(&String::from_utf8_lossy(&out.stdout), &dir)
}

pub fn select_bin(pkg: &CargoPackage, requested: Option<&str>) -> Result<String, CargoError> {
    let have = pkg.bins.join(", ");
    match requested {
        Some(want) if pkg.bins.iter().any(|b| b == want) => Ok(want.to_string()),
        Some(want) => Err(CargoError::NoSuchBin {
            wanted: want.to_string(),
            have,
        }),
        None => match pkg.bins.len() {
            0 => Err(CargoError::NoBin {
                pkg: pkg.name.clone(),
            }),
            1 => Ok(pkg.bins[0].clone()),
            _ => Err(CargoError::ManyBins {
                pkg: pkg.name.clone(),
                have,
            }),
        },
    }
}

/// Map a target triple, or a bare architecture, to the names already used in
/// the store. Anything unrecognised passes through untouched.
pub fn map_arch(triple: &str) -> String {
    let arch = triple.split('-').next().unwrap_or(triple);
    match arch {
        "x86_64" => "amd64".to_string(),
        "aarch64" => "arm64".to_string(),
        other => other.to_string(),
    }
}

/// Cargo puts the `dev` profile in `target/debug`; every other profile uses its
/// own name.
pub fn profile_dir(profile: &str) -> String {
    if profile == "dev" {
        "debug".to_string()
    } else {
        profile.to_string()
    }
}

pub fn binary_path(
    pkg: &CargoPackage,
    triple: Option<&str>,
    profile: &str,
    bin: &str,
) -> PathBuf {
    let mut p = pkg.target_directory.clone();
    if let Some(t) = triple {
        p.push(t);
    }
    p.push(profile_dir(profile));
    p.push(bin);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    const META: &str = r#"{
      "packages": [
        {"name":"tlsproxy","version":"5.0.1","manifest_path":"/proj/Cargo.toml",
         "targets":[{"kind":["lib"],"name":"tlsproxy"},{"kind":["bin"],"name":"tlsproxy"}]},
        {"name":"helper","version":"0.1.0","manifest_path":"/proj/helper/Cargo.toml",
         "targets":[{"kind":["bin"],"name":"helper"}]}
      ],
      "target_directory": "/proj/target"
    }"#;

    #[test]
    fn picks_the_package_whose_directory_matches() {
        let p = parse_metadata(META, Path::new("/proj")).unwrap();
        assert_eq!(p.name, "tlsproxy");
        assert_eq!(p.version, "5.0.1");
        assert_eq!(p.target_directory, PathBuf::from("/proj/target"));
        assert_eq!(p.bins, vec!["tlsproxy".to_string()], "lib targets are not bins");

        let h = parse_metadata(META, Path::new("/proj/helper")).unwrap();
        assert_eq!(h.name, "helper");
    }

    #[test]
    fn select_bin_needs_a_choice_when_there_are_several() {
        let mut p = parse_metadata(META, Path::new("/proj")).unwrap();
        assert_eq!(select_bin(&p, None).unwrap(), "tlsproxy");

        p.bins = vec!["a".into(), "b".into()];
        let err = select_bin(&p, None).unwrap_err().to_string();
        assert!(err.contains("--bin"), "{err}");
        assert!(err.contains('a') && err.contains('b'), "{err}");
        assert_eq!(select_bin(&p, Some("b")).unwrap(), "b");
        assert!(select_bin(&p, Some("nope")).is_err());

        p.bins.clear();
        assert!(select_bin(&p, None).is_err(), "a package with no bin cannot publish");
    }

    #[test]
    fn arch_maps_to_the_names_already_in_the_store() {
        assert_eq!(map_arch("x86_64-unknown-linux-gnu"), "amd64");
        assert_eq!(map_arch("aarch64-unknown-linux-gnu"), "arm64");
        assert_eq!(map_arch("x86_64"), "amd64");
        assert_eq!(map_arch("aarch64"), "arm64");
        assert_eq!(map_arch("riscv64gc-unknown-linux-gnu"), "riscv64gc");
    }

    #[test]
    fn profile_dir_knows_dev_is_called_debug() {
        assert_eq!(profile_dir("dev"), "debug");
        assert_eq!(profile_dir("release"), "release");
        assert_eq!(profile_dir("bench"), "bench");
    }

    #[test]
    fn binary_path_accounts_for_cross_compilation() {
        let p = parse_metadata(META, Path::new("/proj")).unwrap();
        assert_eq!(
            binary_path(&p, None, "release", "tlsproxy"),
            PathBuf::from("/proj/target/release/tlsproxy")
        );
        assert_eq!(
            binary_path(&p, Some("aarch64-unknown-linux-gnu"), "release", "tlsproxy"),
            PathBuf::from("/proj/target/aarch64-unknown-linux-gnu/release/tlsproxy")
        );
        assert_eq!(
            binary_path(&p, None, "dev", "tlsproxy"),
            PathBuf::from("/proj/target/debug/tlsproxy")
        );
    }

    #[test]
    fn a_directory_with_no_matching_package_is_an_error() {
        let err = parse_metadata(META, Path::new("/elsewhere")).unwrap_err().to_string();
        // The failure is a path mismatch, not "no Rust project here" — the
        // message must show what cargo actually found so the discrepancy
        // (e.g. canonicalization disagreeing with cargo's own resolution) is
        // diagnosable rather than sending the operator looking for a missing
        // project that in fact exists.
        assert!(
            err.contains("/proj/Cargo.toml") || err.contains("/proj/helper/Cargo.toml"),
            "{err}"
        );
    }
}
