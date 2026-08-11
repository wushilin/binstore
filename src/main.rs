//! binstore — one binary that is both the server and the client.
//!
//! Shipping a single artifact means the store can hold its own binary and
//! update itself, and a fresh machine needs nothing installed to bootstrap.

use binstore::api::{self, AppState};
use binstore::auth::AuthContext;
use binstore::client::{self, Client, UpdateOutcome};
use binstore::config::{ClientConfig, ServerConfig, Sidecar};
use binstore::manifest::{self, ArtifactEntry, CoordFlags, Credentials, Manifest};
use binstore::model::{Coords, Ident, Pin, Version};
use binstore::store::Store;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "binstore", version, about = "Self-hosted binary store")]
struct Cli {
    /// Client config (endpoint and credentials). Defaults to
    /// /etc/binstore/config, which is also the last credential tier.
    ///
    /// Optional rather than defaulted so the machine-wide file can stay the
    /// tier the spec describes: consulted last, after the per-user credentials
    /// file, unless the operator named it explicitly.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server.
    Serve {
        /// Server config. Deliberately not `binstore.toml`: that name is the
        /// project manifest, a different schema entirely, so sharing it made
        /// `binstore init` followed by `binstore serve` fail with
        /// "missing field `store`". Matches `gen-server-config --out`.
        #[arg(long, default_value = "binstore-server.toml")]
        server_config: PathBuf,
    },
    /// Generate an argon2 hash for `admin_password_hash`.
    HashPassword { password: String },
    /// First install: fetch an artifact and create its sidecar.
    Get {
        #[arg(long)]
        group: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        arch: Option<String>,
        /// 1-4 numeric components; empty means newest of anything.
        #[arg(long, default_value = "")]
        pin: String,
        #[arg(long, short)]
        output: PathBuf,
    },
    /// Refresh an installed artifact using its sidecar.
    Update {
        path: PathBuf,
        /// Move to an exact build, overriding the pin and the forward-only rule.
        #[arg(long)]
        build: Option<u64>,
        /// Move to the build immediately below the current one.
        #[arg(long)]
        previous: bool,
    },
    /// Upload a new build.
    Push {
        #[arg(long)]
        group: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        version: String,
        file: PathBuf,
    },
    /// List builds, newest first.
    List {
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long, default_value = "")]
        pin: String,
    },
    /// Mark a build bad. Clients running it roll back; others are unaffected.
    Yank {
        #[arg(long)]
        group: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        version: String,
        build: u64,
        /// Undo a yank.
        #[arg(long)]
        undo: bool,
    },
    /// Exempt a build from retention.
    Protect {
        #[arg(long)]
        group: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        version: String,
        build: u64,
        #[arg(long)]
        undo: bool,
    },
    /// Apply retention and sweep unreferenced objects.
    Prune {
        #[arg(long)]
        keep: Option<usize>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Report inconsistencies without changing anything.
    Fsck,
    /// Publish a build using binstore.toml, taking name and version from Cargo.toml.
    Publish {
        /// Binary to publish. Given explicitly, no build is run.
        file: Option<PathBuf>,
        /// Which [[artifact]] to publish, when the manifest declares several.
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        arch: Option<String>,
        /// Cross-compile target triple.
        #[arg(long)]
        target: Option<String>,
        /// Cargo bin target, when the package has more than one.
        #[arg(long)]
        bin: Option<String>,
        #[arg(long, default_value = "release")]
        profile: String,
        /// Comma-separated cargo features.
        #[arg(long)]
        features: Option<String>,
        /// Publish what is already built.
        #[arg(long)]
        no_build: bool,
        /// Resolve and print, upload nothing.
        #[arg(long)]
        dry_run: bool,
        /// Manifest path; by default binstore.toml is found by walking up.
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
    /// Install or update every artifact declared in binstore.toml.
    Sync {
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Report what would change without touching any file.
        #[arg(long)]
        dry_run: bool,
    },
    /// Write a server config, minting a read token and hashing the admin password.
    GenServerConfig {
        #[arg(long, default_value = "binstore-server.toml")]
        out: PathBuf,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        bucket: String,
        #[arg(long, default_value = "")]
        prefix: String,
        #[arg(long)]
        access_key: String,
        #[arg(long)]
        secret_key: String,
        #[arg(long, default_value = "us-east-1")]
        region: String,
        /// `--path-style false` is required for real AWS S3, which needs
        /// virtual-hosted addressing; a presence-only flag (clap's default
        /// for `bool`) can only ever turn this on, never off.
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        path_style: bool,
        #[arg(long)]
        tls_skip_verify: bool,
        #[arg(long, default_value = "0.0.0.0:8080")]
        listen: String,
        #[arg(long, default_value = "admin")]
        admin_user: String,
        #[arg(long)]
        admin_password: String,
        #[arg(long, default_value_t = 20)]
        keep_per_version: usize,
        #[arg(long, default_value_t = 3600)]
        sweep_grace_secs: u64,
    },
    /// Write a machine client config.
    GenClientConfig {
        #[arg(long, default_value = "/etc/binstore/config")]
        out: PathBuf,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        read_token: String,
        #[arg(long)]
        tls_skip_verify: bool,
        #[arg(long)]
        admin_user: Option<String>,
        #[arg(long)]
        admin_password: Option<String>,
    },
    /// Write the per-user credentials file for one endpoint.
    GenCredentials {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        read_token: Option<String>,
        #[arg(long)]
        admin_user: Option<String>,
        #[arg(long)]
        admin_password: Option<String>,
        #[arg(long)]
        tls_skip_verify: bool,
    },
    /// Write a project manifest, prefilled from Cargo.toml when there is one.
    Init {
        #[arg(long, default_value = "binstore.toml")]
        out: PathBuf,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        group: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        install: Option<String>,
        #[arg(long)]
        pin: Option<String>,
    },
}

fn detect_arch() -> String {
    binstore::cargo::map_arch(std::env::consts::ARCH)
}

fn coords(group: &str, name: &str, arch: &Option<String>) -> anyhow::Result<Coords> {
    Ok(Coords {
        group: Ident::new(group)?,
        name: Ident::new(name)?,
        arch: Ident::new(arch.clone().unwrap_or_else(detect_arch))?,
    })
}

/// The machine-wide client config: the default for commands that read no
/// manifest, and the last credential tier for those that do.
const MACHINE_CONFIG: &str = "/etc/binstore/config";

fn config_path(explicit: &Option<PathBuf>) -> PathBuf {
    explicit
        .clone()
        .unwrap_or_else(|| PathBuf::from(MACHINE_CONFIG))
}

fn client_for(path: &std::path::Path) -> anyhow::Result<Client> {
    let cfg = ClientConfig::load(path)?;
    let admin = match (&cfg.admin_user, &cfg.admin_password) {
        (Some(u), Some(p)) => Some((u.clone(), p.clone())),
        _ => None,
    };
    Ok(Client::new(
        &cfg.endpoint,
        cfg.read_token.clone(),
        admin,
        cfg.tls_skip_verify,
    )?)
}

fn endpoint_of(path: &std::path::Path) -> String {
    ClientConfig::load(path)
        .map(|c| c.endpoint)
        .unwrap_or_default()
}

/// Load the manifest named by `--manifest`, or find one by walking up.
fn load_manifest(explicit: &Option<PathBuf>) -> anyhow::Result<Manifest> {
    let path = match explicit {
        Some(p) => p.clone(),
        None => {
            let cwd = std::env::current_dir()?;
            manifest::discover(&cwd)
                .ok_or_else(|| manifest::ManifestError::NotFound(cwd))?
        }
    };
    Ok(manifest::load(&path)?)
}

/// Read a `key=value` client config as a credential source bound to the
/// endpoint that file itself declares.
///
/// Only a genuinely absent file is `Ok(None)`: the credential chain is
/// documented to fall through to the next tier, and a machine with no
/// `~/.config/binstore/credentials.toml` is not misconfigured. Every other
/// failure — permission denied, a malformed line — is a real problem, and
/// reporting it as absence sends the operator looking for a missing file that
/// is in fact sitting right there.
fn endpoint_credentials(
    path: &std::path::Path,
) -> anyhow::Result<Option<manifest::EndpointCredentials>> {
    let c = match ClientConfig::load(path) {
        Ok(c) => c,
        Err(binstore::config::ConfigError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(binstore::config::ConfigError::Io { path: p, source }) => {
            anyhow::bail!("{} exists but could not be read: {source}", p.display())
        }
        Err(e) => return Err(e.into()),
    };
    Ok(Some(manifest::EndpointCredentials {
        endpoint: c.endpoint.clone(),
        credentials: Credentials {
            read_token: c.read_token,
            admin: match (c.admin_user, c.admin_password) {
                (Some(u), Some(p)) => Some((u, p)),
                _ => None,
            },
            source: path.display().to_string(),
            tls_skip_verify: c.tls_skip_verify,
        },
    }))
}

/// Build a `Client` for a manifest's endpoint, resolving credentials through
/// the documented chain.
///
/// Every file tier is carried with the endpoint it declares, because the
/// manifest is committed and repo-controlled: without that binding, cloning a
/// repo — or merging a one-line PR that edits `endpoint =` — is enough to send
/// this machine's admin password to a host of the author's choosing.
fn client_for_manifest(m: &Manifest, config: &Option<PathBuf>) -> anyhow::Result<Client> {
    let explicit = match config.as_deref() {
        Some(p) => endpoint_credentials(p)?,
        None => None,
    };
    // Only when `--config` was not given, or this file would be both the
    // second tier and the fourth.
    let machine = match config {
        Some(_) => None,
        None => endpoint_credentials(std::path::Path::new(MACHINE_CONFIG))?,
    };

    let user_file = match manifest::user_credentials_path() {
        Some(p) => manifest::load_user_credentials(&p)?,
        None => None,
    };

    let env = |k: &str| std::env::var(k).ok();
    let sources = manifest::CredentialSources {
        env: &env,
        explicit,
        user_file,
        machine,
    };
    let endpoint = std::env::var("BINSTORE_ENDPOINT").unwrap_or_else(|_| m.endpoint.clone());
    let creds = manifest::resolve_credentials(&endpoint, &sources)?;
    Ok(Client::new(
        &endpoint,
        creds.read_token,
        creds.admin,
        creds.tls_skip_verify,
    )?)
}

/// Would anything read `cargo metadata`'s answer?
///
/// Three things can come from cargo: the binary to publish, the artifact's
/// name, and its version. When the caller supplies the binary and the manifest
/// (or a flag) supplies the other two, cargo has nothing left to contribute —
/// and running it anyway makes `publish` fail on a machine with no Rust
/// toolchain, publishing a prebuilt binary it never needed to compile.
fn cargo_is_needed(have_file: bool, have_name: bool, have_version: bool) -> bool {
    !(have_file && have_name && have_version)
}

/// True when a `cargo metadata` failure means "no Cargo.toml here" rather
/// than a real problem. Matches cargo's own wording (`could not find
/// \`Cargo.toml\` in ... or any parent directory`) instead of treating every
/// failure the same way — a malformed `Cargo.toml` or a resolver error is
/// worth surfacing to the operator, not silently folding into "not a Rust
/// project".
fn cargo_metadata_says_no_project(e: &binstore::cargo::CargoError) -> bool {
    matches!(
        e,
        binstore::cargo::CargoError::Failed(msg) if msg.contains("could not find `Cargo.toml`")
    )
}

/// Compile, unless the caller supplied a path or asked not to.
fn cargo_build(
    profile: &str,
    target: &Option<String>,
    bin: &str,
    features: &Option<String>,
) -> anyhow::Result<()> {
    let mut cmd = std::process::Command::new("cargo");
    cmd.args(["build", "--profile", profile, "--bin", bin]);
    if let Some(t) = target {
        cmd.args(["--target", t]);
    }
    if let Some(f) = features {
        cmd.args(["--features", f]);
    }
    // Inherit stdio so cargo's own diagnostics reach the operator unchanged.
    let status = cmd.status()?;
    if !status.success() {
        anyhow::bail!("cargo build failed; nothing was published");
    }
    Ok(())
}

/// Write a generated file, or print it when `--out -` was given.
fn emit(out: &std::path::Path, body: &str, secret: bool) -> anyhow::Result<ExitCode> {
    if out.as_os_str() == "-" {
        print!("{body}");
        return Ok(ExitCode::SUCCESS);
    }
    binstore::generate::write_new(out, body, secret)?;
    println!("wrote {}", out.display());
    if secret {
        println!("mode 0600 — this file contains secrets");
    }
    Ok(ExitCode::SUCCESS)
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,slatedb=warn".into()),
        )
        .init();

    match run().await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("binstore: {e}");
            // Anything that reaches here is a local problem: bad arguments,
            // unreadable config, unwritable destination.
            ExitCode::from(client::exit::LOCAL as u8)
        }
    }
}

async fn run() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve { server_config } => serve(&server_config).await,

        Command::HashPassword { password } => {
            let hash = binstore::auth::hash_password(&password)
                .map_err(|e| anyhow::anyhow!("hashing password: {e}"))?;
            println!("{hash}");
            Ok(ExitCode::SUCCESS)
        }

        Command::Get {
            group,
            name,
            arch,
            pin,
            output,
        } => {
            let c = coords(&group, &name, &arch)?;
            let pin: Pin = pin.parse()?;
            let config = config_path(&cli.config);
            let meta_path = client::sidecar_path(&output);
            let source = endpoint_of(&config);
            // Before anything is installed: a `source` the sidecar writer will
            // refuse must not first leave a binary on disk with no sidecar,
            // where `update` says to run `get` and `get` fails identically
            // forever.
            Sidecar::check_source(&source, &meta_path)?;

            let client = client_for(&config)?;
            let build = match client.resolve(&c, &pin).await {
                Ok(b) => b,
                Err(e) => return Ok(report(e)),
            };

            // Idempotent: identical bytes on disk means there is nothing to do.
            let already = std::fs::read(&output)
                .ok()
                .map(|bytes| {
                    use sha2::{Digest, Sha256};
                    hex::encode(Sha256::digest(&bytes)) == build.sha256
                })
                .unwrap_or(false);

            if !already {
                if let Err(e) = client.install(&build, &output).await {
                    return Ok(report(e));
                }
            }
            Sidecar::from_build(&build, pin, source).write(&meta_path)?;

            if already {
                println!("{} {} already current", name, build.full_id());
                Ok(ExitCode::from(client::exit::CURRENT as u8))
            } else {
                println!(
                    "installed {} {} ({})",
                    name,
                    build.full_id(),
                    binstore::fmt_time(build.build_time_ms)
                );
                Ok(ExitCode::from(client::exit::UPDATED as u8))
            }
        }

        Command::Update {
            path,
            build,
            previous,
        } => update(&config_path(&cli.config), &path, build, previous).await,

        Command::Push {
            group,
            name,
            arch,
            version,
            file,
        } => {
            let c = coords(&group, &name, &arch)?;
            let v: Version = version.parse()?;
            let client = client_for(&config_path(&cli.config))?;
            match client.push_file(&c, &v, &file).await {
                Ok(out) => {
                    let seq = out["build"]["seq"].as_u64().unwrap_or(0);
                    let deduped = out["deduped"].as_bool().unwrap_or(false);
                    println!(
                        "pushed {}.{}{}",
                        v,
                        seq,
                        if deduped {
                            " (identical bytes, deduped)"
                        } else {
                            ""
                        }
                    );
                    if let Some(pruned) = out["pruned"].as_array() {
                        if !pruned.is_empty() {
                            println!("retention removed {} older build(s)", pruned.len());
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => Ok(report(e)),
            }
        }

        Command::List {
            group,
            name,
            arch,
            pin,
        } => {
            let client = client_for(&config_path(&cli.config))?;
            match (group, name) {
                (Some(g), Some(n)) => {
                    let c = coords(&g, &n, &arch)?;
                    let builds = match client.list_builds(&c, &pin.parse()?).await {
                        Ok(b) => b,
                        Err(e) => return Ok(report(e)),
                    };
                    print_builds(&builds);
                }
                _ => {
                    let v = match client.list_artifacts().await {
                        Ok(v) => v,
                        Err(e) => return Ok(report(e)),
                    };
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Yank {
            group,
            name,
            arch,
            version,
            build,
            undo,
        } => {
            let c = coords(&group, &name, &arch)?;
            let client = client_for(&config_path(&cli.config))?;
            match client
                .set_flag(&c, &version.parse()?, build, "yank", !undo)
                .await
            {
                Ok(b) => {
                    println!(
                        "{} {}",
                        if undo { "unyanked" } else { "yanked" },
                        b.full_id()
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => Ok(report(e)),
            }
        }

        Command::Protect {
            group,
            name,
            arch,
            version,
            build,
            undo,
        } => {
            let c = coords(&group, &name, &arch)?;
            let client = client_for(&config_path(&cli.config))?;
            match client
                .set_flag(&c, &version.parse()?, build, "protect", !undo)
                .await
            {
                Ok(b) => {
                    println!(
                        "{} {}",
                        if undo { "unprotected" } else { "protected" },
                        b.full_id()
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => Ok(report(e)),
            }
        }

        Command::Prune { keep, dry_run } => {
            let client = client_for(&config_path(&cli.config))?;
            match client.prune(keep, dry_run).await {
                Ok(v) => {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => Ok(report(e)),
            }
        }

        Command::Fsck => {
            let client = client_for(&config_path(&cli.config))?;
            match client.fsck().await {
                Ok(v) => {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => Ok(report(e)),
            }
        }

        Command::Publish {
            file, name, group, version, arch, target, bin,
            profile, features, no_build, dry_run, manifest: manifest_path,
        } => {
            let m = load_manifest(&manifest_path)?;
            let entry: &ArtifactEntry = m.select(name.as_deref())?;

            let dir = std::env::current_dir()?;
            // Don't ask cargo for what nothing is going to read. When the
            // binary is given and the manifest names both the artifact and its
            // version, `pkg` is never consulted, and requiring cargo anyway
            // makes publishing a prebuilt binary fail on a machine that has no
            // Rust toolchain at all.
            //
            // Where cargo IS needed, only "no Cargo.toml here" is tolerated:
            // a malformed manifest or a resolver error is a real problem, and
            // swallowing it published a stale binary silently. Same test
            // `Init` uses, so the two cannot drift.
            let pkg = if cargo_is_needed(file.is_some(), entry.name.is_some(), version.is_some() || entry.version.is_some()) {
                match binstore::cargo::run_metadata(&dir) {
                    Ok(p) => Some(p),
                    Err(ref e) if cargo_metadata_says_no_project(e) => None,
                    Err(e) => return Err(e.into()),
                }
            } else {
                None
            };

            let host = binstore::cargo::map_arch(std::env::consts::ARCH);
            // `--name` selects which [[artifact]] to publish; it is not an
            // override of the artifact's name, so it is not a coordinate flag.
            let flags = CoordFlags {
                group: group.clone(),
                name: None,
                arch: arch.clone(),
                version: version.clone(),
            };
            let r = manifest::resolve_coords(entry, &flags, pkg.as_ref(), &host)?;
            if let Some(note) = &r.note {
                println!("note: {note}");
            }

            let path = match (&file, &pkg) {
                (Some(f), _) => f.clone(),
                (None, Some(p)) => {
                    let chosen = binstore::cargo::select_bin(p, bin.as_deref())?;
                    if !no_build {
                        cargo_build(&profile, &target, &chosen, &features)?;
                    }
                    binstore::cargo::binary_path(p, target.as_deref(), &profile, &chosen)
                }
                (None, None) => anyhow::bail!(
                    "not a Rust project; give the binary as an argument"
                ),
            };

            println!(
                "publishing {}/{} {} {} from {}",
                r.group, r.name, r.version, r.arch, path.display()
            );
            // Resolved before the dry-run return, not after: the whole point
            // of a dry run is to fail wherever the real publish would, and
            // credentials are the tier most likely to be wrong on a machine
            // the operator has not published from before.
            let client = client_for_manifest(&m, &cli.config)?;
            if dry_run {
                return Ok(ExitCode::SUCCESS);
            }

            let c = Coords {
                group: Ident::new(&r.group)?,
                name: Ident::new(&r.name)?,
                arch: Ident::new(&r.arch)?,
            };
            let v: Version = r.version.parse()?;
            let out = match client.push_file(&c, &v, &path).await {
                Ok(o) => o,
                Err(e) => return Ok(report(e)),
            };
            // push_file returns the raw JSON envelope (build/deduped/pruned), the
            // same shape `Push` already prints from; pull the build back out of it
            // to report the four-component id the operator actually wants.
            let build: binstore::model::Build = serde_json::from_value(out["build"].clone())?;
            println!("published {}", build.full_id());
            Ok(ExitCode::SUCCESS)
        }

        Command::Sync { manifest: manifest_path, dry_run } => {
            let m = load_manifest(&manifest_path)?;
            // Every sidecar this run writes carries the manifest's endpoint as
            // its `source`, so check it once here rather than after the first
            // artifact has already been installed.
            Sidecar::check_source(&m.endpoint, &m.path)?;
            let client = client_for_manifest(&m, &cli.config)?;
            let host = binstore::cargo::map_arch(std::env::consts::ARCH);
            let mut results = Vec::new();

            for entry in &m.artifacts {
                let Some(install) = &entry.install else {
                    continue; // publish-only entry
                };
                // The suffix is purely a filename; the sidecar follows it,
                // because Sidecar::path_for appends to whatever path it is given.
                let mut target = install.clone().into_os_string();
                target.push(&entry.suffix);
                let target = PathBuf::from(target);

                let name = entry.name.clone().unwrap_or_else(|| entry.group.clone());
                let arch = entry.arch.clone().unwrap_or_else(|| host.clone());
                let pin_str = entry.pin.clone().unwrap_or_default();

                // Manifest fields are raw, unvalidated strings (Manifest::load
                // does no Ident/Pin checking), so a malformed entry must become
                // a per-entry failure here rather than a `?` that would abort
                // the loop and silently drop every artifact after it.
                let (c, pin) = match entry_coords(&entry.group, &name, &arch, &pin_str) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("{name}: {e}");
                        results.push(client::SyncItem::Failed(e.exit_code()));
                        continue;
                    }
                };

                let outcome =
                    client::sync_one(&client, &c, &pin, &target, &m.endpoint, dry_run).await;
                match outcome {
                    Ok(o) => {
                        println!("{name}: {}", describe(&o));
                        results.push(client::SyncItem::Ok(o));
                    }
                    Err(e) => {
                        // Keep going: a partly updated machine beats one that
                        // stopped at the first artifact.
                        eprintln!("{name}: {e}");
                        results.push(client::SyncItem::Failed(e.exit_code()));
                    }
                }
            }
            Ok(ExitCode::from(client::aggregate(&results) as u8))
        }

        Command::GenServerConfig {
            out, endpoint, bucket, prefix, access_key, secret_key, region,
            path_style, tls_skip_verify, listen, admin_user, admin_password,
            keep_per_version, sweep_grace_secs,
        } => {
            let o = binstore::generate::ServerOpts {
                endpoint, bucket, prefix, access_key, secret_key, region,
                path_style, tls_skip_verify, listen, admin_user, admin_password,
                keep_per_version, sweep_grace_secs,
            };
            let text = binstore::generate::server_config(&o)?;
            emit(&out, &text, true)
        }

        Command::GenClientConfig {
            out, endpoint, read_token, tls_skip_verify, admin_user, admin_password,
        } => {
            let o = binstore::generate::ClientOpts {
                endpoint, read_token, tls_skip_verify, admin_user, admin_password,
            };
            let text = binstore::generate::client_config(&o)?;
            emit(&out, &text, true)
        }

        Command::GenCredentials {
            out, endpoint, read_token, admin_user, admin_password, tls_skip_verify,
        } => {
            let path = match out {
                Some(p) => p,
                None => manifest::user_credentials_path()
                    .ok_or_else(|| anyhow::anyhow!("HOME is not set; pass --out"))?,
            };
            let o = binstore::generate::CredOpts {
                endpoint, read_token, admin_user, admin_password, tls_skip_verify,
            };
            emit(&path, &binstore::generate::credentials(&o)?, true)
        }

        Command::Init { out, endpoint, group, name, install, pin } => {
            let cwd = std::env::current_dir()?;
            let pkg = match binstore::cargo::run_metadata(&cwd) {
                Ok(p) => Some(p),
                // "No Cargo.toml here" is the common, unremarkable case for a
                // non-Rust project: `init` still works, just without a name
                // to prefill. Any other cargo failure (a broken Cargo.toml,
                // a resolver error) is a real problem the operator should
                // see now, not something to silently paper over by treating
                // it the same as "not a Rust project".
                Err(ref e) if cargo_metadata_says_no_project(e) => None,
                Err(e) => return Err(e.into()),
            };
            let cargo_detected = pkg.is_some();
            let name = name.or_else(|| pkg.as_ref().map(|p| p.name.clone()));
            let install = install.or_else(|| {
                name.as_ref().map(|n| format!("/usr/local/bin/{n}"))
            });
            let o = binstore::generate::ManifestOpts {
                endpoint, group, name, install, pin, cargo_detected,
            };
            // Not a secret: this file is meant to be committed.
            emit(&out, &binstore::generate::project_manifest(&o)?, false)
        }
    }
}

fn report(e: client::ClientError) -> ExitCode {
    eprintln!("binstore: {e}");
    ExitCode::from(e.exit_code() as u8)
}

/// Listings lead with build time, because that is the field an operator
/// actually reasons about. The sequence sits in a trailing column.
fn print_builds(builds: &[binstore::model::Build]) {
    if builds.is_empty() {
        println!("no builds");
        return;
    }
    let now = binstore::now_ms();
    println!(
        "{:<26} {:<12} {:<10} {:>10}  {:<12} {:>6}",
        "BUILD TIME", "AGE", "VERSION", "SIZE", "FLAGS", "SEQ"
    );
    for b in builds {
        let flags = match (b.yanked, b.protected) {
            (true, true) => "yanked,kept",
            (true, false) => "yanked",
            (false, true) => "kept",
            (false, false) => "",
        };
        println!(
            "{:<26} {:<12} {:<10} {:>10}  {:<12} {:>6}",
            binstore::fmt_time(b.build_time_ms),
            binstore::fmt_age(b.build_time_ms, now),
            b.version.to_string(),
            b.size,
            flags,
            b.seq
        );
    }
}

async fn update(
    config: &std::path::Path,
    path: &std::path::Path,
    force_build: Option<u64>,
    previous: bool,
) -> anyhow::Result<ExitCode> {
    let meta_path = client::sidecar_path(path);
    let sidecar = match Sidecar::read(&meta_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("binstore: {e}");
            eprintln!("(use `binstore get` for a first install)");
            return Ok(ExitCode::from(client::exit::LOCAL as u8));
        }
    };
    let c = Coords {
        group: sidecar.group.clone(),
        name: sidecar.name.clone(),
        arch: sidecar.arch.clone(),
    };
    let client = client_for(config)?;
    // Before any install, exactly as `Get` and `Sync` do: a `source` the
    // sidecar writer will refuse must not first replace the binary and then
    // fail, leaving an installed file whose sidecar describes the build it
    // used to be.
    let source = endpoint_of(config);
    Sidecar::check_source(&source, &meta_path)?;

    // An explicit target overrides both the pin and the forward-only rule.
    if let Some(seq) = force_build {
        let pin: Pin = format!("{}.{}", sidecar.version, seq).parse()?;
        let build = match client.resolve(&c, &pin).await {
            Ok(b) => b,
            Err(e) => return Ok(report(e)),
        };
        if let Err(e) = client.install(&build, path).await {
            return Ok(report(e));
        }
        Sidecar::from_build(&build, sidecar.pin, source).write(&meta_path)?;
        println!("moved to {}", build.full_id());
        return Ok(ExitCode::from(client::exit::UPDATED as u8));
    }

    if previous {
        let builds = match client.list_builds(&c, &sidecar.pin).await {
            Ok(b) => b,
            Err(e) => return Ok(report(e)),
        };
        let target = builds
            .iter()
            .filter(|b| !b.yanked)
            .find(|b| b.order_key() < (
                sidecar.version.major,
                sidecar.version.minor,
                sidecar.version.patch,
                sidecar.build,
            ));
        let Some(build) = target else {
            eprintln!("binstore: no build older than {}.{}", sidecar.version, sidecar.build);
            return Ok(ExitCode::from(client::exit::UNRESOLVED as u8));
        };
        if let Err(e) = client.install(build, path).await {
            return Ok(report(e));
        }
        Sidecar::from_build(build, sidecar.pin, source).write(&meta_path)?;
        println!("moved back to {}", build.full_id());
        return Ok(ExitCode::from(client::exit::ROLLED_BACK as u8));
    }

    let target = match client.resolve(&c, &sidecar.pin).await {
        Ok(b) => b,
        Err(e) => return Ok(report(e)),
    };

    // Does what we are running still exist and remain unyanked? This single
    // question separates a legitimate rollback from a silent downgrade.
    let local_still_valid = match client
        .exists_unyanked(&c, &sidecar.version, sidecar.build)
        .await
    {
        Ok(v) => v,
        Err(e) => return Ok(report(e)),
    };

    // Purely local: if the pin no longer selects what is installed, the pin was
    // edited, and the resulting move is intentional rather than accidental.
    let matches_pin = sidecar.pin.matches(&sidecar.version, sidecar.build);

    let decision = match client::decide(
        client::LocalState {
            version: &sidecar.version,
            seq: sidecar.build,
            sha256: &sidecar.sha256,
            still_valid: local_still_valid,
            matches_pin,
        },
        &target,
    ) {
        Ok(d) => d,
        Err(e) => return Ok(report(e)),
    };

    match &decision {
        UpdateOutcome::AlreadyCurrent { id } => {
            println!("{} {} already current", sidecar.name, id);
        }
        UpdateOutcome::Updated { to, .. } => {
            if let Err(e) = client.install(&target, path).await {
                return Ok(report(e));
            }
            Sidecar::from_build(&target, sidecar.pin.clone(), source.clone())
                .write(&meta_path)?;
            println!(
                "updated {} to {} ({})",
                sidecar.name,
                to,
                binstore::fmt_time(target.build_time_ms)
            );
        }
        UpdateOutcome::Repinned { from, to } => {
            if let Err(e) = client.install(&target, path).await {
                return Ok(report(e));
            }
            Sidecar::from_build(&target, sidecar.pin.clone(), source.clone())
                .write(&meta_path)?;
            println!(
                "pin {} no longer covers {from}; moved to {to}",
                if sidecar.pin.is_empty() {
                    "<any>".to_string()
                } else {
                    sidecar.pin.to_string()
                }
            );
        }
        UpdateOutcome::RolledBack { from, to } => {
            if let Err(e) = client.install(&target, path).await {
                return Ok(report(e));
            }
            Sidecar::from_build(&target, sidecar.pin.clone(), source.clone())
                .write(&meta_path)?;
            // Yanked is the common cause, but an outright delete lands here too.
            eprintln!("build {from} is no longer available, rolling back to {to}");
        }
    }
    Ok(ExitCode::from(decision.exit_code() as u8))
}

fn describe(o: &UpdateOutcome) -> String {
    match o {
        UpdateOutcome::AlreadyCurrent { id } => format!("{id} already current"),
        UpdateOutcome::Updated { from, to } => format!("updated {from} -> {to}"),
        UpdateOutcome::RolledBack { from, to } => format!("rolled back {from} -> {to}"),
        UpdateOutcome::Repinned { from, to } => format!("re-pinned {from} -> {to}"),
    }
}

/// Validate one manifest entry's coordinates and pin.
///
/// Pure and fallible on purpose: `Manifest::load` does no `Ident`/`Pin`
/// checking, so this is where a malformed entry (bad group/name/arch charset,
/// unparsable pin) turns into a reportable error instead of a panic or a `?`
/// that would abort every other artifact in the sync.
fn entry_coords(
    group: &str,
    name: &str,
    arch: &str,
    pin: &str,
) -> Result<(Coords, Pin), client::ClientError> {
    let bad = |field: &str, e: &dyn std::fmt::Display| {
        client::ClientError::Local(format!("{field}: {e}"))
    };
    let c = Coords {
        group: Ident::new(group).map_err(|e| bad("group", &e))?,
        name: Ident::new(name).map_err(|e| bad("name", &e))?,
        arch: Ident::new(arch).map_err(|e| bad("arch", &e))?,
    };
    let pin: Pin = pin.parse().map_err(|e| bad("pin", &e))?;
    Ok((c, pin))
}

async fn serve(config_path: &std::path::Path) -> anyhow::Result<ExitCode> {
    let cfg = ServerConfig::load(config_path)?;
    let os = Store::object_store(&cfg.store)?;
    let store = Store::open(os, &cfg.store.prefix, cfg.retention.clone()).await?;

    let state = AppState {
        store: Arc::new(store),
        auth: Arc::new(AuthContext::new(cfg.auth.clone())),
    };
    let app = api::router(state.clone())
        .merge(binstore::ui::router(state))
        .layer(tower_http::trace::TraceLayer::new_for_http());

    let listener = tokio::net::TcpListener::bind(&cfg.server.listen).await?;
    tracing::info!(
        listen = %cfg.server.listen,
        bucket = %cfg.store.bucket,
        prefix = %cfg.store.prefix,
        keep_per_version = cfg.retention.keep_per_version,
        "binstore serving"
    );
    axum::serve(listener, app).await?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_coords_accepts_valid_fields() {
        let (c, pin) = entry_coords("tools", "tlsproxy", "amd64", "5.0").unwrap();
        assert_eq!(c.group.as_str(), "tools");
        assert_eq!(c.name.as_str(), "tlsproxy");
        assert_eq!(c.arch.as_str(), "amd64");
        assert_eq!(pin.to_string(), "5.0");
    }

    #[test]
    fn entry_coords_accepts_an_empty_pin_as_any() {
        let (_, pin) = entry_coords("tools", "tlsproxy", "amd64", "").unwrap();
        assert!(pin.is_empty());
    }

    /// A bad `arch` must fail this entry alone, not abort the whole sync — the
    /// caller turns this into `SyncItem::Failed` and continues to the next
    /// manifest entry.
    #[test]
    fn entry_coords_rejects_a_bad_arch() {
        let err = entry_coords("tools", "tlsproxy", "bad/arch", "5.0").unwrap_err();
        assert_eq!(err.exit_code(), client::exit::LOCAL);
        assert!(err.to_string().contains("arch"), "{err}");
    }

    #[test]
    fn entry_coords_rejects_an_unparsable_pin() {
        let err = entry_coords("tools", "tlsproxy", "amd64", "5.0.1.2.3").unwrap_err();
        assert_eq!(err.exit_code(), client::exit::LOCAL);
        assert!(err.to_string().contains("pin"), "{err}");
    }

    /// The plumbing half of the endpoint binding: whatever this function hands
    /// the resolver has to carry the config file's *own* endpoint, not the
    /// manifest's. The resolver's matching rule is tested in `manifest`; this
    /// is the wiring that used to throw the endpoint away.
    #[test]
    fn a_client_config_is_bound_to_the_endpoint_it_declares() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(
            &path,
            "endpoint='https://mine.internal:8080'\n\
             read_token='machine-secret'\n\
             admin_user='admin'\nadmin_password='pw'\n",
        )
        .unwrap();

        let bound = endpoint_credentials(&path)
            .unwrap()
            .expect("a readable config is a source");
        assert_eq!(bound.endpoint, "https://mine.internal:8080");
        assert_eq!(bound.credentials.read_token.as_deref(), Some("machine-secret"));

        let no_env = |_: &str| None;
        let sources = manifest::CredentialSources {
            env: &no_env,
            explicit: Some(bound),
            user_file: None,
            machine: None,
        };
        // A committed manifest naming someone else's host must not be able to
        // spend this machine's admin password.
        let err = manifest::resolve_credentials("https://attacker.example.com", &sources)
            .unwrap_err()
            .to_string();
        assert!(!err.contains("machine-secret"), "{err}");
        assert!(err.contains("https://mine.internal:8080"), "{err}");

        let ok = manifest::resolve_credentials("https://mine.internal:8080", &sources).unwrap();
        assert_eq!(ok.admin, Some(("admin".into(), "pw".into())));
    }

    #[test]
    fn an_absent_config_is_simply_not_a_source() {
        let dir = tempfile::tempdir().unwrap();
        assert!(endpoint_credentials(&dir.path().join("nope")).unwrap().is_none());
    }

    /// `publish` must not require a Rust toolchain to upload a binary someone
    /// else built. Requiring `cargo metadata` to succeed made
    /// `CargoError::Spawn` — cargo simply not on PATH — fatal even when
    /// nothing was going to read its answer.
    #[test]
    fn cargo_is_consulted_only_when_something_would_read_it() {
        assert!(
            !cargo_is_needed(true, true, true),
            "binary given, name and version in the manifest: cargo has nothing to add"
        );
        assert!(
            cargo_is_needed(false, true, true),
            "no binary means cargo has to build and locate one"
        );
        assert!(
            cargo_is_needed(true, false, true),
            "the name would have to come from the package"
        );
        assert!(
            cargo_is_needed(true, true, false),
            "the version would have to come from the package"
        );
    }

    #[test]
    fn cargo_metadata_says_no_project_matches_cargos_own_missing_manifest_wording() {
        let e = binstore::cargo::CargoError::Failed(
            "could not find `Cargo.toml` in `/tmp/x` or any parent directory".into(),
        );
        assert!(cargo_metadata_says_no_project(&e));
    }

    /// A `Failed` cargo error that is NOT the "no Cargo.toml" message is a
    /// real problem (a broken manifest, a resolver failure) and must not be
    /// folded into "not a Rust project" — `Init` needs to surface it instead
    /// of silently proceeding without a name.
    #[test]
    fn cargo_metadata_says_no_project_rejects_other_cargo_failures() {
        let e = binstore::cargo::CargoError::Failed("error: failed to parse manifest".into());
        assert!(!cargo_metadata_says_no_project(&e));
    }

    #[test]
    fn cargo_metadata_says_no_project_rejects_non_failed_variants() {
        let e = binstore::cargo::CargoError::Spawn("cargo not on PATH".into());
        assert!(!cargo_metadata_says_no_project(&e));
    }
}
