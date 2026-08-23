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
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "binstore", version, long_version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("BINSTORE_BUILD_ID"), ")"), about = "Self-hosted binary store")]
struct Cli {
    /// Client config (endpoint and credentials). Defaults to
    /// /etc/binstore/config, which is also the last credential tier.
    ///
    /// Optional rather than defaulted so the machine-wide file can stay the
    /// tier the spec describes: consulted last, after the per-user credentials
    /// file, unless the operator named it explicitly.
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run manifest-driven client operations with explicit local config files.
    Client {
        /// Remote endpoint and credentials config.
        #[arg(short = 'r', long = "remote", default_value = "remote.toml")]
        remote: PathBuf,
        /// Local artifact metadata manifest.
        #[arg(short = 'm', long = "meta", default_value = "meta.toml")]
        meta: PathBuf,
        #[command(subcommand)]
        command: ClientCommand,
    },
    #[command(hide = true)]
    Catalog(CatalogArgs),
    #[command(hide = true)]
    DeleteSelector(DeleteArgs),
    /// Run the server.
    Serve {
        /// Local server config. Matches `gen-server-config --out`.
        #[arg(long, short = 's', default_value = "server.toml")]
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
    /// Publish a build using binstore.toml's `path` and `build_cmd`.
    Publish {
        #[command(flatten)]
        args: PublishArgs,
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
        #[arg(long, default_value = "server.toml")]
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
        /// Expose /public/{group}/{artifact}/latest without authentication.
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        default_public_download: bool,
        #[arg(long, default_value = "admin")]
        admin_user: String,
        #[arg(long)]
        admin_password: String,
        /// Mark browser sessions Secure. Set false only for a plain-HTTP UI.
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        cookie_secure: bool,
        /// SlateDB manifest/compaction polling cadence. The default suits this single-instance store.
        #[arg(long, default_value_t = 60)]
        slatedb_poll_interval_secs: u64,
        #[arg(long, default_value_t = 20)]
        keep_per_version: usize,
        #[arg(long, default_value_t = 3600)]
        sweep_grace_secs: u64,
        /// Periodic retention/sweep interval in seconds; 0 disables it.
        #[arg(long, default_value_t = 3600)]
        prune_interval_secs: u64,
    },
    /// Write remote.toml credentials and a matching meta.toml manifest.
    GenClientConfig {
        /// Credentials output. --out remains as a compatibility alias.
        #[arg(long, visible_alias = "out", default_value = "remote.toml")]
        remote_out: PathBuf,
        /// Artifact metadata output.
        #[arg(long, default_value = "meta.toml")]
        meta_out: PathBuf,
        #[arg(long)]
        endpoint: String,
        /// Artifact group written to meta.toml.
        #[arg(long)]
        group: String,
        /// Artifact name; defaults to the current directory name.
        #[arg(long)]
        name: Option<String>,
        /// Pull destination written to meta.toml.
        #[arg(long)]
        install: Option<String>,
        /// Pull pin written to meta.toml.
        #[arg(long)]
        pin: Option<String>,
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
    /// Write a project manifest; `name` is prefilled from the current
    /// directory's name unless --name overrides it.
    Init {
        #[arg(long, default_value = "meta.toml")]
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

#[derive(Subcommand)]
enum ClientCommand {
    /// Build and upload the artifact selected from the metadata manifest.
    Publish(PublishArgs),
    /// Install or update every installable artifact in the metadata manifest.
    Pull {
        /// Report what would change without touching any file.
        #[arg(long)]
        dry_run: bool,
    },
    /// Discover groups, artifacts, versions, and builds.
    List(CatalogArgs),
    /// Preview and delete all builds selected by a 1-4 component version prefix.
    Delete(DeleteArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
}

#[derive(Args)]
struct CatalogArgs {
    #[command(subcommand)]
    command: CatalogCommand,
    /// Maximum rows returned by this page (1-500).
    #[arg(long, default_value_t = 50, global = true)]
    limit: usize,
    /// Continue from a previous page's next_cursor.
    #[arg(long, global = true)]
    cursor: Option<String>,
    #[arg(long, value_enum, default_value_t = OutputFormat::Table, global = true)]
    format: OutputFormat,
}

#[derive(Subcommand)]
enum CatalogCommand {
    Groups,
    Artifacts {
        #[arg(long)]
        group: String,
    },
    Versions {
        #[arg(long)]
        group: String,
        #[arg(long)]
        artifact: String,
        #[arg(long)]
        arch: Option<String>,
    },
    Builds {
        #[arg(long)]
        group: String,
        #[arg(long)]
        artifact: String,
        #[arg(long)]
        arch: String,
        #[arg(long, default_value = "")]
        version: String,
    },
}

#[derive(Args)]
struct DeleteArgs {
    #[arg(long)]
    group: String,
    #[arg(long)]
    artifact: String,
    #[arg(long)]
    arch: Option<String>,
    /// Version selector with 1-4 numeric components, such as 5 or 5.4.6.12.
    #[arg(long)]
    version: String,
    /// Permit deletion of protected builds in the selection.
    #[arg(long)]
    include_protected: bool,
    /// Execute without an interactive confirmation.
    #[arg(long)]
    yes: bool,
    /// Print the exact deletion plan without deleting.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
struct PublishArgs {
    /// Binary to publish. Given explicitly, no build is run and the
    /// manifest's `path` is ignored.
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
    /// Publish what is already built, without running build_cmd.
    #[arg(long)]
    no_build: bool,
    /// Resolve and print, build nothing, upload nothing.
    #[arg(long)]
    dry_run: bool,
}

fn detect_arch() -> String {
    binstore::arch::map_arch(std::env::consts::ARCH)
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
            manifest::discover(&cwd).ok_or(manifest::ManifestError::NotFound(cwd))?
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
            // Not "exists but could not be read": an EACCES on the *parent*
            // directory produces the same `io::Error` with no guarantee the
            // file is even there.
            anyhow::bail!("{}: could not be read: {source}", p.display())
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

/// Run an artifact's `build_cmd` through a shell, in the manifest's directory.
///
/// A shell, because build lines are written with `&&`, pipes and environment
/// prefixes. Stdio is inherited so the build's own diagnostics reach the
/// operator unchanged.
fn run_build_cmd(cmd: &str, dir: &std::path::Path) -> anyhow::Result<()> {
    println!("running: {cmd}   (in {})", dir.display());
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .current_dir(dir)
        .status()
        .map_err(|e| {
            anyhow::anyhow!("could not run build_cmd `{cmd}` in {}: {e}", dir.display())
        })?;
    if !status.success() {
        match status.code() {
            Some(c) => anyhow::bail!("build_cmd failed (exit {c}); nothing was published"),
            None => anyhow::bail!("build_cmd was killed by a signal; nothing was published"),
        }
    }
    Ok(())
}

async fn probe_version(path: &std::path::Path) -> anyhow::Result<Version> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        tokio::process::Command::new(path)
            .arg("--version")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "version probe timed out after 1 second: {} --version",
            path.display()
        )
    })??;
    if !output.status.success() {
        anyhow::bail!(
            "version probe failed with {}: {} --version",
            output.status,
            path.display()
        );
    }
    if output.stdout.len() > 4096 {
        anyhow::bail!("version probe output exceeds 4096 bytes");
    }
    let stdout = std::str::from_utf8(&output.stdout)?.trim();
    let lines: Vec<_> = stdout.lines().collect();
    if lines.len() != 1 {
        anyhow::bail!("version probe must print exactly one non-empty line");
    }
    let words: Vec<_> = lines[0].split_whitespace().collect();
    if !(words.len() == 1 || words.len() == 2) {
        anyhow::bail!("version probe must print `1.0.0` or `name 1.0.0`");
    }
    words
        .last()
        .unwrap()
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid probed version: {e}"))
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

fn emit_client_files(
    remote: &std::path::Path,
    remote_body: &str,
    meta: &std::path::Path,
    meta_body: &str,
) -> anyhow::Result<ExitCode> {
    if remote.as_os_str() == "-" || meta.as_os_str() == "-" {
        anyhow::bail!("paired client config generation requires file paths, not --out -");
    }
    if remote == meta {
        anyhow::bail!("--remote-out and --meta-out must be different paths");
    }
    if remote.exists() {
        return Err(binstore::generate::GenError::Exists(remote.into()).into());
    }
    if meta.exists() {
        return Err(binstore::generate::GenError::Exists(meta.into()).into());
    }
    binstore::generate::write_new(remote, remote_body, true)?;
    if let Err(e) = binstore::generate::write_new(meta, meta_body, false) {
        let _ = std::fs::remove_file(remote);
        return Err(e.into());
    }
    println!("wrote {} (mode 0600, contains secrets)", remote.display());
    println!("wrote {} (mode 0644)", meta.display());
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
    let Cli {
        config: global_config,
        command,
    } = Cli::parse();
    let (config, command) = match command {
        Command::Client {
            remote,
            meta,
            command,
        } => {
            if global_config.is_some() {
                anyhow::bail!("use client --remote instead of global --config");
            }
            let command = match command {
                ClientCommand::Publish(args) => Command::Publish {
                    args,
                    manifest: Some(meta),
                },
                ClientCommand::Pull { dry_run } => Command::Sync {
                    manifest: Some(meta),
                    dry_run,
                },
                ClientCommand::List(args) => Command::Catalog(args),
                ClientCommand::Delete(args) => Command::DeleteSelector(args),
            };
            (Some(remote), command)
        }
        command => (global_config, command),
    };

    match command {
        Command::Client { .. } => unreachable!("client commands are normalized above"),
        Command::Catalog(args) => {
            if !(1..=500).contains(&args.limit) {
                anyhow::bail!("--limit must be between 1 and 500");
            }
            let client = client_for(&config_path(&config))?;
            let (items, next) = match args.command {
                CatalogCommand::Groups => {
                    let p = client
                        .catalog_groups(args.limit, args.cursor.as_deref())
                        .await
                        .map_err(anyhow::Error::new)?;
                    (serde_json::to_value(p.items)?, p.next_cursor)
                }
                CatalogCommand::Artifacts { group } => {
                    let p = client
                        .catalog_artifacts(&Ident::new(group)?, args.limit, args.cursor.as_deref())
                        .await
                        .map_err(anyhow::Error::new)?;
                    (serde_json::to_value(p.items)?, p.next_cursor)
                }
                CatalogCommand::Versions {
                    group,
                    artifact,
                    arch,
                } => {
                    let arch = arch.map(Ident::new).transpose()?;
                    let p = client
                        .catalog_versions(
                            &Ident::new(group)?,
                            &Ident::new(artifact)?,
                            arch.as_ref(),
                            args.limit,
                            args.cursor.as_deref(),
                        )
                        .await
                        .map_err(anyhow::Error::new)?;
                    (serde_json::to_value(p.items)?, p.next_cursor)
                }
                CatalogCommand::Builds {
                    group,
                    artifact,
                    arch,
                    version,
                } => {
                    let c = Coords {
                        group: Ident::new(group)?,
                        name: Ident::new(artifact)?,
                        arch: Ident::new(arch)?,
                    };
                    let p = client
                        .catalog_builds(&c, &version.parse()?, args.limit, args.cursor.as_deref())
                        .await
                        .map_err(anyhow::Error::new)?;
                    (serde_json::to_value(p.items)?, p.next_cursor)
                }
            };
            match args.format {
                OutputFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({"items": items, "next_cursor": next})
                    )?
                ),
                OutputFormat::Table => {
                    for item in items.as_array().into_iter().flatten() {
                        if let Some(s) = item.as_str() {
                            println!("{s}");
                        } else if item.get("version").is_some() {
                            let b: binstore::model::Build = serde_json::from_value(item.clone())?;
                            print_builds(&[b]);
                        } else {
                            println!("{}", serde_json::to_string(item)?);
                        }
                    }
                    if let Some(cursor) = next {
                        eprintln!("next_cursor={cursor}");
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::DeleteSelector(args) => {
            let selector: Pin = args.version.parse()?;
            if selector.is_empty() {
                anyhow::bail!("--version delete selector cannot be empty");
            }
            let c = coords(&args.group, &args.artifact, &args.arch)?;
            let client = client_for(&config_path(&config))?;
            let plan = match client.plan_delete(&c, &selector).await {
                Ok(p) => p,
                Err(e) => return Ok(report(e)),
            };
            println!(
                "selector {} matches {} build(s), {} protected",
                selector,
                plan.builds.len(),
                plan.protected
            );
            print_builds(&plan.builds);
            if plan.builds.is_empty() || args.dry_run {
                return Ok(ExitCode::SUCCESS);
            }
            if plan.protected > 0 && !args.include_protected {
                anyhow::bail!(
                    "selection contains protected builds; pass --include-protected to delete them"
                );
            }
            if !args.yes {
                if !std::io::stdin().is_terminal() {
                    anyhow::bail!("refusing non-interactive deletion without --yes");
                }
                eprint!("Type `{}` to confirm deletion: ", selector);
                use std::io::Write;
                std::io::stderr().flush()?;
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if answer.trim() != selector.to_string() {
                    anyhow::bail!("confirmation did not match; nothing deleted");
                }
            }
            let deleted = match client
                .execute_delete(&c, &selector, &plan.token, args.include_protected)
                .await
            {
                Ok(v) => v,
                Err(e) => return Ok(report(e)),
            };
            println!(
                "deleted {} build(s); unreferenced blobs are removed by the scheduled sweep",
                deleted.len()
            );
            Ok(ExitCode::SUCCESS)
        }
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
            let config_path = config_path(&config);
            let meta_path = client::sidecar_path(&output);
            let source = endpoint_of(&config_path);
            // Before anything is installed: a `source` the sidecar writer will
            // refuse must not first leave a binary on disk with no sidecar,
            // where `update` says to run `get` and `get` fails identically
            // forever.
            Sidecar::check_source(&source, &meta_path)?;

            let client = client_for(&config_path)?;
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

            if !already && let Err(e) = client.install(&build, &output).await {
                return Ok(report(e));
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
        } => update(&config_path(&config), &path, build, previous).await,

        Command::Push {
            group,
            name,
            arch,
            version,
            file,
        } => {
            let c = coords(&group, &name, &arch)?;
            let v: Version = version.parse()?;
            let client = client_for(&config_path(&config))?;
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
                    if let Some(pruned) = out["pruned"].as_array()
                        && !pruned.is_empty()
                    {
                        println!("retention removed {} older build(s)", pruned.len());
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
            let client = client_for(&config_path(&config))?;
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
            let client = client_for(&config_path(&config))?;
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
            let client = client_for(&config_path(&config))?;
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
            let client = client_for(&config_path(&config))?;
            match client.prune(keep, dry_run).await {
                Ok(v) => {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => Ok(report(e)),
            }
        }

        Command::Fsck => {
            let client = client_for(&config_path(&config))?;
            match client.fsck().await {
                Ok(v) => {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => Ok(report(e)),
            }
        }

        Command::Publish {
            args:
                PublishArgs {
                    file,
                    name,
                    group,
                    version,
                    arch,
                    no_build,
                    dry_run,
                },
            manifest: manifest_path,
        } => {
            let m = load_manifest(&manifest_path)?;
            let entry: &ArtifactEntry = m.select(name.as_deref())?;

            let host = binstore::arch::map_arch(std::env::consts::ARCH);
            // `--name` selects which [[artifact]] to publish; it is not an
            // override of the artifact's name, so it is not a coordinate flag.
            let flags = CoordFlags {
                group: group.clone(),
                name: None,
                arch: arch.clone(),
                version: version.clone(),
            };
            let r = manifest::resolve_identity(entry, &flags, &host)?;
            let version_spec = version.as_deref().or(entry.version.as_deref());
            if let Some(raw) = version_spec.filter(|v| *v != "probe") {
                let _: Version = raw.parse()?;
            }
            let c = Coords {
                group: Ident::new(&r.group)?,
                name: Ident::new(&r.name)?,
                arch: Ident::new(&r.arch)?,
            };

            // An explicit binary wins and suppresses the build: that is
            // already what the positional argument means.
            let path = match (&file, entry.resolved_path(m.dir())) {
                (Some(f), _) => f.clone(),
                (None, Some(p)) => p,
                (None, None) => anyhow::bail!(
                    "artifact `{}` declares no `path`; add `path = \"...\"` to {} \
                     or give the binary as an argument",
                    r.name,
                    m.path.display()
                ),
            };

            if dry_run {
                let client = client_for_manifest(&m, &config)?;
                if file.is_none()
                    && !no_build
                    && let Some(cmd) = &entry.build_cmd
                {
                    println!("would run: {cmd}   (in {})", m.dir().display());
                }
                let shown_version = match version_spec {
                    Some("probe") => "<probe from binary --version>".to_string(),
                    Some(v) => v.to_string(),
                    None => match client.resolve(&c, &Pin::any()).await {
                        Ok(b) => b.version.to_string(),
                        Err(binstore::client::ClientError::Unresolved(_)) => anyhow::bail!(
                            "no remote version exists for {}/{} {}; set version, pass --version, or use version = \"probe\"",
                            r.group,
                            r.name,
                            r.arch
                        ),
                        Err(e) => return Ok(report(e)),
                    },
                };
                println!(
                    "would publish {}/{} {} {} from {}",
                    r.group,
                    r.name,
                    shown_version,
                    r.arch,
                    path.display()
                );
                return Ok(ExitCode::SUCCESS);
            }

            if file.is_none()
                && !no_build
                && let Some(cmd) = &entry.build_cmd
            {
                run_build_cmd(cmd, m.dir())?;
            }

            // Checked before credentials are touched. Existence, not
            // freshness: a build that finds nothing to do does not rewrite its
            // output, so an mtime comparison would reject legitimate no-op
            // rebuilds.
            //
            // The base-directory hint belongs only to a manifest `path` that
            // is itself relative — a path accidentally written relative to
            // the cwd is the mistake it exists to catch. An absolute `path`
            // was passed through unchanged by `resolved_path`, so the hint
            // would be false for it. A positional argument IS cwd-relative,
            // so saying the same thing about it would also be false.
            let what = if path.is_file() {
                None
            } else if path.exists() {
                Some("is not a regular file")
            } else {
                Some("does not exist")
            };
            if let Some(what) = what {
                match (&file, &entry.path) {
                    (None, Some(declared)) if declared.is_relative() => anyhow::bail!(
                        "{} {what} (path is relative to {}, where {} lives)",
                        declared.display(),
                        m.dir().display(),
                        m.path.display()
                    ),
                    _ => anyhow::bail!("{} {what}", path.display()),
                }
            }

            let client = client_for_manifest(&m, &config)?;
            let v = match version_spec {
                Some("probe") => probe_version(&path).await?,
                Some(v) => v.parse()?,
                None => match client.resolve(&c, &Pin::any()).await {
                    Ok(b) => b.version,
                    Err(binstore::client::ClientError::Unresolved(_)) => anyhow::bail!(
                        "no remote version exists for {}/{} {}; set version, pass --version, or use version = \"probe\"",
                        r.group,
                        r.name,
                        r.arch
                    ),
                    Err(e) => return Ok(report(e)),
                },
            };
            println!(
                "publishing {}/{} {} {} from {}",
                r.group,
                r.name,
                v,
                r.arch,
                path.display()
            );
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

        Command::Sync {
            manifest: manifest_path,
            dry_run,
        } => {
            let m = load_manifest(&manifest_path)?;
            // Every sidecar this run writes carries the manifest's endpoint as
            // its `source`, so check it once here rather than after the first
            // artifact has already been installed.
            Sidecar::check_source(&m.endpoint, &m.path)?;
            let client = client_for_manifest(&m, &config)?;
            let host = binstore::arch::map_arch(std::env::consts::ARCH);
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
            out,
            endpoint,
            bucket,
            prefix,
            access_key,
            secret_key,
            region,
            path_style,
            tls_skip_verify,
            listen,
            default_public_download,
            admin_user,
            admin_password,
            cookie_secure,
            slatedb_poll_interval_secs,
            keep_per_version,
            sweep_grace_secs,
            prune_interval_secs,
        } => {
            let o = binstore::generate::ServerOpts {
                endpoint,
                bucket,
                prefix,
                access_key,
                secret_key,
                region,
                path_style,
                tls_skip_verify,
                listen,
                default_public_download,
                admin_user,
                admin_password,
                cookie_secure,
                slatedb_poll_interval_secs,
                keep_per_version,
                sweep_grace_secs,
                prune_interval_secs,
            };
            let text = binstore::generate::server_config(&o)?;
            emit(&out, &text, true)
        }

        Command::GenClientConfig {
            remote_out,
            meta_out,
            endpoint,
            group,
            name,
            install,
            pin,
            read_token,
            tls_skip_verify,
            admin_user,
            admin_password,
        } => {
            let remote = binstore::generate::ClientOpts {
                endpoint: endpoint.clone(),
                read_token,
                tls_skip_verify,
                admin_user,
                admin_password,
            };
            let cwd = std::env::current_dir()?;
            let name = name.or_else(|| cwd.file_name().map(|n| n.to_string_lossy().into_owned()));
            let meta = binstore::generate::ManifestOpts {
                endpoint,
                group,
                name,
                install,
                pin,
            };
            emit_client_files(
                &remote_out,
                &binstore::generate::client_config(&remote)?,
                &meta_out,
                &binstore::generate::project_manifest(&meta)?,
            )
        }

        Command::GenCredentials {
            out,
            endpoint,
            read_token,
            admin_user,
            admin_password,
            tls_skip_verify,
        } => {
            let path = match out {
                Some(p) => p,
                None => manifest::user_credentials_path()
                    .ok_or_else(|| anyhow::anyhow!("HOME is not set; pass --out"))?,
            };
            let o = binstore::generate::CredOpts {
                endpoint,
                read_token,
                admin_user,
                admin_password,
                tls_skip_verify,
            };
            emit(&path, &binstore::generate::credentials(&o)?, true)
        }

        Command::Init {
            out,
            endpoint,
            group,
            name,
            install,
            pin,
        } => {
            let cwd = std::env::current_dir()?;
            // The directory name is the best guess available now that nothing
            // reads Cargo.toml. It is only a prefill: --name overrides it, and
            // the emitted template shows every field publish needs.
            let name = name.or_else(|| cwd.file_name().map(|n| n.to_string_lossy().into_owned()));
            let install = install.or_else(|| name.as_ref().map(|n| format!("/usr/local/bin/{n}")));
            let o = binstore::generate::ManifestOpts {
                endpoint,
                group,
                name,
                install,
                pin,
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
        let target = builds.iter().filter(|b| !b.yanked).find(|b| {
            b.order_key()
                < (
                    sidecar.version.major,
                    sidecar.version.minor,
                    sidecar.version.patch,
                    sidecar.build,
                )
        });
        let Some(build) = target else {
            eprintln!(
                "binstore: no build older than {}.{}",
                sidecar.version, sidecar.build
            );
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
            Sidecar::from_build(&target, sidecar.pin.clone(), source.clone()).write(&meta_path)?;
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
            Sidecar::from_build(&target, sidecar.pin.clone(), source.clone()).write(&meta_path)?;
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
            Sidecar::from_build(&target, sidecar.pin.clone(), source.clone()).write(&meta_path)?;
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

async fn run_periodic_prune(store: &Store, retention: &binstore::config::RetentionConfig) {
    let removed = match store.prune_all(retention.keep_per_version, false).await {
        Ok(removed) => removed,
        Err(e) => {
            tracing::error!(error = %e, "periodic metadata prune failed");
            return;
        }
    };
    match store.sweep(retention.sweep_grace_secs, false).await {
        Ok(sweep) => tracing::info!(
            removed_builds = removed.len(),
            swept_objects = sweep.deleted.len(),
            swept_staging = sweep.deleted_staging.len(),
            skipped_young = sweep.skipped_young,
            "periodic prune completed"
        ),
        Err(e) => tracing::error!(
            error = %e,
            removed_builds = removed.len(),
            "periodic object sweep failed after metadata prune"
        ),
    }
}

fn spawn_periodic_prune(
    store: Arc<Store>,
    retention: binstore::config::RetentionConfig,
) -> Option<tokio::task::JoinHandle<()>> {
    if retention.prune_interval_secs == 0 {
        return None;
    }
    Some(tokio::spawn(async move {
        let period = std::time::Duration::from_secs(retention.prune_interval_secs);
        let start = tokio::time::Instant::now() + period;
        let mut ticker = tokio::time::interval_at(start, period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            run_periodic_prune(&store, &retention).await;
        }
    }))
}

async fn serve(config_path: &std::path::Path) -> anyhow::Result<ExitCode> {
    let cfg = ServerConfig::load(config_path)?;
    let os = Store::object_store(&cfg.store)?;
    let store = Store::open_with_poll_interval(
        os,
        &cfg.store.prefix,
        cfg.retention.clone(),
        cfg.store.slatedb_poll_interval_secs,
    )
    .await?;

    let state = AppState {
        store: Arc::new(store),
        auth: Arc::new(AuthContext::new(cfg.auth.clone())),
        default_public_download: cfg.server.default_public_download,
    };
    let app = api::router(state.clone())
        .merge(binstore::ui::router(state.clone()))
        .layer(tower_http::trace::TraceLayer::new_for_http());

    let listener = tokio::net::TcpListener::bind(&cfg.server.listen).await?;
    tracing::info!(
        listen = %cfg.server.listen,
        bucket = %cfg.store.bucket,
        prefix = %cfg.store.prefix,
        keep_per_version = cfg.retention.keep_per_version,
        prune_interval_secs = cfg.retention.prune_interval_secs,
        "binstore serving"
    );
    let prune_task = spawn_periodic_prune(state.store.clone(), cfg.retention.clone());
    let result = axum::serve(listener, app).await;
    if let Some(task) = prune_task {
        task.abort();
    }
    result?;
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

    #[tokio::test]
    async fn periodic_prune_cycle_removes_retention_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let os: Arc<dyn object_store::ObjectStore> =
            Arc::new(object_store::local::LocalFileSystem::new_with_prefix(dir.path()).unwrap());
        let retention = binstore::config::RetentionConfig {
            keep_per_version: 1,
            sweep_grace_secs: 0,
            prune_interval_secs: 3600,
        };
        let store = Store::open(os, "periodic-test", retention.clone())
            .await
            .unwrap();
        let c = Coords {
            group: Ident::new("tools").unwrap(),
            name: Ident::new("periodic").unwrap(),
            arch: Ident::new("amd64").unwrap(),
        };
        let version: Version = "1.0.0".parse().unwrap();
        for bytes in [b"old".as_slice(), b"live"] {
            let body = bytes::Bytes::copy_from_slice(bytes);
            let stream = futures::stream::once(async move { Ok::<_, std::io::Error>(body) });
            store.push(&c, version, stream, "admin").await.unwrap();
        }
        assert_eq!(store.fsck().await.unwrap().orphan_objects.len(), 1);

        run_periodic_prune(&store, &retention).await;

        let report = store.fsck().await.unwrap();
        assert!(report.orphan_objects.is_empty());
        assert_eq!(report.rows, 1);
        assert_eq!(report.objects, 1);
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
        assert_eq!(
            bound.credentials.read_token.as_deref(),
            Some("machine-secret")
        );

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
        assert!(
            endpoint_credentials(&dir.path().join("nope"))
                .unwrap()
                .is_none()
        );
    }
}
