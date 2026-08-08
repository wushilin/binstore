//! binstore — one binary that is both the server and the client.
//!
//! Shipping a single artifact means the store can hold its own binary and
//! update itself, and a fresh machine needs nothing installed to bootstrap.

use binstore::api::{self, AppState};
use binstore::auth::AuthContext;
use binstore::client::{self, Client, UpdateOutcome};
use binstore::config::{ClientConfig, ServerConfig, Sidecar};
use binstore::model::{Coords, Ident, Pin, Version};
use binstore::store::Store;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "binstore", version, about = "Self-hosted binary store")]
struct Cli {
    /// Client config (endpoint and credentials).
    #[arg(long, global = true, default_value = "/etc/binstore/config")]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server.
    Serve {
        #[arg(long, default_value = "binstore.toml")]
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
}

fn detect_arch() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
    .to_string()
}

fn coords(group: &str, name: &str, arch: &Option<String>) -> anyhow::Result<Coords> {
    Ok(Coords {
        group: Ident::new(group)?,
        name: Ident::new(name)?,
        arch: Ident::new(arch.clone().unwrap_or_else(detect_arch))?,
    })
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
            let client = client_for(&cli.config)?;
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
            Sidecar::from_build(&build, pin, endpoint_of(&cli.config))
                .write(&client::sidecar_path(&output))?;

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
        } => update(&cli.config, &path, build, previous).await,

        Command::Push {
            group,
            name,
            arch,
            version,
            file,
        } => {
            let c = coords(&group, &name, &arch)?;
            let v: Version = version.parse()?;
            let client = client_for(&cli.config)?;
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
            let client = client_for(&cli.config)?;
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
            let client = client_for(&cli.config)?;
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
            let client = client_for(&cli.config)?;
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
            let client = client_for(&cli.config)?;
            match client.prune(keep, dry_run).await {
                Ok(v) => {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => Ok(report(e)),
            }
        }

        Command::Fsck => {
            let client = client_for(&cli.config)?;
            match client.fsck().await {
                Ok(v) => {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => Ok(report(e)),
            }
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
        Sidecar::from_build(&build, sidecar.pin, endpoint_of(config)).write(&meta_path)?;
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
        Sidecar::from_build(build, sidecar.pin, endpoint_of(config)).write(&meta_path)?;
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
            Sidecar::from_build(&target, sidecar.pin.clone(), endpoint_of(config))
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
            Sidecar::from_build(&target, sidecar.pin.clone(), endpoint_of(config))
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
            Sidecar::from_build(&target, sidecar.pin.clone(), endpoint_of(config))
                .write(&meta_path)?;
            // Yanked is the common cause, but an outright delete lands here too.
            eprintln!("build {from} is no longer available, rolling back to {to}");
        }
    }
    Ok(ExitCode::from(decision.exit_code() as u8))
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
