//! compadrix — a peer-to-peer Nix binary cache for your own packages.

use std::{
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{SocketAddr, TcpStream},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand};
use compadrix_crypto::SecretIdentity;
use compadrix_daemon::{IDENTITY_FILE, config::Config, publisher::HookReply};
use compadrix_store::NixCli;
use tokio_util::sync::CancellationToken;

mod status;

const DEFAULT_STATE_DIR: &str = "/var/lib/compadrix";
const LIGHTHOUSE_STATE_DIR: &str = "/var/lib/compadrix-lighthouse";

#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show this host's identity (creating it on first use).
    ///
    /// Paste the printed `cpx1…` string into `services.compadrix.members`
    /// on the hosts that should trust this one.
    Identity {
        /// Where the identity is kept. Defaults to the member's state
        /// directory, or the lighthouse's with `--lighthouse`.
        #[arg(long, env = "COMPADRIX_STATE_DIR")]
        state_dir: Option<PathBuf>,
        /// Show the identity of the lighthouse running on this machine
        /// (the one members pin as `lighthouses.<name>.key`).
        #[arg(long)]
        lighthouse: bool,
    },
    /// Create this host's identity and local Nix key without starting the
    /// daemon. Run once at boot, before the Nix daemon reads its config.
    Init {
        #[arg(long, env = "COMPADRIX_STATE_DIR", default_value = DEFAULT_STATE_DIR)]
        state_dir: PathBuf,
    },
    /// Run the daemon (member or lighthouse, per the config).
    Daemon {
        /// JSON configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Nix `post-build-hook` entry point. Reads `OUT_PATHS`, never fails.
    Hook {
        /// The daemon's control socket. Found automatically when omitted.
        #[arg(long, env = "COMPADRIX_HOOK_SOCKET")]
        socket: Option<PathBuf>,
    },
    /// Publish store paths (and the part of their closure that upstream
    /// caches lack), whatever their name.
    Publish {
        /// The daemon's control socket. Found automatically when omitted.
        #[arg(long, env = "COMPADRIX_HOOK_SOCKET")]
        socket: Option<PathBuf>,
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// Stop publishing store paths, or every build of a package name.
    Unpublish {
        /// The daemon's control socket. Found automatically when omitted.
        #[arg(long, env = "COMPADRIX_HOOK_SOCKET")]
        socket: Option<PathBuf>,
        /// Store paths or package names.
        #[arg(required = true)]
        targets: Vec<String>,
    },
    /// List the builds this member publishes.
    Published {
        /// The daemon's control socket. Found automatically when omitted.
        #[arg(long, env = "COMPADRIX_HOOK_SOCKET")]
        socket: Option<PathBuf>,
    },
    /// Show this host, its lighthouses and the other members (on a
    /// lighthouse: its relay and identity service).
    ///
    /// Exits with status 2 when something needs attention: a pinned
    /// lighthouse is not verified, or no configured member is connected.
    Status {
        #[arg(long, default_value = "127.0.0.1:37515")]
        addr: SocketAddr,
        /// Print the daemon's JSON instead, for scripts.
        #[arg(long)]
        json: bool,
    },
}

/// `compadrix status` found something that needs attention; the report
/// itself has already been printed.
#[derive(Debug)]
struct Unhealthy;

impl std::fmt::Display for Unhealthy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("status needs attention")
    }
}

impl std::error::Error for Unhealthy {}

fn send_hook(
    socket: &Path,
    op: &str,
    paths: &[String],
    force: bool,
    wait: bool,
) -> Result<Option<String>> {
    let mut stream = UnixStream::connect(socket)
        .with_context(|| format!("connecting to {}", socket.display()))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let request = serde_json::json!({ "op": op, "out_paths": paths, "force": force });
    stream.write_all(format!("{request}\n").as_bytes())?;
    if !wait {
        return Ok(None);
    }
    stream.set_read_timeout(Some(Duration::from_secs(600)))?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line)?;
    Ok(Some(line))
}

/// Where the daemon listens for publish requests: the given path, or the
/// first of the usual locations that exists (the NixOS module's socket,
/// then the state directory).
fn control_socket(given: Option<PathBuf>) -> PathBuf {
    const CANDIDATES: [&str; 2] = ["/run/compadrix-hook.sock", "/var/lib/compadrix/hook.sock"];
    given.unwrap_or_else(|| {
        CANDIDATES
            .iter()
            .map(Path::new)
            .find(|p| p.exists())
            .unwrap_or_else(|| Path::new(CANDIDATES[0]))
            .to_owned()
    })
}

/// Send a request to the daemon and wait for its answer.
fn hook_reply(socket: Option<PathBuf>, op: &str, targets: &[String]) -> Result<HookReply> {
    let socket = &control_socket(socket);
    let line = send_hook(socket, op, targets, true, true)?.unwrap_or_default();
    let reply: HookReply = serde_json::from_str(&line).context("no reply from daemon")?;
    if !reply.errors.is_empty() {
        bail!("{}", reply.errors.join("\n"));
    }
    Ok(reply)
}

fn status(addr: SocketAddr, json: bool) -> Result<()> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .with_context(|| format!("is the daemon running? cannot reach {addr}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.write_all(
        b"GET /compadrix/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let Some((head, body)) = raw.split_once("\r\n\r\n") else {
        bail!("malformed response from daemon");
    };
    if !head.starts_with("HTTP/1.1 200") {
        bail!(
            "daemon answered: {}",
            head.lines().next().unwrap_or_default()
        );
    }
    let value: serde_json::Value = serde_json::from_str(body.trim())?;
    if json {
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }
    let color = {
        use std::io::IsTerminal as _;
        std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
    };
    let (text, healthy) = status::render(&value, status::Style::new(color));
    print!("{text}");
    if healthy {
        Ok(())
    } else {
        Err(Unhealthy.into())
    }
}

/// What compadrix logs by default, for members and lighthouses alike.
///
/// Everything at info, dependencies (iroh and friends) included, while
/// end-to-end testing is under way. Once it settles, drop dependencies back
/// to errors: `error,compadrix=info,compadrix_daemon=info,compadrix_net=info,
/// compadrix_store=info` (plus the relay exception below).
///
/// The relay's HTTP server is off entirely: it logs an error for every
/// connection that is not a relay stream within 30 s, such as each idle
/// keep-alive connection a reverse proxy pools after a plain request
/// (`/ping`, scanners). Those are client-side events, not lighthouse faults.
///
/// The relay's per-client actors log only errors: each member that goes
/// away without a clean close (a laptop sleeping, a member exiting when idle
/// on battery, a network change) otherwise leaves a warning that reads like
/// a fault, "actor errored Stream terminated".
const DEFAULT_LOG_FILTER: &str =
    "info,iroh_relay::server::http_server=off,iroh_relay::server::client=error";

/// Log to stderr. `COMPADRIX_LOG` takes a filter such as `debug` or
/// `compadrix_daemon=debug,iroh=info`.
fn init_logging() {
    use std::io::IsTerminal as _;

    let filter = tracing_subscriber::EnvFilter::try_from_env("COMPADRIX_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(DEFAULT_LOG_FILTER));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        // Module paths say little to an operator.
        .with_target(false)
        .with_ansi(std::io::stderr().is_terminal());
    // The journal adds its own timestamps.
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        builder.without_time().init();
    } else {
        builder.init();
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Identity {
            state_dir,
            lighthouse,
        } => {
            let state_dir = state_dir.unwrap_or_else(|| {
                let own = Path::new(LIGHTHOUSE_STATE_DIR);
                // A lighthouse set up before the roles were separate keeps
                // its identity in the member's directory.
                if lighthouse && own.join(IDENTITY_FILE).exists() {
                    own.to_owned()
                } else {
                    PathBuf::from(DEFAULT_STATE_DIR)
                }
            });
            let secret = SecretIdentity::load_or_create(&state_dir.join(IDENTITY_FILE))
                .with_context(|| format!("loading identity from {}", state_dir.display()))?;
            println!("{}", secret.identity());
            Ok(())
        }
        Command::Init { state_dir } => {
            let (secret, _) = compadrix_daemon::init_state(&state_dir)?;
            println!("{}", secret.identity());
            Ok(())
        }
        Command::Daemon { config } => {
            init_logging();
            let text = std::fs::read_to_string(&config)
                .with_context(|| format!("reading {}", config.display()))?;
            let config = Config::from_json(&text).context("invalid configuration")?;
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?
                .block_on(compadrix_daemon::run(
                    config,
                    Arc::new(NixCli),
                    CancellationToken::new(),
                ))
        }
        Command::Hook { socket } => {
            // A failing post-build hook aborts the user's build: swallow everything.
            let paths: Vec<String> = std::env::var("OUT_PATHS")
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            if !paths.is_empty()
                && let Err(e) = send_hook(&control_socket(socket), "publish", &paths, false, false)
            {
                eprintln!("compadrix hook: {e:#} (ignored)");
            }
            Ok(())
        }
        Command::Publish { socket, paths } => {
            let reply = hook_reply(socket, "publish", &paths)?;
            println!("published {} new path(s)", reply.published);
            Ok(())
        }
        Command::Unpublish { socket, targets } => {
            let reply = hook_reply(socket, "unpublish", &targets)?;
            println!("removed {} published build(s)", reply.unpublished);
            Ok(())
        }
        Command::Published { socket } => {
            let reply = hook_reply(socket, "list", &[])?;
            for root in &reply.roots {
                println!("{}", root.path);
            }
            eprintln!(
                "{} build(s), {} store path(s) shared",
                reply.roots.len(),
                reply.entries
            );
            Ok(())
        }
        Command::Status { addr, json } => status(addr, json),
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.is::<Unhealthy>() => ExitCode::from(2),
        Err(e) => {
            eprintln!("compadrix: {e:#}");
            ExitCode::FAILURE
        }
    }
}
