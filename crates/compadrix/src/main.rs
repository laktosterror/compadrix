//! compadrix — a member-to-member Nix binary cache for your own packages.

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
use compadrix_daemon::{IDENTITY_FILE, config::Config, publishing::HookReply};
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
    /// List the builds this member publishes. Any user may ask.
    Published {
        #[arg(long, default_value = "127.0.0.1:37515")]
        addr: SocketAddr,
        /// Ask over the daemon's control socket instead, as versions before
        /// 1.9.2 did. Needs root.
        #[arg(long, env = "COMPADRIX_HOOK_SOCKET", hide = true)]
        socket: Option<PathBuf>,
    },
    /// Explain why this machine's build of a package differs from the one a
    /// member offers, so that it was built here instead of fetched.
    ///
    /// Give a package name to compare what is in the store here, or a
    /// derivation (`/nix/store/…-name.drv`) to check before building.
    Why {
        /// A package name, a store path or a derivation.
        target: String,
        #[arg(long, default_value = "127.0.0.1:37515")]
        addr: SocketAddr,
        /// Print the findings as JSON instead, for scripts.
        #[arg(long)]
        json: bool,
    },
    /// List machines that are not members but were noticed: ones that
    /// tried to connect, and ones that announced themselves on the local
    /// network. Each comes with a line to paste into the configuration.
    Seen {
        #[arg(long, default_value = "127.0.0.1:37515")]
        addr: SocketAddr,
        /// Print the list as JSON instead, for scripts.
        #[arg(long)]
        json: bool,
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
        /// Keep the status on screen and up to date until `q` or Ctrl-C,
        /// instead of printing it once.
        #[arg(long, conflicts_with = "json")]
        live: bool,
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
    let mut stream = UnixStream::connect(socket).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            anyhow::anyhow!(
                "this needs root: changing what is published goes through {}, which only root \
                 may use. Run it with sudo.",
                socket.display()
            )
        } else {
            anyhow::Error::new(e).context(format!("connecting to {}", socket.display()))
        }
    })?;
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

/// Ask the daemon for its status. `live` asks for what it knows right now
/// without waiting; otherwise it first asks the other members again, which
/// can take seconds.
fn fetch_status(addr: SocketAddr, live: bool) -> Result<serde_json::Value> {
    let path = if live {
        "/compadrix/status?live"
    } else {
        "/compadrix/status"
    };
    fetch(addr, path, if live { 5 } else { 30 })
}

/// Ask the daemon on its local port and read the JSON it answers with.
fn fetch(addr: SocketAddr, path: &str, timeout_secs: u64) -> Result<serde_json::Value> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .with_context(|| format!("is the daemon running? cannot reach {addr}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(timeout_secs)))?;
    stream.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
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
    Ok(serde_json::from_str(body.trim())?)
}

/// Puts the terminal back the way it was, however the live view ends.
struct LiveTerminal {
    original: rustix::termios::Termios,
}

impl LiveTerminal {
    /// Switch to the alternate screen and read keys one at a time, without
    /// echo, giving up after a second so the view can redraw.
    fn enter() -> Result<Self> {
        use rustix::termios::{
            LocalModes, OptionalActions, SpecialCodeIndex, tcgetattr, tcsetattr,
        };
        let stdin = std::io::stdin();
        let original = tcgetattr(&stdin).context("reading terminal settings")?;
        let mut live = original.clone();
        // Ctrl-C arrives as a key, so the terminal can be restored first.
        live.local_modes
            .remove(LocalModes::ICANON | LocalModes::ECHO | LocalModes::ISIG);
        live.special_codes[SpecialCodeIndex::VMIN] = 0;
        live.special_codes[SpecialCodeIndex::VTIME] = 10; // tenths of a second
        tcsetattr(&stdin, OptionalActions::Now, &live).context("changing terminal settings")?;
        print!("\x1b[?1049h\x1b[?25l");
        Ok(Self { original })
    }
}

impl Drop for LiveTerminal {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(
            std::io::stdin(),
            rustix::termios::OptionalActions::Now,
            &self.original,
        );
        print!("\x1b[?25h\x1b[?1049l");
        let _ = std::io::stdout().flush();
    }
}

/// Show the status and keep it up to date until `q` or Ctrl-C.
fn live_status(addr: SocketAddr) -> Result<()> {
    let color = std::env::var_os("NO_COLOR").is_none();
    let style = status::Style::new(color);
    let _terminal = LiveTerminal::enter()?;
    let mut stdout = std::io::stdout();
    let mut key = [0u8; 16];
    loop {
        let body = match fetch_status(addr, true) {
            Ok(value) => status::render_live(&value, style).0,
            Err(e) => format!(
                "compadrix is not answering on {addr}: {e:#}\n\
                 (a member that is idle on battery exits; asking again starts it)\n"
            ),
        };
        // One write per frame, clearing what the last frame left behind.
        let mut frame = String::from("\x1b[H");
        for line in body.lines() {
            frame.push_str(line);
            frame.push_str("\x1b[K\r\n");
        }
        frame.push_str("\x1b[K\r\n\x1b[2mlive · q or Ctrl-C to quit\x1b[0m\x1b[K\x1b[J");
        stdout.write_all(frame.as_bytes())?;
        stdout.flush()?;

        // Returns after a second without a key: time for the next frame.
        let read = std::io::stdin().lock().read(&mut key)?;
        if key[..read].iter().any(|k| matches!(k, b'q' | b'Q' | 0x03)) {
            return Ok(());
        }
    }
}

fn status(addr: SocketAddr, json: bool) -> Result<()> {
    let value = fetch_status(addr, false)?;
    if json {
        say(&serde_json::to_string_pretty(&value)?);
        return Ok(());
    }
    let color = {
        use std::io::IsTerminal as _;
        std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
    };
    let (text, healthy) = status::render(&value, status::Style::new(color));
    say(text.trim_end_matches('\n'));
    if healthy {
        Ok(())
    } else {
        Err(Unhealthy.into())
    }
}

/// Print a line to standard output. When the reader has stopped listening
/// (`compadrix status --json | grep -q …`), leave quietly instead of
/// failing: what it wanted, it has.
fn say(text: &str) {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    if let Err(e) = writeln!(out, "{text}").and_then(|()| out.flush())
        && e.kind() == std::io::ErrorKind::BrokenPipe
    {
        std::process::exit(0);
    }
}

/// `compadrix seen`: machines that are not members but were noticed.
fn seen(addr: SocketAddr, json: bool) -> Result<()> {
    // The quick answer is enough: the list does not depend on asking the
    // members.
    let value = fetch_status(addr, true)?;
    if json {
        let list = value.get("unknown").cloned().unwrap_or_default();
        say(&serde_json::to_string_pretty(&list)?);
        return Ok(());
    }
    let color = {
        use std::io::IsTerminal as _;
        std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
    };
    say(status::render_seen(&value, status::Style::new(color)).trim_end_matches('\n'));
    Ok(())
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
/// (`/ping`, scanners). Those are caused by whoever connects, not by the lighthouse.
///
/// The relay's handlers, one per connection, log only errors: each member that goes
/// away without a clean close (a laptop sleeping, a member exiting when idle
/// on battery, a network change) otherwise leaves a warning that reads like
/// a fault, "actor errored Stream terminated".
const DEFAULT_LOG_FILTER: &str = "info,swarm_discovery=warn,iroh_relay::server::http_server=off,iroh_relay::server::client=error";

/// Log to stderr. `COMPADRIX_LOG` takes a filter such as `debug` or
/// `compadrix_daemon=debug,iroh=info`.
fn init_logging() {
    use std::io::IsTerminal as _;

    use tracing_subscriber::{Layer as _, layer::SubscriberExt as _, util::SubscriberInitExt as _};

    let filter = tracing_subscriber::EnvFilter::try_from_env("COMPADRIX_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(DEFAULT_LOG_FILTER));
    let output = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        // Module paths say little to an operator.
        .with_target(false)
        .with_ansi(std::io::stderr().is_terminal());
    // The journal adds its own timestamps.
    let output = if std::env::var_os("JOURNAL_STREAM").is_some() {
        output.without_time().boxed()
    } else {
        output.boxed()
    };
    tracing_subscriber::registry()
        .with(output.with_filter(filter))
        // Independent of the filter above: `compadrix status --live` shows
        // the recent events whatever the journal is set to print.
        .with(RecentEvents)
        .init();
}

/// Remembers compadrix's own informational log lines for the live status.
struct RecentEvents;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for RecentEvents {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let meta = event.metadata();
        let level = match *meta.level() {
            tracing::Level::ERROR => "error",
            tracing::Level::WARN => "warn",
            tracing::Level::INFO => "info",
            _ => return,
        };
        if !meta.target().starts_with("compadrix") {
            return;
        }
        let mut line = EventLine::default();
        event.record(&mut line);
        compadrix_daemon::events::record(level, format!("{}{}", line.message, line.fields));
    }
}

/// An event as one line: its message, then its fields as `name=value`.
#[derive(Default)]
struct EventLine {
    message: String,
    fields: String,
}

impl tracing::field::Visit for EventLine {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        use std::fmt::Write as _;
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            let _ = write!(self.fields, " {}={value}", field.name());
        }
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
        Command::Published { addr, socket } => {
            // Listing is harmless, so it goes over the local status port
            // that every user can reach. Publishing and unpublishing stay
            // on the control socket, which only root may use.
            let listed = match &socket {
                Some(_) => None,
                None => fetch_status(addr, true).ok().and_then(|status| {
                    let roots = status.get("publishing")?.get("roots")?.as_array()?;
                    Some(
                        roots
                            .iter()
                            .filter_map(|r| r.as_str().map(str::to_owned))
                            .collect::<Vec<_>>(),
                    )
                }),
            };
            let roots = match listed {
                Some(roots) => roots,
                // An older daemon, or the socket was asked for.
                None => hook_reply(socket, "list", &[])?
                    .roots
                    .into_iter()
                    .map(|root| root.path)
                    .collect(),
            };
            for path in &roots {
                say(path);
            }
            eprintln!("{} build(s) shared", roots.len());
            Ok(())
        }
        Command::Seen { addr, json } => seen(addr, json),
        Command::Why { target, addr, json } => {
            let encoded: String = target
                .bytes()
                .map(|b| match b {
                    b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b'/' => {
                        char::from(b).to_string()
                    }
                    other => format!("%{other:02X}"),
                })
                .collect();
            let report = fetch(addr, &format!("/compadrix/why?{encoded}"), 60)
                .map_err(|e| e.context("a daemon older than 1.9.3 cannot answer this"))?;
            if json {
                say(&serde_json::to_string_pretty(&report)?);
            } else {
                say(status::render_why(&report).trim_end());
            }
            Ok(())
        }
        Command::Status { addr, json, live } => {
            use std::io::IsTerminal as _;
            if !live {
                return status(addr, json);
            }
            if json {
                bail!("--live shows a view that keeps updating; it cannot be combined with --json");
            }
            if !(std::io::stdout().is_terminal() && std::io::stdin().is_terminal()) {
                bail!("--live needs a terminal");
            }
            live_status(addr)
        }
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
