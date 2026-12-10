//! `compadrix status` as text for people.
//!
//! Rendered from the daemon's JSON, field by field, so a newer CLI still
//! shows what an older daemon reports.

use std::fmt::Write as _;

use serde_json::Value;

/// Terminal colours, or none.
#[derive(Debug, Clone, Copy)]
pub struct Style {
    color: bool,
}

impl Style {
    #[must_use]
    pub const fn new(color: bool) -> Self {
        Self { color }
    }

    fn paint(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    fn good(self, text: &str) -> String {
        self.paint("32", text)
    }

    fn warn(self, text: &str) -> String {
        self.paint("33", text)
    }

    fn bad(self, text: &str) -> String {
        self.paint("31", text)
    }

    fn head(self, text: &str) -> String {
        self.paint("1", text)
    }
}

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn u64_of(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(Value::as_u64)
}

fn bool_of(v: &Value, key: &str) -> Option<bool> {
    v.get(key).and_then(Value::as_bool)
}

fn list_of<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn strings_of(v: &Value, key: &str) -> Vec<String> {
    list_of(v, key)
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// `2h 14m`, `3m 5s`, `12s`.
fn duration(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86_400, secs / 3_600 % 24, secs / 60 % 60, secs % 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, _) if s == 0 => format!("{m}m"),
        (0, 0, _) => format!("{m}m {s}s"),
        (0, _, _) if m == 0 => format!("{h}h"),
        (0, _, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h"),
    }
}

/// Whether an address is only reachable nearby (private, loopback,
/// link-local, carrier-grade NAT).
fn is_local(addr: &str) -> bool {
    let Ok(sock) = addr.parse::<std::net::SocketAddr>() else {
        return true;
    };
    match sock.ip().to_canonical() {
        std::net::IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64)
        }
        std::net::IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// How something is doing, which decides its colour and mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tone {
    Plain,
    Good,
    Warn,
    Bad,
    Dim,
}

impl Style {
    fn tone(self, tone: Tone, text: &str) -> String {
        match tone {
            Tone::Plain => text.to_owned(),
            Tone::Good => self.good(text),
            Tone::Warn => self.warn(text),
            Tone::Bad => self.bad(text),
            Tone::Dim => self.paint("2", text),
        }
    }

    /// `●` fine, `○` fine but not in use, `▲` look at this, `✕` not working.
    fn mark(self, tone: Tone) -> String {
        let symbol = match tone {
            Tone::Good | Tone::Plain => "●",
            Tone::Dim => "○",
            Tone::Warn => "▲",
            Tone::Bad => "✕",
        };
        self.tone(tone, symbol)
    }
}

/// The start and end of an identity, enough to compare two at a glance.
fn short_key(key: &str) -> String {
    if key.len() > 20 && key.is_ascii() {
        format!("{}…{}", &key[..10], &key[key.len() - 6..])
    } else {
        key.to_owned()
    }
}

struct Cell {
    text: String,
    tone: Tone,
}

fn cell(text: impl Into<String>) -> Cell {
    Cell {
        text: text.into(),
        tone: Tone::Plain,
    }
}

fn toned(text: impl Into<String>, tone: Tone) -> Cell {
    Cell {
        text: text.into(),
        tone,
    }
}

/// Aligned columns under a header row. Widths come from the plain text, so
/// colours do not disturb the alignment.
fn table(out: &mut String, header: &[&str], rows: &[Vec<Cell>], style: Style) {
    let mut widths: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.text.chars().count());
        }
    }
    let line = |cells: Vec<(String, usize, usize)>| {
        let mut text = String::new();
        for (i, (shown, len, width)) in cells.iter().enumerate() {
            text.push_str(shown);
            if i + 1 < cells.len() {
                text.push_str(&" ".repeat(width - len + 2));
            }
        }
        text
    };
    let head = header
        .iter()
        .zip(&widths)
        .map(|(h, w)| (style.head(h), h.chars().count(), *w))
        .collect();
    let _ = writeln!(out, "{}", line(head));
    for row in rows {
        let cells = row
            .iter()
            .zip(&widths)
            .map(|(c, w)| (style.tone(c.tone, &c.text), c.text.chars().count(), *w))
            .collect();
        let _ = writeln!(out, "{}", line(cells));
    }
}

/// A row of the live view: a mark, aligned cells, and what is wrong with it.
struct GridRow {
    mark: Tone,
    cells: Vec<Cell>,
    note: Option<String>,
}

/// The live view's tables: a dim header, then a marked row per item with
/// its problem on the line below. `min_widths` are the least widths of the
/// leading columns, so two tables can share them.
fn grid(out: &mut String, header: &[&str], rows: &[GridRow], min_widths: &[usize], style: Style) {
    let mut widths: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for (width, min) in widths.iter_mut().zip(min_widths) {
        *width = (*width).max(*min);
    }
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(&row.cells) {
            *width = (*width).max(cell.text.chars().count());
        }
    }
    let line = |cells: Vec<(String, usize)>| {
        let mut text = String::new();
        for (i, ((shown, len), width)) in cells.iter().zip(&widths).enumerate() {
            text.push_str(shown);
            if i + 1 < cells.len() {
                text.push_str(&" ".repeat(width - len + 2));
            }
        }
        text
    };
    let head = header
        .iter()
        .map(|h| (style.tone(Tone::Dim, h), h.chars().count()))
        .collect();
    let _ = writeln!(out, "    {}", line(head));
    for row in rows {
        let cells = row
            .cells
            .iter()
            .map(|c| (style.tone(c.tone, &c.text), c.text.chars().count()))
            .collect();
        let _ = writeln!(out, "  {} {}", style.mark(row.mark), line(cells));
        if let Some(note) = &row.note {
            let _ = writeln!(out, "    {} {note}", style.mark(Tone::Warn));
        }
    }
}

/// What the status says about one lighthouse, as a member sees it.
struct LighthouseView {
    name: String,
    key: Option<String>,
    version: Option<String>,
    relay: String,
    relay_tone: Tone,
    identity: String,
    identity_tone: Tone,
    /// Why something about it needs attention, if it does.
    note: Option<String>,
    /// Whether its pinned identity is in order.
    fine: bool,
    connected: bool,
}

fn lighthouse_view(l: &Value) -> LighthouseView {
    let name = str_of(l, "name").unwrap_or("?").to_owned();
    let connected = bool_of(l, "connected").unwrap_or(false);
    let (relay, relay_tone, mut note) = match (connected, bool_of(l, "home_relay")) {
        (true, Some(true)) => ("connected, home".to_owned(), Tone::Good, None),
        (true, _) => ("connected".to_owned(), Tone::Good, None),
        (false, Some(false)) => ("standby".to_owned(), Tone::Dim, None),
        (false, _) => {
            let why = str_of(l, "relay_error").map_or_else(String::new, |e| format!(": {e}"));
            (
                "not connected".to_owned(),
                Tone::Warn,
                Some(format!("lighthouse {name} is not connected{why}")),
            )
        }
    };
    let state = str_of(l, "identity").unwrap_or("?");
    let (identity, identity_tone, fine) = match state {
        "verified" => ("verified".to_owned(), Tone::Good, true),
        "not pinned" => ("not pinned".to_owned(), Tone::Dim, true),
        "mismatch" => ("MISMATCH, not used".to_owned(), Tone::Bad, false),
        other => (other.to_owned(), Tone::Warn, false),
    };
    if !fine {
        let mut why = format!("lighthouse {name} identity {state}");
        if let Some(reason) = str_of(l, "reason") {
            let _ = write!(why, ": {reason}");
        }
        if let Some(secs) = u64_of(l, "retry_in_secs") {
            let _ = write!(why, " (asked again in {})", duration(secs));
        }
        note = Some(why);
    }
    LighthouseView {
        name,
        key: str_of(l, "key").map(short_key),
        version: str_of(l, "version").map(str::to_owned),
        relay,
        relay_tone,
        identity,
        identity_tone,
        note,
        fine,
        connected,
    }
}

/// What the status says about one other member.
struct MemberView {
    name: String,
    key: String,
    /// What goes in the version column, and whether it is a problem.
    version: Option<String>,
    connected: bool,
    /// `direct 192.168.0.5:37516`, `relay vps`, or why not connected.
    path: String,
    rtt: Option<u64>,
    offers: u64,
    publishes: u64,
    accepted: u64,
    accept: Vec<String>,
    note: Option<String>,
}

fn member_view(m: &Value) -> MemberView {
    let name = str_of(m, "name").unwrap_or("?").to_owned();
    let connected = bool_of(m, "connected").unwrap_or(false);
    let (path, note) = if connected {
        let path = match (str_of(m, "path"), str_of(m, "via")) {
            (Some("direct"), Some(addr)) => {
                format!("direct {}", addr.strip_prefix("ip:").unwrap_or(addr))
            }
            (Some("relay"), Some(lighthouse)) => format!("relay {lighthouse}"),
            _ => "connecting".to_owned(),
        };
        (path, None)
    } else if bool_of(m, "incompatible") == Some(true) {
        // The two said hello and cannot work together; no retry fixes it.
        let runs = str_of(m, "version").map_or_else(
            || "a compadrix version".to_owned(),
            |v| format!("compadrix {v}"),
        );
        (
            "incompatible".to_owned(),
            Some(format!(
                "member {name} runs {runs} that cannot work with this one: update all members together"
            )),
        )
    } else if let Some(err) = str_of(m, "last_error") {
        let ago = u64_of(m, "last_attempt_secs_ago")
            .map_or_else(String::new, |s| format!(" {} ago", duration(s)));
        (
            format!("last tried{ago}"),
            Some(format!("member {name} is not reachable: {err}")),
        )
    } else {
        ("not asked yet".to_owned(), None)
    };
    MemberView {
        name,
        key: str_of(m, "identity").map_or_else(|| "-".to_owned(), short_key),
        version: member_version(m),
        connected,
        path,
        rtt: u64_of(m, "rtt_ms"),
        offers: u64_of(m, "offers").unwrap_or(0),
        publishes: u64_of(m, "publishes").unwrap_or(0),
        accepted: u64_of(m, "accepted").unwrap_or(0),
        accept: strings_of(m, "accept"),
        note,
    }
}

/// What the status says about this machine.
struct MachineView {
    power: String,
    addresses: String,
    peer_port: Option<u64>,
    publishing: String,
    /// Copies of other members' builds held here; `None` when there are none.
    copies: Option<String>,
    asked: Option<String>,
    note: Option<String>,
}

/// The REACH block: what this machine found out about its own network,
/// and what that means for direct connections. Each line is a label, its
/// text, and for the verdict a mark.
fn reach_lines(status: &Value) -> Vec<(&'static str, String, Option<Tone>)> {
    let Some(reach) = status.get("reach") else {
        return Vec::new();
    };
    let flag = |key: &str| bool_of(reach, key);
    let has_lighthouse = !list_of(status, "lighthouses").is_empty();
    let checked = flag("checked") == Some(true);
    let (udp_v4, udp_v6) = (flag("udp_v4") == Some(true), flag("udp_v6") == Some(true));
    let unknown = if has_lighthouse {
        "not checked yet"
    } else {
        "not checked: no lighthouse configured"
    };
    let public = |key: &str, udp: bool| match str_of(reach, key) {
        Some(addr) => addr.to_owned(),
        None if !checked => unknown.to_owned(),
        None if udp => "none found".to_owned(),
        None => "none: no answer from a lighthouse over UDP".to_owned(),
    };
    let varies = flag("address_varies");
    let router = match varies {
        _ if !checked => unknown.to_owned(),
        Some(true) => "shows a different address to each lighthouse".to_owned(),
        Some(false) => "shows the same address to every lighthouse".to_owned(),
        None => "cannot tell with one lighthouse".to_owned(),
    };
    let local = list_of(reach, "local_discovery")
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    let local = if local.is_empty() {
        "local discovery (mDNS) is off or has no usable interface".to_owned()
    } else {
        format!("mDNS on {}", local.join(", "))
    };
    let (verdict, tone) = if !has_lighthouse {
        (
            "only members on this network, or with configured addresses, can be reached",
            Tone::Dim,
        )
    } else if !checked {
        ("not known yet", Tone::Dim)
    } else if !udp_v4 && !udp_v6 {
        (
            "outgoing UDP looks blocked: members beyond this network are reached via relay only",
            Tone::Bad,
        )
    } else if flag("captive_portal") == Some(true) {
        (
            "a sign-in page (captive portal) seems to intercept traffic",
            Tone::Warn,
        )
    } else if str_of(reach, "public_v6").is_some() {
        (
            "direct connections should work (IPv6 needs no hole punching)",
            Tone::Good,
        )
    } else if varies == Some(true) {
        (
            "difficult NAT: direct only to members with IPv6, a forwarded port or a mapped port",
            Tone::Warn,
        )
    } else {
        ("direct connections should work", Tone::Good)
    };
    vec![
        ("public IPv4", public("public_v4", udp_v4), None),
        ("public IPv6", public("public_v6", udp_v6), None),
        ("router", router, None),
        ("local network", local, None),
        ("verdict", verdict.to_owned(), Some(tone)),
    ]
}

fn write_reach(out: &mut String, status: &Value, indent: &str, style: Style) {
    for (label, text, tone) in reach_lines(status) {
        let mark = tone.map_or_else(String::new, |t| format!("{} ", style.mark(t)));
        let _ = writeln!(out, "{indent}{label:<13} {mark}{text}");
    }
}

/// `2 (1 in use: myapp-1.2 from desktop · 1 held: mytool-0.3 from desktop)`.
fn copies_line(status: &Value) -> Option<String> {
    let copies = list_of(status, "copies");
    if copies.is_empty() {
        return None;
    }
    let named = |in_use: bool| -> Vec<String> {
        copies
            .iter()
            .filter(|c| bool_of(c, "in_use").unwrap_or(false) == in_use)
            .map(|c| {
                format!(
                    "{} from {}",
                    str_of(c, "build").unwrap_or("?"),
                    str_of(c, "from").unwrap_or("?")
                )
            })
            .collect()
    };
    let parts: Vec<String> = [(true, "in use"), (false, "held")]
        .into_iter()
        .filter_map(|(in_use, label)| {
            let names = named(in_use);
            (!names.is_empty()).then(|| format!("{} {label}: {}", names.len(), names.join(", ")))
        })
        .collect();
    Some(format!("{} ({})", copies.len(), parts.join(" · ")))
}

fn machine_view(status: &Value, lighthouse_up: bool) -> MachineView {
    let power = status.get("power").map_or_else(String::new, power_line);
    let net = status.get("network");
    let addrs: Vec<&str> = net
        .map(|n| list_of(n, "addresses"))
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let addresses = if addrs.is_empty() {
        "none yet".to_owned()
    } else {
        addrs
            .iter()
            .map(|a| format!("{a} ({})", if is_local(a) { "local" } else { "public" }))
            .collect::<Vec<_>>()
            .join(", ")
    };
    // A member learns its public address from a lighthouse over UDP.
    // Connected to one but without a public address means that UDP is not
    // getting through, which also rules out direct paths to other networks.
    let note = (lighthouse_up && !addrs.iter().any(|a| !is_local(a))).then(|| {
        "no public address: UDP to the lighthouse is not getting through (firewall, VPN or \
         security software); members on other networks are only reachable through the relay"
            .to_owned()
    });
    let publishing = status.get("publishing").map_or_else(
        || "nothing".to_owned(),
        |p| {
            let names = strings_of(p, "names");
            let builds = u64_of(p, "builds").unwrap_or(0);
            let by_name: Vec<String> = p
                .get("by_name")
                .and_then(Value::as_object)
                .map(|map| map.iter().map(|(n, c)| format!("{n} {c}")).collect())
                .unwrap_or_default();
            match (builds, names.is_empty()) {
                (0, true) => "nothing".to_owned(),
                (0, false) => format!("nothing yet (names: {})", names.join(", ")),
                (_, true) => format!("{builds} builds ({})", by_name.join(", ")),
                (_, false) => format!(
                    "{builds} builds ({}) · names: {}",
                    by_name.join(", "),
                    names.join(", ")
                ),
            }
        },
    );
    let asked = if bool_of(status, "refreshing") == Some(true) {
        Some("asking the members now…".to_owned())
    } else {
        u64_of(status, "refreshed_secs_ago")
            .map(|s| format!("asked the members {} ago", duration(s)))
    };
    MachineView {
        power,
        addresses,
        peer_port: net.and_then(|n| u64_of(n, "peer_port")),
        publishing,
        copies: copies_line(status),
        asked,
        note,
    }
}

/// A member's version as shown: what it said, marked when the two cannot
/// work together. A member too old to say is described instead.
fn member_version(m: &Value) -> Option<String> {
    let said = str_of(m, "version");
    if bool_of(m, "incompatible") != Some(true) {
        return said.map(str::to_owned);
    }
    let shown = said.unwrap_or(if bool_of(m, "older") == Some(true) {
        "older"
    } else {
        "other"
    });
    Some(format!("{shown} (incompatible)"))
}

/// The version column: what the other side said it runs. A member on
/// another version than this machine stands out, since members are meant to
/// be updated together; for a lighthouse it does not matter.
fn version_cell(version: Option<&str>, own: Option<&str>, compare: bool) -> Cell {
    match version {
        None => toned("-", Tone::Dim),
        Some(v) if v.ends_with("(incompatible)") => toned(v, Tone::Bad),
        Some(v) if compare && own.is_some_and(|own| own != v) => toned(v, Tone::Warn),
        Some(v) => cell(v),
    }
}

/// Everything the two layouts show, gathered once.
struct View {
    /// The version of the daemon that answered.
    own_version: Option<String>,
    lighthouses: Vec<LighthouseView>,
    members: Vec<MemberView>,
    machine: MachineView,
    /// Things worth looking at, in the order they appear.
    notes: Vec<String>,
    /// The exit-status sense of healthy: every pinned lighthouse verified
    /// and, if members are configured, at least one of them connected.
    healthy: bool,
}

fn view(status: &Value) -> View {
    let lighthouses: Vec<LighthouseView> = list_of(status, "lighthouses")
        .iter()
        .map(lighthouse_view)
        .collect();
    let members: Vec<MemberView> = list_of(status, "members").iter().map(member_view).collect();
    let machine = machine_view(status, lighthouses.iter().any(|l| l.connected));
    let notes = lighthouses
        .iter()
        .filter_map(|l| l.note.clone())
        .chain(members.iter().filter_map(|m| m.note.clone()))
        .chain(machine.note.clone())
        .collect();
    let healthy = lighthouses.iter().all(|l| l.fine)
        && (members.is_empty() || members.iter().any(|m| m.connected));
    View {
        own_version: str_of(status, "version").map(str::to_owned),
        lighthouses,
        members,
        machine,
        notes,
        healthy,
    }
}

fn verdict(view: &View, style: Style) -> String {
    match view.notes.len() {
        0 => format!("{} all good", style.mark(Tone::Good)),
        1 => format!("{} 1 thing needs attention", style.mark(Tone::Warn)),
        n => format!("{} {n} things need attention", style.mark(Tone::Warn)),
    }
}

fn title(status: &Value, default_mode: &str) -> String {
    let mut text = format!(
        "compadrix {} · {}",
        str_of(status, "version").unwrap_or("(old daemon)"),
        str_of(status, "mode").unwrap_or(default_mode)
    );
    if let Some(up) = u64_of(status, "uptime_secs") {
        let _ = write!(text, " · up {}", duration(up));
    }
    text
}

fn accepted_text(m: &MemberView) -> String {
    if m.accept.is_empty() {
        "nothing".to_owned()
    } else {
        format!("{} ({})", m.accepted, m.accept.join(", "))
    }
}

/// The one-shot report: tables that are easy to scan and to compare.
/// Returns the text and whether everything is healthy (see [`View`]).
#[must_use]
pub fn render(status: &Value, style: Style) -> (String, bool) {
    if str_of(status, "mode") == Some("lighthouse") {
        return render_lighthouse(status, style);
    }
    let view = view(status);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} · {}",
        title(status, "member"),
        verdict(&view, style)
    );
    // The identity is a public key: safe to show and to hand to others.
    if let Some(id) = str_of(status, "identity") {
        let _ = writeln!(out, "identity  {id}");
    }

    let _ = writeln!(out);
    if view.members.is_empty() {
        let _ = writeln!(out, "{}", style.head("MEMBER"));
        let _ = writeln!(out, "none configured (services.compadrix.members)");
    } else {
        let rows: Vec<Vec<Cell>> = view
            .members
            .iter()
            .map(|m| {
                let dash = || toned("-", Tone::Dim);
                vec![
                    cell(&m.name),
                    toned(&m.key, Tone::Dim),
                    version_cell(m.version.as_deref(), view.own_version.as_deref(), true),
                    if m.connected {
                        toned("connected", Tone::Good)
                    } else {
                        toned("offline", Tone::Warn)
                    },
                    cell(&m.path),
                    m.rtt
                        .filter(|_| m.connected)
                        .map_or_else(dash, |r| cell(format!("{r} ms"))),
                    if m.connected {
                        cell(m.offers.to_string())
                    } else {
                        dash()
                    },
                    if m.connected {
                        cell(m.publishes.to_string())
                    } else {
                        dash()
                    },
                    cell(accepted_text(m)),
                ]
            })
            .collect();
        table(
            &mut out,
            &[
                "MEMBER",
                "KEY",
                "VERSION",
                "STATE",
                "PATH",
                "RTT",
                "OFFERS",
                "PUBLISHES",
                "ACCEPTED HERE",
            ],
            &rows,
            style,
        );
    }

    if !view.lighthouses.is_empty() {
        let _ = writeln!(out);
        let rows: Vec<Vec<Cell>> = view
            .lighthouses
            .iter()
            .map(|l| {
                vec![
                    cell(&l.name),
                    toned(
                        l.key.clone().unwrap_or_else(|| "not pinned".to_owned()),
                        Tone::Dim,
                    ),
                    version_cell(l.version.as_deref(), view.own_version.as_deref(), false),
                    toned(&l.relay, l.relay_tone),
                    toned(&l.identity, l.identity_tone),
                ]
            })
            .collect();
        table(
            &mut out,
            &["LIGHTHOUSE", "KEY", "VERSION", "RELAY", "IDENTITY"],
            &rows,
            style,
        );
    }

    let _ = writeln!(out, "\n{}", style.head("THIS MACHINE"));
    if !view.machine.power.is_empty() {
        let _ = writeln!(out, "power       {}", view.machine.power);
    }
    let port = view
        .machine
        .peer_port
        .map_or_else(String::new, |p| format!(" · UDP {p}"));
    let _ = writeln!(out, "addresses   {}{port}", view.machine.addresses);
    let _ = writeln!(out, "publishing  {}", view.machine.publishing);
    if let Some(copies) = &view.machine.copies {
        let _ = writeln!(out, "copies      {copies}");
    }
    if let Some(asked) = &view.machine.asked {
        let _ = writeln!(out, "            {}", style.tone(Tone::Dim, asked));
    }

    if status.get("reach").is_some() {
        let _ = writeln!(out, "\n{}", style.head("REACH"));
        write_reach(&mut out, status, "", style);
    }

    if !view.notes.is_empty() {
        let _ = writeln!(out, "\n{}", style.head("NOTES"));
        for note in &view.notes {
            let _ = writeln!(out, "{} {note}", style.mark(Tone::Warn));
        }
    }
    (out, view.healthy)
}

/// How many recent events the live view shows.
const RECENT_SHOWN: usize = 6;

/// The live view: lighthouses, members and this machine, each with its
/// problems right under it, and the latest events.
#[must_use]
pub fn render_live(status: &Value, style: Style) -> (String, bool) {
    if str_of(status, "mode") == Some("lighthouse") {
        return render_lighthouse(status, style);
    }
    let view = view(status);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}    {}",
        title(status, "member"),
        verdict(&view, style)
    );

    // Name and key columns line up across both groups.
    let shared = [
        view.lighthouses
            .iter()
            .map(|l| l.name.chars().count())
            .chain(view.members.iter().map(|m| m.name.chars().count()))
            .max()
            .unwrap_or(0),
        view.lighthouses
            .iter()
            .map(|l| l.key.as_deref().unwrap_or("not pinned").chars().count())
            .chain(view.members.iter().map(|m| m.key.chars().count()))
            .max()
            .unwrap_or(0),
        view.lighthouses
            .iter()
            .map(|l| l.version.as_deref().map_or(1, |v| v.chars().count()))
            .chain(
                view.members
                    .iter()
                    .map(|m| m.version.as_deref().map_or(1, |v| v.chars().count())),
            )
            .max()
            .unwrap_or(0),
    ];

    if !view.lighthouses.is_empty() {
        let _ = writeln!(out, "\n{}", style.head("Lighthouses"));
        let rows = view
            .lighthouses
            .iter()
            .map(|l| GridRow {
                mark: match (l.fine, l.relay_tone) {
                    (false, _) => Tone::Bad,
                    (true, tone) => tone,
                },
                cells: vec![
                    cell(&l.name),
                    toned(
                        l.key.clone().unwrap_or_else(|| "not pinned".to_owned()),
                        Tone::Dim,
                    ),
                    version_cell(l.version.as_deref(), view.own_version.as_deref(), false),
                    toned(&l.relay, l.relay_tone),
                    toned(&l.identity, l.identity_tone),
                ],
                note: l.note.clone(),
            })
            .collect::<Vec<_>>();
        grid(
            &mut out,
            &["NAME", "KEY", "VERSION", "RELAY", "IDENTITY"],
            &rows,
            &shared,
            style,
        );
    }

    let _ = writeln!(out, "\n{}", style.head("Members"));
    if view.members.is_empty() {
        let _ = writeln!(out, "  none configured (services.compadrix.members)");
    } else {
        let rows = view
            .members
            .iter()
            .map(|m| {
                let dash = || toned("-", Tone::Dim);
                GridRow {
                    mark: match (m.connected, &m.note) {
                        (true, _) => Tone::Good,
                        (false, Some(_)) => Tone::Bad,
                        (false, None) => Tone::Dim,
                    },
                    cells: vec![
                        cell(&m.name),
                        toned(&m.key, Tone::Dim),
                        version_cell(m.version.as_deref(), view.own_version.as_deref(), true),
                        if m.connected {
                            cell(&m.path)
                        } else {
                            toned(format!("offline, {}", m.path), Tone::Warn)
                        },
                        m.rtt
                            .filter(|_| m.connected)
                            .map_or_else(dash, |r| cell(format!("{r} ms"))),
                        if m.connected {
                            cell(m.offers.to_string())
                        } else {
                            dash()
                        },
                        if m.connected {
                            cell(m.publishes.to_string())
                        } else {
                            dash()
                        },
                        cell(accepted_text(m)),
                    ],
                    note: m.note.clone(),
                }
            })
            .collect::<Vec<_>>();
        grid(
            &mut out,
            &[
                "NAME",
                "KEY",
                "VERSION",
                "PATH",
                "RTT",
                "OFFERS",
                "PUBLISHES",
                "ACCEPTED HERE",
            ],
            &rows,
            &shared,
            style,
        );
    }

    let _ = writeln!(out, "\n{}", style.head("This machine"));
    if !view.machine.power.is_empty() {
        let _ = writeln!(out, "  power       {}", view.machine.power);
    }
    let port = view
        .machine
        .peer_port
        .map_or_else(String::new, |p| format!(" · UDP {p}"));
    let _ = writeln!(out, "  addresses   {}{port}", view.machine.addresses);
    if let Some(note) = &view.machine.note {
        let _ = writeln!(out, "              {} {note}", style.mark(Tone::Warn));
    }
    let _ = writeln!(out, "  publishing  {}", view.machine.publishing);
    if let Some(copies) = &view.machine.copies {
        let _ = writeln!(out, "  copies      {copies}");
    }
    if let Some(asked) = &view.machine.asked {
        let _ = writeln!(out, "              {}", style.tone(Tone::Dim, asked));
    }

    if status.get("reach").is_some() {
        let _ = writeln!(out, "\n{}", style.head("Reach"));
        write_reach(&mut out, status, "  ", style);
    }

    let recent = list_of(status, "recent");
    if !recent.is_empty() {
        let _ = writeln!(out, "\n{}", style.head("Recent"));
        for event in recent.iter().take(RECENT_SHOWN) {
            let ago = u64_of(event, "secs_ago").map_or_else(String::new, duration);
            let text = str_of(event, "text").unwrap_or_default();
            let tone = match str_of(event, "level") {
                Some("error") => Tone::Bad,
                Some("warn") => Tone::Warn,
                _ => Tone::Plain,
            };
            let _ = writeln!(
                out,
                "  {}  {}",
                style.tone(Tone::Dim, &format!("{:>7} ago", ago)),
                style.tone(tone, text)
            );
        }
    }
    (out, view.healthy)
}

fn header(out: &mut String, status: &Value, default_mode: &str) {
    let mut first = format!(
        "compadrix {}",
        str_of(status, "version").unwrap_or("(old daemon)")
    );
    let _ = write!(
        first,
        " · {}",
        str_of(status, "mode").unwrap_or(default_mode)
    );
    if let Some(up) = u64_of(status, "uptime_secs") {
        let _ = write!(first, " · up {}", duration(up));
    }
    let _ = writeln!(out, "{first}");
    if let Some(id) = str_of(status, "identity") {
        let _ = writeln!(out, "identity   {id}");
    }
}

fn power_line(power: &Value) -> String {
    let mode = str_of(power, "stay_awake").unwrap_or("on-ac");
    let idle = u64_of(power, "idle_timeout_secs").map_or_else(
        || "never exits when idle".to_owned(),
        |s| {
            format!(
                "exits after {} idle, starts again when Nix asks",
                duration(s)
            )
        },
    );
    let battery = bool_of(power, "on_battery").unwrap_or(false);
    let what = match (mode, battery) {
        ("always", _) => "stays up and shares".to_owned(),
        ("never", _) => idle,
        (_, false) => "on mains: stays up and shares".to_owned(),
        (_, true) => format!("on battery: {idle}"),
    };
    format!("{what} (stayAwake = {mode})")
}

fn render_lighthouse(status: &Value, style: Style) -> (String, bool) {
    let mut out = String::new();
    header(&mut out, status, "lighthouse");
    let mut sockets = Vec::new();
    for (label, key) in [("HTTPS", "https"), ("HTTP", "http"), ("QUIC", "quic")] {
        if let Some(addr) = str_of(status, key) {
            sockets.push(format!("{label} {addr}"));
        }
    }
    let _ = writeln!(out, "relay      {}", sockets.join(" · "));
    let ready = bool_of(status, "identity_service_ready").unwrap_or(false);
    let service = if ready {
        style.good("ready: members that pin this lighthouse can verify it")
    } else {
        style.bad("NOT registered with the relay: members cannot verify this lighthouse")
    };
    let _ = writeln!(out, "identity service  {service}");
    if let Some(open) = u64_of(status, "open_connections") {
        let _ = writeln!(out, "connections       {open} open");
    }
    (out, ready)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "cpx1rpulttzu27dbnd27wb7srsrlmg2565qvp3ybzhfwmbtvcszxcycpyvlkt6r276holbwzixcwafjoqrfk2t6pqbkxt6cfgt3e4hajshy";
    const OTHER: &str = "cpx15fb2spru7kthfuua42sv2ve4pkaepsf343kab5x653od56rgn7s6v6vn3n34nvuhyexampleexampleexampleexampleexample2abcde";
    const LH: &str = "cpx1p3xfxztwhpvjbqmf4qu5s2ixq5tpnomjvyk72yyounia3x6ehrqpml22kzcc4zaizcg4t76xvtwub3pmuwebtx7h3jam5af2wtv5xui";

    fn plain() -> Style {
        Style::new(false)
    }

    fn healthy() -> Value {
        serde_json::json!({
            "version": "1.6.0", "mode": "member", "uptime_secs": 134, "identity": ME,
            "power": {"on_battery": false, "stay_awake": "on-ac", "idle_timeout_secs": 300},
            "network": {"peer_port": 37516, "addresses": ["192.168.0.191:37516", "185.209.199.93:33315"]},
            "publishing": {"names": ["myapp"], "builds": 2, "by_name": {"myapp": 2}},
            "lighthouses": [
                {"name": "vps", "url": "https://lh.example.net", "key": LH, "connected": true,
                 "home_relay": true, "identity": "verified", "version": "1.5.2"},
                {"name": "home", "url": "https://lh2.example.net", "connected": false,
                 "home_relay": false, "identity": "not pinned"}
            ],
            "members": [
                {"name": "work-laptop", "identity": OTHER, "version": "1.6.0", "connected": true, "path": "relay",
                 "via": "vps", "rtt_ms": 37, "offers": 9, "publishes": 9, "accepted": 1,
                 "accept": ["myapp"]}
            ],
            "refreshed_secs_ago": 4,
            "recent": [
                {"secs_ago": 3, "level": "info", "text": "fetching path=myapp-1.0 from=work-laptop"},
                {"secs_ago": 70, "level": "warn", "text": "lighthouse is unreachable"}
            ]
        })
    }

    fn troubled() -> Value {
        serde_json::json!({
            "version": "1.6.0", "mode": "member", "uptime_secs": 286, "identity": ME,
            "power": {"on_battery": true, "stay_awake": "on-ac", "idle_timeout_secs": 300},
            "network": {"peer_port": 37516, "addresses": ["192.168.0.35:37516", "100.79.86.43:37516"]},
            "lighthouses": [
                {"name": "vps", "url": "https://lh.example.net", "key": LH, "connected": true,
                 "home_relay": true, "identity": "no answer",
                 "reason": "nothing with the pinned key answered", "retry_in_secs": 12}
            ],
            "members": [
                {"name": "desktop", "identity": OTHER, "connected": false,
                 "last_error": "timed out", "last_attempt_secs_ago": 16, "accept": ["mytool"],
                 "accepted": 0, "offers": 0, "publishes": 0}
            ],
            "refreshing": true
        })
    }

    #[test]
    fn a_member_on_another_protocol_is_marked_incompatible() {
        let mut status = healthy();
        status["members"] = serde_json::json!([
            {"name": "work-laptop", "identity": OTHER, "version": "1.9.0", "incompatible": true,
             "connected": false, "last_error": "incompatible version", "accept": ["myapp"],
             "accepted": 0, "offers": 0, "publishes": 0},
            {"name": "old-box", "identity": LH, "incompatible": true, "older": true,
             "connected": false, "accept": [], "accepted": 0, "offers": 0, "publishes": 0}
        ]);
        let (text, ok) = render(&status, plain());
        assert!(!ok, "no member can be worked with");
        assert!(text.contains("1.9.0 (incompatible)"), "{text}");
        assert!(text.contains("older (incompatible)"), "{text}");
        assert!(
            text.contains("▲ member work-laptop runs compadrix 1.9.0 that cannot work with this one: update all members together"),
            "{text}"
        );
        let (live, _) = render_live(&status, plain());
        assert!(live.contains("1.9.0 (incompatible)"), "{live}");
    }

    #[test]
    fn copies_say_which_are_in_use() {
        let mut status = healthy();
        status["copies"] = serde_json::json!([
            {"build": "myapp-1.2", "from": "work-laptop", "in_use": true},
            {"build": "mytool-0.3", "from": "work-laptop", "in_use": false}
        ]);
        let (text, _) = render(&status, plain());
        assert!(
            text.contains("copies      2 (1 in use: myapp-1.2 from work-laptop · 1 held: mytool-0.3 from work-laptop)"),
            "{text}"
        );
        // Nothing is said when there are none.
        assert!(!render(&healthy(), plain()).0.contains("copies"));
    }

    #[test]
    fn reach_says_why_direct_connections_may_fail() {
        let with = |reach: Value| {
            let mut status = healthy();
            status["reach"] = reach;
            render(&status, plain()).0
        };
        let fine = with(serde_json::json!({
            "checked": true, "udp_v4": true, "udp_v6": false,
            "public_v4": "203.0.113.25:37516", "address_varies": false,
            "local_discovery": ["192.168.1.42"]
        }));
        assert!(fine.contains("REACH\n"), "{fine}");
        assert!(fine.contains("public IPv4   203.0.113.25:37516"), "{fine}");
        assert!(
            fine.contains("public IPv6   none: no answer from a lighthouse over UDP"),
            "{fine}"
        );
        assert!(
            fine.contains("router        shows the same address to every lighthouse"),
            "{fine}"
        );
        assert!(
            fine.contains("local network mDNS on 192.168.1.42"),
            "{fine}"
        );
        assert!(
            fine.contains("verdict       ● direct connections should work"),
            "{fine}"
        );

        let blocked = with(serde_json::json!({
            "checked": true, "udp_v4": false, "udp_v6": false, "local_discovery": []
        }));
        assert!(
            blocked.contains("verdict       ✕ outgoing UDP looks blocked"),
            "{blocked}"
        );
        assert!(
            blocked.contains("router        cannot tell with one lighthouse"),
            "{blocked}"
        );

        let hard = with(serde_json::json!({
            "checked": true, "udp_v4": true, "udp_v6": false,
            "public_v4": "198.51.100.9:41022", "address_varies": true, "local_discovery": []
        }));
        assert!(hard.contains("verdict       ▲ difficult NAT"), "{hard}");

        // The live view carries the same block; an old daemon has none.
        let mut status = healthy();
        status["reach"] = serde_json::json!({"checked": false, "local_discovery": []});
        assert!(
            render_live(&status, plain())
                .0
                .contains("Reach\n  public IPv4   not checked yet")
        );
        assert!(!render(&healthy(), plain()).0.contains("REACH"));
    }

    #[test]
    fn short_keys_keep_both_ends() {
        assert_eq!(short_key(ME), "cpx1rpultt…hajshy");
        assert_eq!(short_key("short"), "short");
    }

    #[test]
    fn once_is_a_table_with_identities() {
        let (text, ok) = render(&healthy(), plain());
        assert!(ok);
        assert!(
            text.starts_with("compadrix 1.6.0 · member · up 2m 14s · ● all good\n"),
            "{text}"
        );
        // The machine's own identity in full, others shortened.
        assert!(text.contains(&format!("identity  {ME}\n")));
        assert!(text.contains("MEMBER       KEY"), "{text}");
        assert!(
            text.contains(&format!(
                "work-laptop  {}  1.6.0    connected  relay vps  37 ms",
                short_key(OTHER)
            )),
            "{text}"
        );
        assert!(text.contains("1 (myapp)"));
        assert!(
            text.contains(&format!(
                "vps         {}  1.5.2    connected, home  verified",
                short_key(LH)
            )),
            "{text}"
        );
        assert!(
            text.contains("home        not pinned         -        standby          not pinned"),
            "{text}"
        );
        assert!(text.contains(
            "addresses   192.168.0.191:37516 (local), 185.209.199.93:33315 (public) · UDP 37516"
        ));
        assert!(text.contains("publishing  2 builds (myapp 2) · names: myapp"));
        assert!(!text.contains("NOTES"));
        // The one-shot report has no event list.
        assert!(!text.contains("Recent"));
    }

    #[test]
    fn once_lists_what_needs_attention() {
        let (text, ok) = render(&troubled(), plain());
        assert!(
            !ok,
            "an unverified pinned lighthouse and no member connected"
        );
        assert!(text.contains("▲ 3 things need attention"), "{text}");
        assert!(text.contains("offline"));
        assert!(text.contains("last tried 16s ago"));
        assert!(text.contains("NOTES"));
        assert!(text.contains("▲ lighthouse vps identity no answer: nothing with the pinned key answered (asked again in 12s)"));
        assert!(text.contains("▲ member desktop is not reachable: timed out"));
        assert!(text.contains("▲ no public address: UDP to the lighthouse is not getting through"));
        assert!(text.contains("asking the members now…"));
    }

    #[test]
    fn live_groups_and_shows_recent_events() {
        let (text, ok) = render_live(&healthy(), plain());
        assert!(ok);
        let order: Vec<usize> = ["Lighthouses", "Members", "This machine", "Recent"]
            .iter()
            .map(|h| {
                text.find(h)
                    .unwrap_or_else(|| panic!("missing {h}: {text}"))
            })
            .collect();
        assert!(
            order.windows(2).all(|w| w[0] < w[1]),
            "sections out of order: {text}"
        );
        assert!(
            text.contains(&format!(
                "● vps          {}  1.5.2    connected, home  verified",
                short_key(LH)
            )),
            "{text}"
        );
        assert!(
            text.contains("    NAME         KEY                VERSION  RELAY            IDENTITY"),
            "{text}"
        );
        assert!(
            text.contains("○ home         not pinned         -        standby          not pinned"),
            "{text}"
        );
        assert!(text.contains("    NAME         KEY                VERSION  PATH       RTT    OFFERS  PUBLISHES  ACCEPTED HERE"), "{text}");
        assert!(
            text.contains(&format!(
                "● work-laptop  {}  1.6.0    relay vps  37 ms  9       9          1 (myapp)",
                short_key(OTHER)
            )),
            "{text}"
        );
        assert!(
            text.contains("     3s ago  fetching path=myapp-1.0 from=work-laptop"),
            "{text}"
        );
        assert!(
            text.contains(" 1m 10s ago  lighthouse is unreachable"),
            "{text}"
        );
    }

    #[test]
    fn live_puts_problems_under_what_they_concern() {
        let (text, ok) = render_live(&troubled(), plain());
        assert!(!ok);
        let lines: Vec<&str> = text.lines().collect();
        let at = |needle: &str| {
            lines
                .iter()
                .position(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("missing {needle}: {text}"))
        };
        assert_eq!(at("▲ lighthouse vps identity no answer"), at("✕ vps") + 1);
        assert_eq!(at("▲ member desktop is not reachable"), at("✕ desktop") + 1);
        assert_eq!(at("▲ no public address"), at("addresses") + 1);
        assert!(text.contains("on battery"));
    }

    #[test]
    fn a_lighthouse_reports_its_own_state() {
        let status = serde_json::json!({"version": "1.6.0", "mode": "lighthouse", "identity": LH,
            "https": "[::]:443", "identity_service_ready": true, "open_connections": 3});
        for (text, ok) in [render(&status, plain()), render_live(&status, plain())] {
            assert!(ok);
            assert!(text.contains("identity service  ready"), "{text}");
        }
    }

    #[test]
    fn colours_do_not_break_alignment() {
        let strip = |s: &str| {
            let mut out = String::new();
            let mut chars = s.chars();
            while let Some(c) = chars.next() {
                if c == '\x1b' {
                    for d in chars.by_ref() {
                        if d == 'm' {
                            break;
                        }
                    }
                } else {
                    out.push(c);
                }
            }
            out
        };
        let coloured = render(&healthy(), Style::new(true)).0;
        assert!(coloured.contains('\x1b'));
        assert_eq!(strip(&coloured), render(&healthy(), plain()).0);
    }
}
