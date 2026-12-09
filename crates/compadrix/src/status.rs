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

/// Render the status. Returns the text and whether everything is healthy:
/// every pinned lighthouse verified and, if members are configured, at
/// least one of them connected (a lighthouse: its identity service ready).
#[must_use]
pub fn render(status: &Value, style: Style) -> (String, bool) {
    if str_of(status, "mode") == Some("lighthouse") {
        return render_lighthouse(status, style);
    }
    let mut out = String::new();
    let mut healthy = true;

    header(&mut out, status, "member");
    if let Some(key) = str_of(status, "nix_public_key") {
        let _ = writeln!(out, "nix key    {key}");
    }
    if let Some(power) = status.get("power") {
        let _ = writeln!(out, "power      {}", power_line(power));
    }

    if let Some(net) = status.get("network") {
        let _ = writeln!(out, "\n{}", style.head("Network"));
        if let Some(port) = u64_of(net, "peer_port") {
            let _ = writeln!(out, "  peer port   UDP {port}");
        }
        let addrs: Vec<String> = list_of(net, "addresses")
            .iter()
            .filter_map(Value::as_str)
            .map(|a| {
                let kind = if is_local(a) { "local" } else { "public" };
                format!("{a} ({kind})")
            })
            .collect();
        let shown = if addrs.is_empty() {
            "none yet".to_owned()
        } else {
            addrs.join(", ")
        };
        let _ = writeln!(out, "  addresses   {shown}");
    }

    let lighthouses = list_of(status, "lighthouses");
    if !lighthouses.is_empty() {
        let _ = writeln!(out, "\n{}", style.head("Lighthouses"));
        for lighthouse in lighthouses {
            healthy &= render_member_lighthouse(&mut out, lighthouse, style);
        }
    }

    let members = list_of(status, "members");
    let _ = writeln!(out, "\n{}", style.head("Members"));
    if members.is_empty() {
        let _ = writeln!(out, "  none configured (services.compadrix.members)");
    } else {
        let width = members
            .iter()
            .filter_map(|m| str_of(m, "name"))
            .map(str::len)
            .max()
            .unwrap_or(0);
        let mut any_connected = false;
        for member in members {
            any_connected |= render_member(&mut out, member, width, style);
        }
        healthy &= any_connected;
    }
    if let Some(ago) = u64_of(status, "refreshed_secs_ago") {
        let _ = writeln!(out, "  (asked what they offer {} ago)", duration(ago));
    }

    if let Some(publishing) = status.get("publishing") {
        let names = strings_of(publishing, "names");
        let builds = u64_of(publishing, "builds").unwrap_or(0);
        if !names.is_empty() || builds > 0 {
            let _ = writeln!(out, "\n{}", style.head("Publishing"));
            let names = if names.is_empty() {
                "none (only explicit `compadrix publish`)".to_owned()
            } else {
                names.join(", ")
            };
            let _ = writeln!(out, "  names      {names}");
            let by_name: Vec<String> = publishing
                .get("by_name")
                .and_then(Value::as_object)
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| format!("{k} {}", v.as_u64().unwrap_or(0)))
                        .collect()
                })
                .unwrap_or_default();
            let plural = if builds == 1 { "build" } else { "builds" };
            if by_name.is_empty() {
                let _ = writeln!(out, "  published  {builds} {plural}");
            } else {
                let _ = writeln!(
                    out,
                    "  published  {builds} {plural}: {}",
                    by_name.join(", ")
                );
            }
        }
    }
    (out, healthy)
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

/// One lighthouse as seen by a member. Returns whether it is fine.
fn render_member_lighthouse(out: &mut String, l: &Value, style: Style) -> bool {
    let name = str_of(l, "name").unwrap_or("?");
    let _ = writeln!(out, "  {name}   {}", str_of(l, "url").unwrap_or("?"));

    let connected = bool_of(l, "connected").unwrap_or(false);
    let relay = match (connected, bool_of(l, "home_relay")) {
        (true, Some(true)) => style.good("connected (home relay)"),
        (true, _) => style.good("connected"),
        (false, Some(false)) => "not in use (another lighthouse is the home relay)".to_owned(),
        (false, _) => {
            let mut text = style.warn("not connected, retrying");
            if let Some(e) = str_of(l, "relay_error") {
                let _ = write!(text, " · last error: {e}");
            }
            text
        }
    };
    let _ = writeln!(out, "    relay     {relay}");

    let identity = str_of(l, "identity").unwrap_or("?");
    let (shown, fine) = match identity {
        "verified" => (style.good("verified"), true),
        "not pinned" => (
            "not pinned (no `key` set; used unverified)".to_owned(),
            true,
        ),
        "mismatch" => (style.bad("MISMATCH: not used"), false),
        other => (style.warn(other), false),
    };
    let mut line = format!("    identity  {shown}");
    if let Some(reason) = str_of(l, "reason").filter(|_| identity != "verified") {
        let _ = write!(line, ": {reason}");
    }
    if let Some(secs) = u64_of(l, "retry_in_secs").filter(|_| identity != "verified") {
        let _ = write!(line, "; asked again in {}", duration(secs));
    }
    let _ = writeln!(out, "{line}");
    fine
}

/// One member line (two with details). Returns whether it is connected.
fn render_member(out: &mut String, m: &Value, width: usize, style: Style) -> bool {
    let name = str_of(m, "name").unwrap_or("?");
    let connected = bool_of(m, "connected").unwrap_or(false);
    let mut first = if connected {
        style.good("connected")
    } else {
        style.warn("not connected")
    };
    if connected {
        match (str_of(m, "path"), str_of(m, "via")) {
            (Some("direct"), Some(addr)) => {
                let _ = write!(first, " · direct {addr}");
            }
            (Some("relay"), Some(lighthouse)) => {
                let _ = write!(first, " · via relay {lighthouse}");
            }
            _ => {}
        }
        if let Some(rtt) = u64_of(m, "rtt_ms") {
            let _ = write!(first, " · rtt {rtt} ms");
        }
    } else if let Some(err) = str_of(m, "last_error") {
        let ago = u64_of(m, "last_attempt_secs_ago")
            .map_or_else(String::new, |s| format!(" {} ago", duration(s)));
        let _ = write!(first, " · last attempt{ago}: {err}");
    } else {
        let _ = write!(first, " · not contacted yet");
    }
    let _ = writeln!(out, "  {name:<width$}   {first}");

    let accept = strings_of(m, "accept");
    let accepted = if accept.is_empty() {
        "accepted here: nothing (no `accept`)".to_owned()
    } else {
        format!(
            "accepted here: {} ({})",
            u64_of(m, "accepted").unwrap_or(0),
            accept.join(", ")
        )
    };
    let details = if connected {
        format!(
            "offers {} paths · publishes {} · {accepted}",
            u64_of(m, "offers").unwrap_or(0),
            u64_of(m, "publishes").unwrap_or(0)
        )
    } else {
        accepted
    };
    let _ = writeln!(out, "  {:width$}   {details}", "");
    connected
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

    const ID: &str = "cpx1rpulttzu27dbnd27wb7srsrlmg2565qvp3ybzhfwmbtvcszxcycpyvlkt6r276holbwzixcwafjoqrfk2t6pqbkxt6cfgt3e4hajshy";

    fn healthy() -> Value {
        serde_json::json!({
            "version": "1.3.0", "mode": "member", "uptime_secs": 8040, "identity": ID,
            "nix_public_key": "compadrix-nixos-1:abc=",
            "power": {"on_battery": false, "stay_awake": "on-ac", "idle_timeout_secs": 300},
            "network": {"peer_port": 37516, "addresses": ["192.168.1.23:37516", "81.226.12.4:41022"]},
            "publishing": {"names": ["myserver", "mylib"], "builds": 11, "by_name": {"mylib": 5, "myserver": 6}},
            "lighthouses": [{"name": "mainrelay", "url": "https://lh.example.net", "connected": true,
                "home_relay": true, "identity": "verified"}],
            "members": [
                {"name": "colleague", "connected": true, "path": "direct", "via": "192.168.1.40:37516",
                 "rtt_ms": 3, "offers": 412, "publishes": 37, "accepted": 12, "accept": ["mylib", "myserver"]},
                {"name": "homelab", "connected": true, "path": "relay", "via": "mainrelay",
                 "rtt_ms": 41, "offers": 88, "publishes": 0, "accepted": 0, "accept": []}
            ],
            "refreshed_secs_ago": 12
        })
    }

    #[test]
    fn healthy_member() {
        let (text, ok) = render(&healthy(), Style::new(false));
        assert!(ok);
        assert!(text.starts_with("compadrix 1.3.0 · member · up 2h 14m\n"));
        assert!(text.contains("power      on mains: stays up and shares (stayAwake = on-ac)"));
        assert!(text.contains("192.168.1.23:37516 (local), 81.226.12.4:41022 (public)"));
        assert!(text.contains("    relay     connected (home relay)"));
        assert!(text.contains("    identity  verified\n"));
        assert!(text.contains("  colleague   connected · direct 192.168.1.40:37516 · rtt 3 ms"));
        assert!(
            text.contains("offers 412 paths · publishes 37 · accepted here: 12 (mylib, myserver)")
        );
        assert!(text.contains("  homelab     connected · via relay mainrelay · rtt 41 ms"));
        assert!(text.contains("  published  11 builds: mylib 5, myserver 6"));
        assert!(!text.contains('\x1b'), "no colour unless asked");
    }

    #[test]
    fn problems_are_explained_and_unhealthy() {
        let mut s = healthy();
        s["power"]["on_battery"] = true.into();
        s["lighthouses"][0] = serde_json::json!({"name": "mainrelay", "url": "https://lh.example.net",
            "connected": false, "home_relay": true, "relay_error": "connection timed out",
            "identity": "no answer", "reason": "this member has no live connection to the lighthouse yet",
            "retry_in_secs": 15});
        s["members"] = serde_json::json!([
            {"name": "colleague", "connected": false, "last_error": "timed out: node refresh",
             "last_attempt_secs_ago": 40, "offers": 0, "publishes": 0, "accepted": 0, "accept": ["mylib"]},
            {"name": "homelab", "connected": false, "offers": 0, "publishes": 0, "accepted": 0, "accept": []}
        ]);
        let (text, ok) = render(&s, Style::new(false));
        assert!(!ok);
        assert!(text.contains("on battery: exits after 5m idle, starts again when Nix asks"));
        assert!(
            text.contains("relay     not connected, retrying · last error: connection timed out")
        );
        assert!(text.contains("identity  no answer: this member has no live connection to the lighthouse yet; asked again in 15s"));
        assert!(
            text.contains(
                "colleague   not connected · last attempt 40s ago: timed out: node refresh"
            )
        );
        assert!(text.contains("homelab     not connected · not contacted yet"));
    }

    #[test]
    fn mismatch_is_unhealthy_even_with_members_up() {
        let mut s = healthy();
        s["lighthouses"][0]["identity"] = "mismatch".into();
        let (text, ok) = render(&s, Style::new(true));
        assert!(!ok);
        assert!(text.contains("\x1b[31mMISMATCH: not used\x1b[0m"));
    }

    #[test]
    fn lighthouse_view() {
        let s = serde_json::json!({"version": "1.3.0", "mode": "lighthouse", "uptime_secs": 65,
            "identity": ID, "http": "0.0.0.0:3340", "https": "0.0.0.0:3443", "quic": "0.0.0.0:7842",
            "identity_service_ready": true, "open_connections": 3});
        let (text, ok) = render(&s, Style::new(false));
        assert!(ok);
        assert!(text.starts_with("compadrix 1.3.0 · lighthouse · up 1m 5s\n"));
        assert!(
            text.contains("relay      HTTPS 0.0.0.0:3443 · HTTP 0.0.0.0:3340 · QUIC 0.0.0.0:7842")
        );
        assert!(text.contains("identity service  ready"));
        assert!(text.contains("connections       3 open"));
    }

    #[test]
    fn older_daemon_output_still_renders() {
        // What 1.2.1 returned: no version, power, network or path fields.
        let s = serde_json::json!({"identity": ID, "mode": "member", "nix_public_key": "k",
            "lighthouses": [{"name": "mainrelay", "url": "https://lh.example.net", "connected": true,
                "identity": "verified"}],
            "members": []});
        let (text, ok) = render(&s, Style::new(false));
        assert!(ok);
        assert!(text.starts_with("compadrix (old daemon) · member\n"));
        assert!(text.contains("none configured"));
    }

    #[test]
    fn address_classes() {
        assert!(is_local("192.168.1.2:1"));
        assert!(is_local("100.64.0.1:1"));
        assert!(is_local("[fe80::1]:1"));
        assert!(!is_local("81.226.12.4:1"));
        assert!(!is_local("[2a01:4f8::1]:1"));
    }
}
