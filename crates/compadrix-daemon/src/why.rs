//! Why a build made here differs from the one a member offers.
//!
//! Two machines share a build only when both arrive at the same store
//! path, and the path follows from everything that goes into the build.
//! This compares the derivation a member's build was made from with the
//! one this machine uses, and says which inputs differ.

use std::collections::{BTreeMap, BTreeSet};

use compadrix_core::{Identity, StorePath, store_path::STORE_DIR};
use compadrix_store::Store;
use serde::Serialize;

use crate::{
    members::Members,
    publishing::{package_name, version_of},
};

/// The parts of a derivation that decide the store path.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Derivation {
    pub outputs: Vec<String>,
    /// Store paths of the derivations this one builds on.
    pub input_drvs: Vec<String>,
    /// Store paths used as they are, such as a source tree.
    pub input_srcs: Vec<String>,
    pub system: String,
    pub builder: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
}

/// A value in the text form Nix writes derivations in.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Term {
    Text(String),
    List(Vec<Term>),
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn expect(&mut self, byte: u8) -> Option<()> {
        (self.peek()? == byte).then(|| self.at += 1)
    }

    fn text(&mut self) -> Option<String> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            let byte = self.peek()?;
            self.at += 1;
            match byte {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let escaped = self.peek()?;
                    self.at += 1;
                    out.push(match escaped {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        other => other,
                    });
                }
                other => out.push(other),
            }
        }
    }

    /// A string, or a list or tuple of values.
    fn term(&mut self, depth: usize) -> Option<Term> {
        if depth > 8 {
            return None;
        }
        let close = match self.peek()? {
            b'"' => return self.text().map(Term::Text),
            b'[' => b']',
            b'(' => b')',
            _ => return None,
        };
        self.at += 1;
        let mut items = Vec::new();
        if self.peek()? == close {
            self.at += 1;
            return Some(Term::List(items));
        }
        loop {
            items.push(self.term(depth + 1)?);
            let byte = self.peek()?;
            self.at += 1;
            if byte == close {
                return Some(Term::List(items));
            }
            if byte != b',' {
                return None;
            }
        }
    }
}

fn texts(term: &Term) -> Vec<String> {
    match term {
        Term::Text(t) => vec![t.clone()],
        Term::List(items) => items
            .iter()
            .filter_map(|i| match i {
                Term::Text(t) => Some(t.clone()),
                Term::List(_) => None,
            })
            .collect(),
    }
}

/// The first string of each tuple in a list of tuples.
fn firsts(term: &Term) -> Vec<String> {
    let Term::List(items) = term else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|i| match i {
            Term::List(fields) => match fields.first() {
                Some(Term::Text(t)) => Some(t.clone()),
                _ => None,
            },
            Term::Text(_) => None,
        })
        .collect()
}

impl Derivation {
    /// Read a `.drv` file. `None` when it is not one this understands.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let start = bytes.iter().position(|b| *b == b'(')?;
        if !bytes.starts_with(b"Derive(") {
            return None;
        }
        let mut parser = Parser { bytes, at: start };
        let Term::List(fields) = parser.term(0)? else {
            return None;
        };
        let [outputs, input_drvs, input_srcs, system, builder, args, env] = fields.as_slice()
        else {
            return None;
        };
        let (Term::Text(system), Term::Text(builder)) = (system, builder) else {
            return None;
        };
        let Term::List(pairs) = env else {
            return None;
        };
        let env = pairs
            .iter()
            .filter_map(|pair| match pair {
                Term::List(kv) => match kv.as_slice() {
                    [Term::Text(k), Term::Text(v)] => Some((k.clone(), v.clone())),
                    _ => None,
                },
                Term::Text(_) => None,
            })
            .collect();
        Some(Self {
            outputs: firsts(outputs),
            input_drvs: firsts(input_drvs),
            input_srcs: texts(input_srcs),
            system: system.clone(),
            builder: builder.clone(),
            args: texts(args),
            env,
        })
    }
}

/// The main reason two derivations of one package differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// Built for another kind of machine.
    System,
    /// The compiler and base packages differ: another nixpkgs.
    Nixpkgs,
    /// The package's own source differs: another commit.
    Source,
    /// Same inputs, other settings: an override or an overlay.
    Settings,
    /// Some inputs differ, and it is not clear which kind.
    Inputs,
    /// Nothing that was compared differs.
    Nothing,
}

/// One input the two builds do not share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InputDiff {
    /// The package name of the input, without version.
    pub name: String,
    /// Versions on the member's side; empty when it does not use the input.
    pub theirs: Vec<String>,
    pub yours: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SettingDiff {
    pub key: String,
    pub theirs: Option<String>,
    pub yours: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Comparison {
    pub reason: Reason,
    pub inputs: Vec<InputDiff>,
    pub settings: Vec<SettingDiff>,
    /// How many inputs both use, the same or not.
    pub inputs_compared: usize,
}

/// `name` → the inputs with that package name, as (version, store hash).
fn inputs_by_name(d: &Derivation) -> BTreeMap<String, BTreeSet<(String, String)>> {
    let mut out: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    for path in d.input_drvs.iter().chain(&d.input_srcs) {
        let Some(base) = path.rsplit('/').next() else {
            continue;
        };
        let Some((hash, name)) = base.split_once('-') else {
            continue;
        };
        let name = name.strip_suffix(".drv").unwrap_or(name);
        out.entry(package_name(name))
            .or_default()
            .insert((version_of(name).to_owned(), hash.to_owned()));
    }
    out
}

/// A value with the hash of every store path taken out, so two values that
/// differ only because an input differs compare as equal.
fn without_hashes(value: &str) -> String {
    let prefix = format!("{STORE_DIR}/");
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find(&prefix) {
        let after = at + prefix.len();
        out.push_str(&rest[..after]);
        let tail = &rest[after..];
        let hash_len = tail
            .bytes()
            .take(32)
            .take_while(u8::is_ascii_alphanumeric)
            .count();
        rest = if hash_len == 32 { &tail[32..] } else { tail };
    }
    out.push_str(rest);
    out
}

fn shortened(value: &str) -> String {
    let one_line = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() > 70 {
        let cut: String = one_line.chars().take(67).collect();
        format!("{cut}…")
    } else {
        one_line
    }
}

/// Inputs every build has, whatever is built: when these differ, the two
/// machines use different nixpkgs.
fn is_base(name: &str) -> bool {
    name.starts_with("stdenv") || name.starts_with("bash") || name.starts_with("gcc-wrapper")
}

fn is_source(name: &str) -> bool {
    name == "source" || name == "src" || name.ends_with("-source") || name.ends_with("-src")
}

/// Compare the derivation a member built from with the one used here.
#[must_use]
pub fn compare(theirs: &Derivation, yours: &Derivation) -> Comparison {
    let (a, b) = (inputs_by_name(theirs), inputs_by_name(yours));
    let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    let empty = BTreeSet::new();
    let mut inputs = Vec::new();
    let mut compared = 0;
    for name in names {
        let (t, y) = (a.get(name).unwrap_or(&empty), b.get(name).unwrap_or(&empty));
        if !t.is_empty() && !y.is_empty() {
            compared += 1;
        }
        if t == y {
            continue;
        }
        let versions = |set: &BTreeSet<(String, String)>| {
            let mut v: Vec<String> = set.iter().map(|(version, _)| version.clone()).collect();
            v.dedup();
            v
        };
        inputs.push(InputDiff {
            name: name.clone(),
            theirs: versions(t),
            yours: versions(y),
        });
    }

    // Settings that differ by more than the store paths in them. The
    // outputs are a result of the rest, not a cause.
    let mut settings = Vec::new();
    let keys: BTreeSet<&String> = theirs.env.keys().chain(yours.env.keys()).collect();
    for key in keys {
        if theirs.outputs.contains(key) || yours.outputs.contains(key) {
            continue;
        }
        let (t, y) = (theirs.env.get(key), yours.env.get(key));
        if t.map(|v| without_hashes(v)) != y.map(|v| without_hashes(v)) {
            settings.push(SettingDiff {
                key: key.clone(),
                theirs: t.map(|v| shortened(v)),
                yours: y.map(|v| shortened(v)),
            });
        }
    }
    if without_hashes(&theirs.builder) != without_hashes(&yours.builder)
        || theirs
            .args
            .iter()
            .map(|a| without_hashes(a))
            .collect::<Vec<_>>()
            != yours
                .args
                .iter()
                .map(|a| without_hashes(a))
                .collect::<Vec<_>>()
    {
        settings.push(SettingDiff {
            key: "builder".into(),
            theirs: Some(shortened(&theirs.builder)),
            yours: Some(shortened(&yours.builder)),
        });
    }

    let differing_shared = inputs
        .iter()
        .filter(|i| !i.theirs.is_empty() && !i.yours.is_empty())
        .count();
    let reason = if theirs.system != yours.system {
        Reason::System
    } else if inputs.iter().any(|i| is_base(&i.name))
        || (compared >= 4 && differing_shared * 2 > compared)
    {
        Reason::Nixpkgs
    } else if inputs.iter().any(|i| is_source(&i.name))
        || settings
            .iter()
            .any(|s| s.key == "src" || s.key == "version")
    {
        Reason::Source
    } else if !inputs.is_empty() {
        Reason::Inputs
    } else if !settings.is_empty() {
        Reason::Settings
    } else {
        Reason::Nothing
    };
    Comparison {
        reason,
        inputs,
        settings,
        inputs_compared: compared,
    }
}

/// One member's build of the package, set against this machine's.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub member: String,
    /// The build the member offers.
    pub theirs: String,
    /// This machine's build or derivation of the same name, if any.
    pub yours: Option<String>,
    /// `same`, `differs`, `other-version`, `not-here` or `unknown`.
    pub state: &'static str,
    /// Why nothing more can be said, in plain words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comparison: Option<Comparison>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub target: String,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// What this machine has to compare with: an output path and the
/// derivation it was made from, or only a derivation not built yet.
struct Local {
    name: String,
    path: Option<StorePath>,
    drv: Option<String>,
}

fn store_file(path: &str) -> Option<Vec<u8>> {
    let base = path.rsplit('/').next()?;
    if base.contains("..") || !base.ends_with(".drv") {
        return None;
    }
    std::fs::read(format!("{STORE_DIR}/{base}")).ok()
}

/// The name a `.drv` path builds: its own name without `.drv`.
fn drv_name(path: &str) -> Option<String> {
    let base = path.rsplit('/').next()?;
    let (_, name) = base.split_once('-')?;
    Some(name.strip_suffix(".drv")?.to_owned())
}

async fn deriver_of<S: Store>(store: &S, path: &StorePath) -> Option<String> {
    let infos = store.closure(path).await.ok()?;
    infos.into_iter().find(|i| i.path == *path)?.deriver
}

/// Everything in the store here that is named `name-<version>` or exactly
/// `target`. Listing the store takes a moment; this runs when asked only.
fn local_paths_named(target: &str) -> Vec<StorePath> {
    let Ok(entries) = std::fs::read_dir(STORE_DIR) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|base| !base.ends_with(".drv") && !base.ends_with(".lock"))
        .filter_map(|base| StorePath::from_basename(&base).ok())
        .filter(|p| p.name() == target || package_name(p.name()) == target)
        .collect()
}

/// Explain, for `target`, how this machine's build compares with what the
/// members offer. `target` is a package name, a store path or a `.drv`.
pub async fn explain<S: Store>(store: &S, members: &Members, target: &str) -> Report {
    let target = target.trim();
    let mut report = Report {
        target: target.to_owned(),
        findings: Vec::new(),
        note: None,
    };

    // What this machine has.
    let mut locals: Vec<Local> = Vec::new();
    let wanted: String;
    if target.starts_with('/') {
        if target.ends_with(".drv") {
            let Some(name) = drv_name(target) else {
                report.note = Some("that is not a derivation in the Nix store".into());
                return report;
            };
            wanted = package_name(&name);
            locals.push(Local {
                name,
                path: None,
                drv: Some(target.to_owned()),
            });
        } else {
            let Ok(path) = target.parse::<StorePath>() else {
                report.note = Some("that is not a path in the Nix store".into());
                return report;
            };
            wanted = package_name(path.name());
            let drv = deriver_of(store, &path).await;
            locals.push(Local {
                name: path.name().to_owned(),
                path: Some(path),
                drv,
            });
        }
    } else {
        wanted = target.to_owned();
        let found = tokio::task::spawn_blocking({
            let wanted = wanted.clone();
            move || local_paths_named(&wanted)
        })
        .await
        .unwrap_or_default();
        for path in found {
            let drv = deriver_of(store, &path).await;
            locals.push(Local {
                name: path.name().to_owned(),
                path: Some(path),
                drv,
            });
        }
    }

    // What the members offer under that name.
    members.refresh_now().await;
    let mut offered: Vec<(Identity, compadrix_core::manifest::ManifestEntry)> = Vec::new();
    for member in members.member_identities() {
        for entry in members.accepted_from(&member) {
            let name = entry.path.name();
            if name == wanted || package_name(name) == wanted {
                offered.push((member, entry));
            }
        }
    }
    if offered.is_empty() {
        report.note = Some(format!(
            "no member offers a build named {wanted} that this machine accepts"
        ));
        return report;
    }
    // The latest build of each member says most; older ones only when they
    // are what this machine has.
    let have: BTreeSet<&StorePath> = locals.iter().filter_map(|l| l.path.as_ref()).collect();
    offered.retain(|(_, e)| e.latest || have.contains(&e.path));

    for (member, entry) in offered {
        let member_name = members.name_of(&member);
        let mut finding = Finding {
            member: member_name,
            theirs: entry.path.to_string(),
            yours: None,
            state: "unknown",
            note: None,
            comparison: None,
        };
        if have.contains(&entry.path) {
            finding.yours = Some(entry.path.to_string());
            finding.state = "same";
            report.findings.push(finding);
            continue;
        }
        // The build here with the same name and version, else any.
        let same_name = locals.iter().find(|l| l.name == entry.path.name());
        let Some(local) = same_name.or_else(|| locals.first()) else {
            finding.state = "not-here";
            finding.note = Some(
                "this machine has no build of it. To compare before building, pass the \
                 derivation: compadrix why /nix/store/…-name.drv"
                    .into(),
            );
            report.findings.push(finding);
            continue;
        };
        finding.yours = local
            .path
            .as_ref()
            .map(ToString::to_string)
            .or_else(|| local.drv.clone());
        if same_name.is_none() {
            finding.state = "other-version";
            finding.note = Some(format!(
                "this machine has {}, the member offers {}: not the same version",
                local.name,
                entry.path.name()
            ));
            report.findings.push(finding);
            continue;
        }
        finding.state = "differs";
        let yours = local
            .drv
            .as_deref()
            .and_then(store_file)
            .and_then(|b| Derivation::parse(&b));
        let Some(yours) = yours else {
            finding.note = Some(
                "the derivation this machine's build was made from is no longer in its store"
                    .into(),
            );
            report.findings.push(finding);
            continue;
        };
        let theirs_hash = entry
            .deriver
            .as_deref()
            .and_then(|d| d.rsplit('/').next())
            .and_then(|base| StorePath::from_basename(base).ok())
            .map(|p| p.hash());
        let Some(theirs_hash) = theirs_hash else {
            finding.note = Some("the member did not record what its build was made from".into());
            report.findings.push(finding);
            continue;
        };
        match members.derivation(&member, theirs_hash).await {
            Ok(Some(bytes)) => match Derivation::parse(&bytes) {
                Some(theirs) => finding.comparison = Some(compare(&theirs, &yours)),
                None => finding.note = Some("the member's derivation could not be read".into()),
            },
            Ok(None) => {
                finding.note =
                    Some("the member no longer has the derivation its build was made from".into());
            }
            Err(e) => {
                finding.note = Some(format!(
                    "could not ask the member ({e}); it may be away, or run a compadrix \
                     older than 1.9.3"
                ));
            }
        }
        report.findings.push(finding);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    const H1: &str = "0123456789abcdfghijklmnpqrsvwxyz";
    const H2: &str = "zyxwvsrqpnmlkjihgfdcba9876543210";
    const H3: &str = "1111111111111111111111111111111a";

    fn drv(inputs: &[(&str, &str)], srcs: &[(&str, &str)], env: &[(&str, &str)]) -> Vec<u8> {
        let drvs: Vec<String> = inputs
            .iter()
            .map(|(h, n)| format!("(\"/nix/store/{h}-{n}.drv\",[\"out\"])"))
            .collect();
        let srcs: Vec<String> = srcs
            .iter()
            .map(|(h, n)| format!("\"/nix/store/{h}-{n}\""))
            .collect();
        let env: Vec<String> = env
            .iter()
            .map(|(k, v)| format!("(\"{k}\",\"{v}\")"))
            .collect();
        format!(
            "Derive([(\"out\",\"/nix/store/{H3}-myapp-1.2\",\"\",\"\")],[{}],[{}],\"x86_64-linux\",\"/nix/store/{H1}-bash-5.2/bin/bash\",[\"-e\",\"a \\\"b\\\" \\n c\"],[{}])",
            drvs.join(","),
            srcs.join(","),
            env.join(",")
        )
        .into_bytes()
    }

    #[test]
    fn reads_a_derivation() {
        let d = Derivation::parse(&drv(
            &[(H1, "stdenv-linux"), (H2, "rustc-1.80.0")],
            &[(H1, "source")],
            &[("name", "myapp-1.2"), ("out", "/nix/store/x")],
        ))
        .unwrap();
        assert_eq!(d.outputs, ["out"]);
        assert_eq!(d.input_drvs.len(), 2);
        assert_eq!(d.input_srcs, [format!("/nix/store/{H1}-source")]);
        assert_eq!(d.system, "x86_64-linux");
        assert_eq!(d.args[1], "a \"b\" \n c");
        assert_eq!(d.env["name"], "myapp-1.2");
        assert!(Derivation::parse(b"not a derivation").is_none());
        assert!(Derivation::parse(b"Derive([").is_none());
    }

    #[test]
    fn another_nixpkgs_is_recognised() {
        let theirs = Derivation::parse(&drv(
            &[
                (H1, "stdenv-linux"),
                (H1, "rustc-1.80.0"),
                (H1, "openssl-3.0.1"),
            ],
            &[(H1, "source")],
            &[],
        ))
        .unwrap();
        let yours = Derivation::parse(&drv(
            &[
                (H2, "stdenv-linux"),
                (H2, "rustc-1.81.0"),
                (H2, "openssl-3.0.1"),
            ],
            &[(H1, "source")],
            &[],
        ))
        .unwrap();
        let c = compare(&theirs, &yours);
        assert_eq!(c.reason, Reason::Nixpkgs);
        let rustc = c.inputs.iter().find(|i| i.name == "rustc").unwrap();
        assert_eq!(
            (rustc.theirs.as_slice(), rustc.yours.as_slice()),
            (&["1.80.0".to_owned()][..], &["1.81.0".to_owned()][..])
        );
        assert!(c.inputs.iter().all(|i| i.name != "source"));
    }

    #[test]
    fn another_commit_is_recognised() {
        let inputs = [(H1, "stdenv-linux"), (H1, "rustc-1.80.0")];
        let theirs = Derivation::parse(&drv(&inputs, &[(H1, "source")], &[])).unwrap();
        let yours = Derivation::parse(&drv(&inputs, &[(H2, "source")], &[])).unwrap();
        let c = compare(&theirs, &yours);
        assert_eq!(c.reason, Reason::Source);
        assert_eq!(c.inputs.len(), 1);
    }

    #[test]
    fn a_setting_that_differs_is_named_and_store_hashes_are_not() {
        let inputs = [(H1, "stdenv-linux")];
        let theirs = Derivation::parse(&drv(
            &inputs,
            &[],
            &[
                ("flags", "--release"),
                ("dep", &format!("/nix/store/{H1}-openssl-3/lib")),
            ],
        ))
        .unwrap();
        let yours = Derivation::parse(&drv(
            &inputs,
            &[],
            &[
                ("flags", "--debug"),
                ("dep", &format!("/nix/store/{H2}-openssl-3/lib")),
            ],
        ))
        .unwrap();
        let c = compare(&theirs, &yours);
        assert_eq!(c.reason, Reason::Settings);
        assert_eq!(c.settings.len(), 1);
        assert_eq!(c.settings[0].key, "flags");
        assert_eq!(compare(&theirs, &theirs).reason, Reason::Nothing);
    }
}
