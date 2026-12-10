//! Store access through the `nix` command line tools.

use std::{
    collections::HashMap,
    path::Path,
    pin::Pin,
    process::Stdio,
    task::{Context, Poll},
};

use compadrix_core::StorePath;
use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, ReadBuf},
    process::{Child, ChildStdout, Command},
};

use crate::{NarReader, PathInfo, Store, StoreError};

/// Shells out to `nix path-info` and `nix-store`.
#[derive(Debug, Clone, Default)]
pub struct NixCli;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawInfo {
    nar_hash: String,
    nar_size: u64,
    #[serde(default)]
    references: Vec<String>,
    #[serde(default)]
    deriver: Option<String>,
    #[serde(default)]
    signatures: Vec<String>,
}

/// Parse `sha256-<base64>` (SRI), `sha256:<nix32>` or `sha256:<hex>`.
fn parse_sha256(s: &str) -> Option<[u8; 32]> {
    if let Some(b64) = s.strip_prefix("sha256-") {
        return BASE64.decode(b64.as_bytes()).ok()?.try_into().ok();
    }
    let rest = s.strip_prefix("sha256:")?;
    match rest.len() {
        52 => compadrix_core::nix32::decode::<32>(rest),
        64 => HEXLOWER_PERMISSIVE
            .decode(rest.as_bytes())
            .ok()?
            .try_into()
            .ok(),
        _ => None,
    }
}

/// Parse the output of `nix path-info --json --json-format 1`.
pub(crate) fn parse_path_info(json: &[u8]) -> Result<Vec<PathInfo>, StoreError> {
    let raw: HashMap<String, Option<RawInfo>> =
        serde_json::from_slice(json).map_err(|e| StoreError::Parse(e.to_string()))?;
    let bad = |what: &str, v: &str| StoreError::Parse(format!("bad {what}: {v}"));
    let mut out = Vec::with_capacity(raw.len());
    for (path, info) in raw {
        let path: StorePath = path.parse().map_err(|_| bad("store path", &path))?;
        let Some(info) = info else {
            return Err(StoreError::NotFound(path));
        };
        let references = info
            .references
            .iter()
            .map(|r| r.parse().map_err(|_| bad("reference", r)))
            .collect::<Result<Vec<StorePath>, _>>()?;
        out.push(PathInfo {
            path,
            nar_hash: parse_sha256(&info.nar_hash).ok_or_else(|| bad("narHash", &info.nar_hash))?,
            nar_size: info.nar_size,
            references,
            deriver: info.deriver,
            signatures: info.signatures,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// Child stdout that kills the process when dropped.
struct ChildReader {
    stdout: ChildStdout,
    _child: Child,
}

impl AsyncRead for ChildReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl Store for NixCli {
    async fn closure(&self, path: &StorePath) -> Result<Vec<PathInfo>, StoreError> {
        const CMD: &str = "nix path-info";
        let out = Command::new("nix")
            .args(["--extra-experimental-features", "nix-command", "path-info"])
            .args(["--json", "--json-format", "1", "--recursive", "--"])
            .arg(path.to_string())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| StoreError::Spawn(CMD, e))?;
        if !out.status.success() {
            return Err(StoreError::Command {
                command: CMD,
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            });
        }
        parse_path_info(&out.stdout)
    }

    async fn dump(&self, path: &StorePath) -> Result<NarReader, StoreError> {
        const CMD: &str = "nix-store --dump";
        let mut child = Command::new("nix-store")
            .arg("--dump")
            .arg(path.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| StoreError::Spawn(CMD, e))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| StoreError::Parse("nix-store produced no stdout".into()))?;
        Ok(Box::pin(ChildReader {
            stdout,
            _child: child,
        }))
    }

    async fn add_root(&self, path: &StorePath, roots_dir: &Path) -> Result<(), StoreError> {
        const CMD: &str = "nix-store --add-root";
        tokio::fs::create_dir_all(roots_dir).await?;
        let out = Command::new("nix-store")
            .arg("--realise")
            .arg(path.to_string())
            .arg("--add-root")
            .arg(roots_dir.join(path.basename()))
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| StoreError::Spawn(CMD, e))?;
        if !out.status.success() {
            return Err(StoreError::Command {
                command: CMD,
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            });
        }
        Ok(())
    }

    async fn remove_root(&self, path: &StorePath, roots_dir: &Path) -> Result<(), StoreError> {
        match tokio::fs::remove_file(roots_dir.join(path.basename())).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    async fn replicate(&self, path: &StorePath, roots_dir: &Path) -> Result<(), StoreError> {
        // Realising a path Nix does not have makes it substitute it, and the
        // local compadrix cache is one of its substituters.
        self.add_root(path, roots_dir).await
    }

    async fn valid_paths(&self, paths: &[StorePath]) -> Result<Vec<StorePath>, StoreError> {
        // A directory can exist before Nix has finished and registered it,
        // so existence only narrows the candidates.
        let candidates: Vec<&StorePath> = paths
            .iter()
            .filter(|p| Path::new(&p.to_string()).exists())
            .collect();
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let check = |subset: Vec<String>| async move {
            Command::new("nix-store")
                .arg("--check-validity")
                .args(subset)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .status()
                .await
                .map(|s| s.success())
                .map_err(|e| StoreError::Spawn("nix-store --check-validity", e))
        };
        // One call when everything is valid (the common case)…
        if check(candidates.iter().map(ToString::to_string).collect()).await? {
            return Ok(candidates.into_iter().cloned().collect());
        }
        // …otherwise find out which ones are.
        let mut valid = Vec::new();
        for path in candidates {
            if check(vec![path.to_string()]).await? {
                valid.push(path.clone());
            }
        }
        Ok(valid)
    }

    async fn available_in(&self, cache_url: &str, path: &StorePath) -> Result<bool, StoreError> {
        const CMD: &str = "nix path-info --store";
        // Exits non-zero when the cache does not have the path. Nix caches
        // both answers on disk, so repeated checks are cheap.
        let run = Command::new("nix")
            .args(["--extra-experimental-features", "nix-command", "path-info"])
            .args(["--store", cache_url, "--"])
            .arg(path.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status();
        match tokio::time::timeout(std::time::Duration::from_secs(20), run).await {
            Ok(Ok(status)) => Ok(status.success()),
            Ok(Err(e)) => Err(StoreError::Spawn(CMD, e)),
            Err(_) => Err(StoreError::Command {
                command: CMD,
                stderr: "timed out".into(),
            }),
        }
    }

    async fn used_elsewhere(&self, path: &StorePath, own_roots: &Path) -> Result<bool, StoreError> {
        const CMD: &str = "nix-store --query --roots";
        let output = Command::new("nix-store")
            .args(["--query", "--roots"])
            .arg(path.to_string())
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| StoreError::Spawn(CMD, e))?;
        if !output.status.success() {
            return Err(StoreError::Command {
                command: CMD,
                stderr: "could not list the roots".into(),
            });
        }
        Ok(lasting_root_outside(
            &String::from_utf8_lossy(&output.stdout),
            own_roots,
        ))
    }
}

/// Whether the output of `nix-store --query --roots` (lines of
/// `root -> path`) names a lasting root outside `own`. Roots that only
/// exist while a process runs do not count. A root this user may not see
/// is shown as `{censored}`; it exists, so it counts.
fn lasting_root_outside(listing: &str, own: &Path) -> bool {
    listing
        .lines()
        .filter_map(|line| line.split(" -> ").next())
        .any(|root| {
            let passing = root.starts_with("/proc/")
                || root.starts_with("{temp:")
                || root.starts_with("{lsof}")
                || root.starts_with("{memory:");
            !passing && !Path::new(root).starts_with(own)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_lasting_roots_from_our_own_and_passing_ones() {
        let own = Path::new("/var/lib/compadrix/replicas");
        let ours =
            "/var/lib/compadrix/replicas/cpx1abc/xyz-myapp-1.2 -> /nix/store/xyz-myapp-1.2\n";
        let passing =
            "/proc/123/fd/4 -> /nix/store/xyz-myapp-1.2\n{temp:99} -> /nix/store/xyz-myapp-1.2\n";
        assert!(!lasting_root_outside(ours, own));
        assert!(!lasting_root_outside(&format!("{ours}{passing}"), own));
        let system = "/nix/var/nix/profiles/system-42-link -> /nix/store/xyz-myapp-1.2\n";
        assert!(lasting_root_outside(&format!("{ours}{system}"), own));
        assert!(lasting_root_outside(
            "{censored} -> /nix/store/xyz-myapp-1.2\n",
            own
        ));
        assert!(!lasting_root_outside("", own));
    }

    #[test]
    fn parses_format_1() {
        let json =
            br#"{"/nix/store/1cvjfxhrgn0rfy5g7rda17702pj4r3hv-tree-sitter-bash-0.25.1":{"ca":null,
          "deriver":"/nix/store/1j3cfxhrgn0rfy5g7rda17702pj4r3hv-x.drv",
          "narHash":"sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=","narSize":1386440,
          "references":["/nix/store/1cvjfxhrgn0rfy5g7rda17702pj4r3hv-tree-sitter-bash-0.25.1"],
          "registrationTime":1795902026,"signatures":["cache.nixos.org-1:AAAA"],
          "storeDir":"/nix/store","ultimate":false,"version":1}}"#;
        let infos = parse_path_info(json).unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].nar_size, 1_386_440);
        assert_eq!(infos[0].nar_hash[0], 0xe3);
        assert!(infos[0].signed_by("cache.nixos.org-1"));
        assert!(!infos[0].signed_by("cache.nixos.org"));
    }

    #[test]
    fn invalid_path_is_not_found() {
        let json = br#"{"/nix/store/1cvjfxhrgn0rfy5g7rda17702pj4r3hv-x":null}"#;
        assert!(matches!(
            parse_path_info(json),
            Err(StoreError::NotFound(_))
        ));
    }

    /// Exercises the real `nix` CLI when one is available.
    #[tokio::test]
    async fn real_store_closure_and_dump() {
        use tokio::io::AsyncReadExt as _;
        let Ok(nix) = std::process::Command::new("sh")
            .args(["-c", "readlink -f \"$(command -v nix)\""])
            .output()
        else {
            return;
        };
        let bin = String::from_utf8_lossy(&nix.stdout);
        // /nix/store/<base>/bin/nix -> /nix/store/<base>
        let Some(path) = bin
            .trim()
            .strip_suffix("/bin/nix")
            .and_then(|p| p.parse::<StorePath>().ok())
        else {
            eprintln!("skipping: nix is not in the store");
            return;
        };
        let infos = NixCli.closure(&path).await.unwrap();
        assert!(infos.iter().any(|i| i.path == path));
        let me = infos.iter().find(|i| i.path == path).unwrap();
        let mut head = [0u8; 24];
        NixCli
            .dump(&me.path)
            .await
            .unwrap()
            .read_exact(&mut head)
            .await
            .unwrap();
        assert_eq!(&head[8..21], b"nix-archive-1");
    }
}
