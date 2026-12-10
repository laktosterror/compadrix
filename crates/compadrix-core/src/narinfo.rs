//! narinfo rendering and Nix's signature fingerprint.

use std::fmt::Write as _;

use crate::{manifest::ManifestEntry, nix32, store_path::STORE_DIR};

/// `/nix-cache-info` body. Priority 50 sorts *after* cache.nixos.org (40): Nix
/// only asks compadrix for paths upstream does not have, so a publisher can
/// never shadow an upstream path.
pub const CACHE_INFO: &str = "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 50\n";

/// `sha256:<nix32>` as used in narinfo and fingerprints.
#[must_use]
pub fn nar_hash_string(hash: &[u8; 32]) -> String {
    format!("sha256:{}", nix32::encode(hash))
}

/// The bytes Nix signs for a path:
/// `1;<path>;sha256:<nix32>;<size>;<comma separated sorted full reference paths>`.
#[must_use]
pub fn fingerprint(entry: &ManifestEntry) -> String {
    let mut refs: Vec<String> = entry.references.iter().map(ToString::to_string).collect();
    refs.sort_unstable();
    refs.dedup();
    format!(
        "1;{};{};{};{}",
        entry.path,
        nar_hash_string(&entry.nar_hash),
        entry.nar_size,
        refs.join(",")
    )
}

/// Render an uncompressed narinfo. `sig` is a full `name:base64` signature
/// over [`fingerprint`].
#[must_use]
pub fn render(entry: &ManifestEntry, sig: &str) -> String {
    let mut out = String::new();
    let refs: Vec<String> = entry.references.iter().map(|r| r.basename()).collect();
    let _ = writeln!(out, "StorePath: {}", entry.path);
    let _ = writeln!(out, "URL: nar/{}.nar", entry.path.hash());
    let _ = writeln!(out, "Compression: none");
    let _ = writeln!(out, "NarHash: {}", nar_hash_string(&entry.nar_hash));
    let _ = writeln!(out, "NarSize: {}", entry.nar_size);
    let _ = writeln!(out, "References: {}", refs.join(" "));
    if let Some(deriver) = &entry.deriver {
        let base = deriver
            .strip_prefix(STORE_DIR)
            .map_or(deriver.as_str(), |d| d.trim_start_matches('/'));
        let _ = writeln!(out, "Deriver: {base}");
    }
    let _ = writeln!(out, "Sig: {sig}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> ManifestEntry {
        ManifestEntry {
            path: "/nix/store/r3hvhzl5fxhrgn0rfy5g7rda17702pj4-glibc-2.44-57"
                .parse()
                .unwrap(),
            nar_hash: [0u8; 32],
            nar_size: 42,
            references: vec![
                "/nix/store/rwq5g353fxhrgn0rfy5g7rda17702pj4-libidn2-2.3.8"
                    .parse()
                    .unwrap(),
                "/nix/store/80v5n8kdfxhrgn0rfy5g7rda17702pj4-libgcc"
                    .parse()
                    .unwrap(),
            ],
            deriver: Some("/nix/store/chx9ymlffxhrgn0rfy5g7rda17702pj4-glibc.drv".into()),
            latest: true,
        }
    }

    #[test]
    fn fingerprint_sorts_refs() {
        let fp = fingerprint(&entry());
        assert_eq!(
            fp,
            format!(
                "1;/nix/store/r3hvhzl5fxhrgn0rfy5g7rda17702pj4-glibc-2.44-57;sha256:{};42;\
                 /nix/store/80v5n8kdfxhrgn0rfy5g7rda17702pj4-libgcc,\
                 /nix/store/rwq5g353fxhrgn0rfy5g7rda17702pj4-libidn2-2.3.8",
                "0".repeat(52)
            )
        );
    }

    #[test]
    fn render_fields() {
        let text = render(&entry(), "k-1:AAAA");
        assert!(text.contains("URL: nar/r3hvhzl5fxhrgn0rfy5g7rda17702pj4.nar\n"));
        assert!(text.contains("Compression: none\n"));
        assert!(text.contains("Deriver: chx9ymlffxhrgn0rfy5g7rda17702pj4-glibc.drv\n"));
        assert!(text.ends_with("Sig: k-1:AAAA\n"));
    }
}
