//! Power awareness: a member stays up and shares while on mains power, and
//! goes away when idle on battery.

use std::path::Path;

use serde::Deserialize;

/// When a member fetches a copy of builds that others announce, so it can
/// serve them after the builder has gone away.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Replicate {
    /// Never copy unasked; fetch only what the local Nix needs.
    #[default]
    Off,
    /// Copy while on mains power.
    OnAc,
    /// Always copy.
    Always,
}

impl Replicate {
    /// Whether to copy an announced build right now.
    #[must_use]
    pub fn wanted(self, power_supplies: &Path) -> bool {
        match self {
            Self::Off => false,
            Self::Always => true,
            Self::OnAc => !on_battery(power_supplies),
        }
    }
}

/// When the daemon keeps running although nothing is happening.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StayAwake {
    /// Stay up on mains power; exit when idle on battery.
    #[default]
    OnAc,
    /// Never exit when idle.
    Always,
    /// Always exit when idle (share only while fetching).
    Never,
}

impl StayAwake {
    /// The configuration spelling (`on-ac`, `always`, `never`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OnAc => "on-ac",
            Self::Always => "always",
            Self::Never => "never",
        }
    }

    /// Whether an idle daemon may exit right now.
    #[must_use]
    pub fn may_exit(self, power_supplies: &Path) -> bool {
        match self {
            Self::Always => false,
            Self::Never => true,
            Self::OnAc => on_battery(power_supplies),
        }
    }
}

/// Whether the machine runs on battery, judging by `/sys/class/power_supply`.
///
/// True only when a battery is discharging and no mains/USB supply is online;
/// desktops and anything unreadable count as mains-powered.
#[must_use]
pub fn on_battery(sysfs: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(sysfs) else {
        return false;
    };
    let read = |dir: &Path, file: &str| {
        std::fs::read_to_string(dir.join(file))
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    };
    let (mut discharging, mut mains_online) = (false, false);
    for entry in entries.flatten() {
        let dir = entry.path();
        match read(&dir, "type").as_str() {
            "Battery" => {
                // Peripheral batteries (mice, headsets) have a device scope.
                let system = read(&dir, "scope") != "Device";
                discharging |= system && read(&dir, "status") == "Discharging";
            }
            "Mains" | "USB" | "USB_C" | "USB_PD" | "Wireless" => {
                mains_online |= read(&dir, "online") == "1";
            }
            _ => {}
        }
    }
    discharging && !mains_online
}

#[cfg(test)]
mod tests {
    use super::*;

    fn supply(root: &Path, name: &str, files: &[(&str, &str)]) {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        for (file, content) in files {
            std::fs::write(dir.join(file), format!("{content}\n")).unwrap();
        }
    }

    #[test]
    fn battery_detection_and_policy() {
        let root = std::env::temp_dir().join(format!("cpx-power-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        // No power supplies at all (desktop, VM): mains.
        assert!(!on_battery(&root));
        assert!(!StayAwake::OnAc.may_exit(&root));

        supply(
            &root,
            "BAT0",
            &[("type", "Battery"), ("status", "Discharging")],
        );
        supply(&root, "AC", &[("type", "Mains"), ("online", "0")]);
        assert!(on_battery(&root));
        assert!(StayAwake::OnAc.may_exit(&root));
        assert!(!StayAwake::Always.may_exit(&root));

        // Plugged in.
        supply(&root, "AC", &[("type", "Mains"), ("online", "1")]);
        assert!(!on_battery(&root));
        assert!(!StayAwake::OnAc.may_exit(&root));
        assert!(StayAwake::Never.may_exit(&root));

        // A wireless mouse running down does not make a desktop a laptop.
        std::fs::remove_dir_all(&root).unwrap();
        supply(
            &root,
            "hidpp",
            &[
                ("type", "Battery"),
                ("status", "Discharging"),
                ("scope", "Device"),
            ],
        );
        assert!(!on_battery(&root));

        std::fs::remove_dir_all(&root).unwrap();
    }
}
