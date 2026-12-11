//! Machines that are not members but were noticed: ones that tried to
//! connect and proved who they are, and ones that announced themselves on
//! the local network. Kept so the user can copy a newcomer's key instead of
//! having it sent over. Being listed here gives a machine nothing.

use std::{
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

/// How many are remembered. The least recently seen goes first.
const KEPT: usize = 32;
/// How many strangers' hellos are looked at per minute at most.
const HEARD_PER_MINUTE: u32 = 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unknown {
    /// Its `cpx1…` identity, ready to be pasted into the configuration.
    pub identity: String,
    /// What it calls itself. Its own choice; nothing vouches for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The compadrix version it runs, if it said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// It tried to connect and its signature was verified, so it holds the
    /// keys of that identity. Otherwise it only announced the identity on
    /// the local network.
    pub checked: bool,
    /// `direct`, `relay` or `lan`.
    pub path: String,
    /// The address it was seen from, or the lighthouse it came through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    /// Unix seconds.
    pub first_seen: u64,
    pub last_seen: u64,
    /// How many times it knocked.
    pub times: u32,
}

#[derive(Debug, Default)]
pub(crate) struct UnknownList {
    seen: Mutex<Vec<Unknown>>,
    heard: Mutex<Option<(Instant, u32)>>,
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl UnknownList {
    /// Whether one more stranger's hello may be looked at right now.
    pub(crate) fn may_hear(&self) -> bool {
        let Ok(mut heard) = self.heard.lock() else {
            return false;
        };
        match heard.as_mut() {
            Some((since, count)) if since.elapsed() < Duration::from_secs(60) => {
                *count += 1;
                *count <= HEARD_PER_MINUTE
            }
            _ => {
                *heard = Some((Instant::now(), 1));
                true
            }
        }
    }

    /// Remember a sighting. Returns whether this tells something new: a
    /// machine not seen before, or one now checked that was not.
    pub(crate) fn note(&self, new: Unknown) -> bool {
        let Ok(mut seen) = self.seen.lock() else {
            return false;
        };
        if let Some(old) = seen.iter_mut().find(|u| u.identity == new.identity) {
            let news = new.checked && !old.checked;
            // A checked sighting is never replaced by a mere announcement.
            if new.checked || !old.checked {
                old.path = new.path;
                old.addr = new.addr;
            }
            if new.checked {
                old.times = old.times.saturating_add(1);
            }
            old.checked |= new.checked;
            old.name = new.name.or(old.name.take());
            old.version = new.version.or(old.version.take());
            old.last_seen = new.last_seen;
            return news;
        }
        if seen.len() >= KEPT
            && let Some(oldest) = (0..seen.len()).min_by_key(|&i| seen[i].last_seen)
        {
            seen.swap_remove(oldest);
        }
        seen.push(new);
        true
    }

    pub(crate) fn list(&self) -> Vec<Unknown> {
        let mut list = self.seen.lock().map(|s| s.clone()).unwrap_or_default();
        list.sort_by_key(|u| std::cmp::Reverse(u.last_seen));
        list
    }

    pub(crate) fn restore(&self, list: Vec<Unknown>) {
        if let Ok(mut seen) = self.seen.lock() {
            *seen = list.into_iter().take(KEPT).collect();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sighting(identity: &str, checked: bool, at: u64) -> Unknown {
        Unknown {
            identity: identity.to_owned(),
            name: None,
            version: None,
            checked,
            path: if checked { "direct" } else { "lan" }.to_owned(),
            addr: None,
            first_seen: at,
            last_seen: at,
            times: u32::from(checked),
        }
    }

    #[test]
    fn a_knock_outranks_an_announcement_and_the_list_is_bounded() {
        let list = UnknownList::default();
        assert!(list.note(sighting("a", false, 1)));
        assert!(!list.note(sighting("a", false, 2)), "nothing new");
        assert!(list.note(sighting("a", true, 3)), "now checked");
        assert!(!list.note(sighting("a", false, 4)));
        let a = &list.list()[0];
        assert!(a.checked && a.path == "direct" && a.times == 1 && a.last_seen == 4);

        for i in 0..KEPT as u64 + 5 {
            list.note(sighting(&format!("m{i}"), true, 10 + i));
        }
        let kept = list.list();
        assert_eq!(kept.len(), KEPT);
        assert!(kept.iter().all(|u| u.identity != "a"), "the oldest went");
    }

    #[test]
    fn only_so_many_strangers_are_heard_per_minute() {
        let list = UnknownList::default();
        assert!((0..HEARD_PER_MINUTE).all(|_| list.may_hear()));
        assert!(!list.may_hear());
    }
}
