//! The last few things that happened, for `compadrix status --live`.
//!
//! The logging setup records every informational compadrix log line here;
//! the status answer includes them so a live view can show cause and
//! effect without the journal.

use std::{
    collections::VecDeque,
    sync::{Mutex, OnceLock},
    time::Instant,
};

/// How many events are kept.
const KEEP: usize = 30;

#[derive(Debug, Clone)]
struct Event {
    at: Instant,
    level: &'static str,
    text: String,
}

fn buffer() -> &'static Mutex<VecDeque<Event>> {
    static RECENT: OnceLock<Mutex<VecDeque<Event>>> = OnceLock::new();
    RECENT.get_or_init(|| Mutex::new(VecDeque::with_capacity(KEEP)))
}

/// Remember an event. `level` is `info`, `warn` or `error`.
pub fn record(level: &'static str, text: String) {
    if let Ok(mut recent) = buffer().lock() {
        if recent.len() == KEEP {
            recent.pop_front();
        }
        recent.push_back(Event {
            at: Instant::now(),
            level,
            text,
        });
    }
}

/// One remembered event, as the status answer reports it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Recent {
    pub secs_ago: u64,
    pub level: &'static str,
    pub text: String,
}

/// The remembered events, newest first.
#[must_use]
pub fn recent() -> Vec<Recent> {
    buffer().lock().map_or_else(
        |_| Vec::new(),
        |recent| {
            recent
                .iter()
                .rev()
                .map(|e| Recent {
                    secs_ago: e.at.elapsed().as_secs(),
                    level: e.level,
                    text: e.text.clone(),
                })
                .collect()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_newest_first_and_forgets_the_oldest() {
        for i in 0..KEEP + 5 {
            record("info", format!("event {i}"));
        }
        let recent = recent();
        assert!(recent.len() <= KEEP);
        assert_eq!(recent[0].text, format!("event {}", KEEP + 4));
        assert!(!recent.iter().any(|e| e.text == "event 0"));
    }
}
