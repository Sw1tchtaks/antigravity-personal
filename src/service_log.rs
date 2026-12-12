//! The service's log as the window's journal shows it.
//!
//! The journal used to hold only what the window itself had done, so it was
//! empty for anyone who had not just pressed something - while the service,
//! another process, wrote what the user was looking for into `forwarder.log`
//! (field report 2026-12-12). This follows that file.

use crate::ops::Level;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::time::Duration;

const EVERY: Duration = Duration::from_secs(1);
/// How much of what was written before the window opened is shown.
const BACKLOG: usize = 300;

struct Tail {
    path: PathBuf,
    offset: u64,
    last: String,
    opened: bool,
}

impl Tail {
    fn new(path: PathBuf) -> Self {
        Self { path, offset: 0, last: String::new(), opened: false }
    }

    /// The complete lines added since the last call; the first call gives the
    /// end of what is already there.
    fn poll(&mut self) -> Vec<String> {
        let Ok(mut f) = std::fs::File::open(&self.path) else {
            return Vec::new();
        };
        let len = f.metadata().map_or(0, |m| m.len());
        if len == self.offset {
            return Vec::new();
        }
        // Shorter: the service dropped the older half. Carry on after the last
        // line already shown.
        let trimmed = len < self.offset;
        let from = if trimmed { 0 } else { self.offset };
        let mut bytes = Vec::new();
        if f.seek(SeekFrom::Start(from)).is_err() || f.read_to_end(&mut bytes).is_err() {
            return Vec::new();
        }
        let Some(end) = bytes.iter().rposition(|b| *b == b'\n') else {
            return Vec::new();
        };
        self.offset = from + end as u64 + 1;
        let text = String::from_utf8_lossy(&bytes[..end]);
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        if trimmed {
            if let Some(at) = lines.iter().rposition(|l| *l == self.last) {
                lines.drain(..=at);
            }
        }
        if !self.opened {
            self.opened = true;
            let skip = lines.len().saturating_sub(BACKLOG);
            lines.drain(..skip);
        }
        if let Some(l) = lines.last() {
            self.last = l.clone();
        }
        lines
    }
}

/// `20:15:01 proxy        text` as a journal line: the source column goes, the
/// colour says whether it is good news.
fn present(raw: &str) -> (Level, String) {
    let (at, rest) = raw.split_once(' ').unwrap_or(("", raw));
    let rest = rest.strip_prefix("proxy ").unwrap_or(rest).trim();
    (level_of(rest), format!("{at} {rest}").trim().to_string())
}

fn level_of(line: &str) -> Level {
    let has = |words: &[&str]| words.iter().any(|w| line.contains(w));
    if has(&[
        "ошибка в Antigravity",
        "region-400 x",
        "fatal",
        "не дождался",
        "ни один маршрут",
        "маршрут не появился",
    ]) {
        Level::Err
    } else if has(&[
        "ни байта",
        "закрыто без ответа",
        "оборвалось",
        "не подключиться",
        "не отвечает",
        "не ответил",
        "не удалось",
        "не используется",
        "ни одного маршрута",
        "отложен",
        "обрыв",
        "не заняты",
        "VPN отключён",
    ]) {
        Level::Warn
    } else if has(&["модель ответила", "можно использовать", "снова в работе"]) {
        Level::Ok
    } else {
        Level::Info
    }
}

/// Follows the service's log on a thread of its own until the window is gone.
pub fn spawn(tx: Sender<Vec<(Level, String)>>, wake: Box<dyn Fn() + Send>) {
    std::thread::spawn(move || {
        let mut tail = Tail::new(crate::dns_forwarder::log_path());
        loop {
            let lines: Vec<_> = tail.poll().iter().map(|l| present(l)).collect();
            if !lines.is_empty() {
                if tx.send(lines).is_err() {
                    return;
                }
                wake();
            }
            std::thread::sleep(EVERY);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_is_followed_through_growth_and_trimming() {
        let path = std::env::temp_dir().join(format!("ag-tail-{}.log", std::process::id()));
        std::fs::write(&path, "1 a\n2 b\n3 c\nhalf").unwrap();
        let mut t = Tail::new(path.clone());
        assert_eq!(t.poll(), ["1 a", "2 b", "3 c"]);
        assert!(t.poll().is_empty());
        std::fs::write(&path, "1 a\n2 b\n3 c\nhalf done\n").unwrap();
        assert_eq!(t.poll(), ["half done"]);
        // The older half went and one line was added.
        std::fs::write(&path, "half done\n5 e\n").unwrap();
        assert_eq!(t.poll(), ["5 e"]);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn a_service_line_loses_its_column_and_gets_a_level() {
        let (l, s) = present("20:15:01 proxy        через ваш VPN h: соединение принято, но за 4 с ни байта в ответ");
        assert_eq!(l, Level::Warn);
        assert!(s.starts_with("20:15:01 через ваш VPN"), "{s}");
        assert_eq!(present("20:15:01 ошибка в Antigravity: x").0, Level::Err);
        assert_eq!(present("20:15:01 proxy        модель ответила (x1)").0, Level::Ok);
    }
}
