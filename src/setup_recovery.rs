//! Brings Antigravity back from the "Welcome to Antigravity!" screen after the
//! network came back, without a new sign-in.
//!
//! Field report 2026-12-03: Wi-Fi dropped, the language server restarted while
//! no route was up, its account-setup call (`loadCodeAssist`) got 502 from us,
//! and the app showed the sign-in screen. The token was intact the whole time.
//! Measured the same day on 2.37.0: once the route is back the screen stays as
//! it is - the server's own background refresh succeeds, the window does not
//! move - while one restart of the language server brings the normal window
//! back with the same account and no sign-in.
//!
//! So the service watches the macOS app log (`~/Library/Logs/<app>/
//! language_server.log`, rewritten on every server start): a transport failure
//! of the setup call with no model answer after it means the window is stuck.
//! When a route is usable again, the server of that app is restarted once; the
//! app starts it again within two seconds. At most once per `RESTART_EVERY` per
//! app, so a route that keeps failing never turns into a restart loop (the app
//! gives up on a server restarted three times in quick succession, G92).

// Only the macOS service calls in; elsewhere the log reading stays for its tests.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::path::Path;
#[cfg(target_os = "macos")]
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant},
};

/// The log line the client writes when the setup call did not get through:
/// `error_parsing.go:87] Error: Post "https://…/v1internal:loadCodeAssist": Bad Gateway`.
/// A refusal from Google itself is a status, not a failed `Post "…"`, and a
/// restart would not change it.
const SETUP_ERROR: &[u8] = b"error_parsing.go";
const SETUP_CALL: &[u8] = b"v1internal:loadcodeassist";
const TRANSPORT: &[u8] = b"post \"https://";

/// A stuck window writes little. A log past this size belongs to a server that
/// has been at work, not to one waiting on the sign-in screen.
const MAX_STUCK_LOG: u64 = 1024 * 1024;

/// Whether the log of one language-server run shows the setup call failing on
/// the network, with no model answer after the last such failure.
pub fn stuck_on_setup(log: &[u8]) -> bool {
    let mut stuck = false;
    for line in log.split(|&b| b == b'\n') {
        if is_setup_failure(line) {
            stuck = true;
        } else if stuck && crate::ls_log::is_answer(line) {
            stuck = false;
        }
    }
    stuck
}

fn is_setup_failure(line: &[u8]) -> bool {
    contains_ci(line, SETUP_ERROR) && contains_ci(line, SETUP_CALL) && contains_ci(line, TRANSPORT)
}

fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

/// The app a macOS desktop log belongs to: `~/Library/Logs/<app>/language_server.log`
/// is written by `<app>.app`. `None` for any other log.
pub fn app_of(log: &Path) -> Option<String> {
    if log.file_name()?.to_str()? != "language_server.log" {
        return None;
    }
    let dir = log.parent()?;
    if dir.parent()?.file_name()?.to_str()? != "Logs" {
        return None;
    }
    let app = dir.file_name()?.to_str()?;
    app.to_ascii_lowercase().starts_with("antigravity").then(|| app.to_string())
}

/// Whether a restart is due: the last one for this app is long enough ago.
#[cfg(target_os = "macos")]
fn due(last: Option<Instant>, now: Instant, every: Duration) -> bool {
    last.map_or(true, |at| now.saturating_duration_since(at) >= every)
}

#[cfg(target_os = "macos")]
const RESTART_EVERY: Duration = Duration::from_secs(10 * 60);

/// How often the logs are read for this; the watcher itself runs every 2 s.
#[cfg(target_os = "macos")]
const CHECK_EVERY: Duration = Duration::from_secs(10);

/// The gate host whose route decides whether a restart can help.
#[cfg(target_os = "macos")]
const GATE_HOST: &str = "daily-cloudcode-pa.googleapis.com";

/// One pass, called from the service's log watcher. macOS only: the Windows
/// app shows the same screen, but its logs and process layout differ and the
/// case was never measured there.
#[cfg(target_os = "macos")]
pub fn tick() {
    static LAST_CHECK: Mutex<Option<Instant>> = Mutex::new(None);
    static RESTARTED: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);
    let now = Instant::now();
    {
        let Ok(mut last) = LAST_CHECK.lock() else { return };
        if last.is_some_and(|at| now.saturating_duration_since(at) < CHECK_EVERY) {
            return;
        }
        *last = Some(now);
    }
    for log in crate::ls_log::candidate_logs() {
        let Some(app) = app_of(&log) else { continue };
        if !log_is_stuck(&log) {
            continue;
        }
        let last = RESTARTED.lock().ok().and_then(|g| g.as_ref().and_then(|m| m.get(&app).copied()));
        if !due(last, now, RESTART_EVERY) || !crate::proxy::route_ready(GATE_HOST) {
            continue;
        }
        if restart_server(&app) {
            if let Ok(mut g) = RESTARTED.lock() {
                g.get_or_insert_with(HashMap::new).insert(app.clone(), now);
            }
            crate::dns_forwarder::log_proxy(&format!(
                "{}: окно застряло на входе после обрыва сети (настройка аккаунта не прошла) — маршрут снова есть, language_server перезапущен, вход не нужен",
                app
            ));
        }
    }
}

#[cfg(target_os = "macos")]
fn log_is_stuck(log: &PathBuf) -> bool {
    match std::fs::metadata(log) {
        Ok(meta) if meta.len() <= MAX_STUCK_LOG => {}
        _ => return false,
    }
    std::fs::read(log).map(|bytes| stuck_on_setup(&bytes)).unwrap_or(false)
}

/// Ends the language server of `<app>.app`; the app starts a new one at once.
/// `false` when none was running (the app is closed: nothing to bring back).
#[cfg(target_os = "macos")]
fn restart_server(app: &str) -> bool {
    let pattern = format!("/{}.app/Contents/Resources/bin/language_server", app);
    std::process::Command::new("/usr/bin/pkill")
        .args(["-TERM", "-f", &pattern])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // Lines as Antigravity 2.37.0 wrote them on 2026-12-03 (trimmed prefix).
    const SET_PROJECT: &str = "I1203 22:40:12.334772      84 auth_provider.go:1476] [AuthProvider] SetProjectID called with projectID: \"\"";
    const FAILED: &str = "E1203 22:40:12.335764      84 error_parsing.go:87] Error: Post \"https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist\": Bad Gateway";
    const BACKGROUND_OK: &str = "I1203 22:40:32.777578     769 http_helpers.go:787] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist Trace: 0xd5ed9c2d26351fe3";
    const ANSWER: &str = "I1203 22:45:00.000000     900 http_helpers.go:787] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse ResponseID: abc";

    fn log(lines: &[&str]) -> Vec<u8> {
        lines.join("\n").into_bytes()
    }

    #[test]
    fn a_failed_setup_call_is_a_stuck_window() {
        assert!(stuck_on_setup(&log(&[SET_PROJECT, FAILED])));
    }

    #[test]
    fn the_background_refresh_succeeding_does_not_unstick_it() {
        // Measured: the server's own cache refresh got through after the route
        // came back and the window still showed the sign-in screen.
        assert!(stuck_on_setup(&log(&[SET_PROJECT, FAILED, BACKGROUND_OK])));
    }

    #[test]
    fn a_model_answer_after_the_failure_means_the_window_works() {
        assert!(!stuck_on_setup(&log(&[SET_PROJECT, FAILED, ANSWER])));
    }

    #[test]
    fn a_failure_after_an_answer_counts_again() {
        assert!(stuck_on_setup(&log(&[FAILED, ANSWER, FAILED])));
    }

    #[test]
    fn a_healthy_start_is_not_stuck() {
        assert!(!stuck_on_setup(&log(&[SET_PROJECT, BACKGROUND_OK])));
    }

    #[test]
    fn a_refusal_from_google_is_not_a_network_failure() {
        let refused = "E1203 22:40:12.335764      84 error_parsing.go:87] Error: loadCodeAssist: PERMISSION_DENIED (code 403)";
        assert!(!stuck_on_setup(&log(&[SET_PROJECT, refused])));
    }

    #[test]
    fn the_app_is_named_by_its_log_folder() {
        let p = PathBuf::from("/Users/u/Library/Logs/Antigravity/language_server.log");
        assert_eq!(app_of(&p).as_deref(), Some("Antigravity"));
        let ide = PathBuf::from("/Users/u/Library/Logs/Antigravity IDE/language_server.log");
        assert_eq!(app_of(&ide).as_deref(), Some("Antigravity IDE"));
    }

    #[test]
    fn other_logs_name_no_app() {
        for p in [
            "/Users/u/Library/Logs/Antigravity/main.log",
            "/Users/u/Library/Application Support/Antigravity/logs/language_server.log",
            "/Users/u/Library/Logs/Other/language_server.log",
            "/Users/u/.gemini/antigravity-cli/log/cli-1.log",
        ] {
            assert_eq!(app_of(&PathBuf::from(p)), None, "{p}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn restarts_are_spaced() {
        let now = Instant::now();
        let every = Duration::from_secs(600);
        assert!(due(None, now, every));
        assert!(!due(Some(now - Duration::from_secs(60)), now, every));
        assert!(due(Some(now - Duration::from_secs(601)), now, every));
    }
}
