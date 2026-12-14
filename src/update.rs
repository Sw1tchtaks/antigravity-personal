//! Updates from this project's own GitHub releases - never from upstream.
//!
//! The window asks GitHub's API for the latest release now and then, and when
//! it is newer than this build it offers it (owner, 2026-12-05: «если есть
//! новая версия … по крайней мере предлагать установить»). Nothing installs
//! without the click. The click downloads the one asset for this platform,
//! checks it against the SHA-256 GitHub publishes for it (`digest`) - an asset
//! without one is not installed - puts it in place of this copy and starts it
//! with [`AFTER_UPDATE_FLAG`], which brings the background service onto the new
//! build and removes what the old one left behind.
//!
//! The requests carry nothing about the user: a fixed User-Agent and the URL.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::ServerName;

/// Where releases come from: the numeric id of AntigravityPersonal. It survives
/// renames of the account or the repository, and nobody who later takes the old
/// name can answer for it.
const REPO_ID: u64 = 1474615605;

/// Passed to the new copy, followed by the path of the old one.
pub const AFTER_UPDATE_FLAG: &str = "--after-update";

/// How often a window left open asks again, and how soon after no answer.
const CHECK_EVERY: Duration = Duration::from_secs(60 * 60);
const RETRY_AFTER: Duration = Duration::from_secs(5 * 60);
/// The wait is counted by the clock on the wall in steps of this: a thread's
/// sleep stands still while the computer sleeps, so an hour could last a day.
const CHECK_TICK: Duration = Duration::from_secs(30);
/// The first check waits for the window and the service to settle.
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(5);
const CONNECT_BUDGET: Duration = Duration::from_secs(10);
const READ_BUDGET: Duration = Duration::from_secs(60);
const API_LIMIT: usize = 2 * 1024 * 1024;
const ASSET_LIMIT: usize = 128 * 1024 * 1024;
const USER_AGENT: &str = "AntigravityPersonal-updater";

pub fn current_version() -> &'static str {
    option_env!("AG_FULL_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

/// A release this platform can install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub asset: String,
    pub url: String,
    /// Lower-case hex SHA-256 of the asset, as GitHub published it.
    pub sha256: String,
}

/// What the window shows about updates.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Phase {
    /// Nothing newer, or not asked yet.
    #[default]
    Idle,
    Available(Release),
    Installing(Release),
    /// The new copy is started; this one is to close.
    Done,
    Failed(Release, String),
    /// Asked by hand; the answer is on its way.
    Checking,
    /// Asked by hand: this is the newest release.
    Latest,
    /// Asked by hand, and GitHub did not answer.
    CheckFailed(String),
}

impl Phase {
    /// Whether a check's answer may take this phase's place: never in the
    /// middle of an install or after one.
    fn replaceable(&self) -> bool {
        !matches!(self, Phase::Installing(_) | Phase::Done)
    }
}

pub const STABLE_DMG: &str = "AntigravityPersonal.dmg";

/// The asset of `version` built for this platform, by the release workflow's
/// names (`.github/workflows/release.yml`).
pub fn asset_name(_version: &str) -> Option<String> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some(STABLE_DMG.to_string())
    } else if cfg!(all(windows, target_arch = "x86_64")) {
        Some(STABLE_EXE.to_string())
    } else {
        None
    }
}

fn candidate_asset_names(version: &str) -> Vec<String> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        vec![
            STABLE_DMG.to_string(),
            format!("Antigravity-Personal-{version}-macos-arm64.dmg"),
            format!("Antigravity-Personal-{version}-macos-arm64.tar.gz"),
        ]
    } else if cfg!(all(windows, target_arch = "x86_64")) {
        vec![STABLE_EXE.to_string()]
    } else {
        Vec::new()
    }
}

/// Whether `candidate` is a later version than `current`: numeric parts
/// compared in order, a missing part counting as 0.
pub fn newer(current: &str, candidate: &str) -> bool {
    let parts = |v: &str| -> Vec<u64> {
        v.trim()
            .trim_start_matches('v')
            .split(['.', '_', '-'])
            .map_while(|p| p.parse::<u64>().ok())
            .collect()
    };
    let (a, b) = (parts(current), parts(candidate));
    if b.is_empty() {
        return false;
    }
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return y > x;
        }
    }
    false
}

/// The installable release in the API's answer for `releases/latest`.
pub fn parse_latest(json: &str) -> Option<Release> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    if v.get("draft").and_then(|d| d.as_bool()) == Some(true)
        || v.get("prerelease").and_then(|d| d.as_bool()) == Some(true)
    {
        return None;
    }
    let version = v.get("tag_name")?.as_str()?.trim_start_matches('v').to_string();
    let candidates = candidate_asset_names(&version);
    let assets = v.get("assets")?.as_array()?;
    let (wanted, asset) = candidates.into_iter().find_map(|name| {
        assets
            .iter()
            .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(name.as_str()))
            .map(|a| (name, a))
    })?;
    let url = asset.get("browser_download_url")?.as_str()?.to_string();
    let sha256 = asset
        .get("digest")?
        .as_str()?
        .strip_prefix("sha256:")?
        .to_ascii_lowercase();
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if !url.starts_with("https://github.com/") {
        return None;
    }
    Some(Release {
        version,
        asset: wanted,
        url,
        sha256,
    })
}

/// Asks GitHub for the latest release; `Some` when it is newer than this build
/// and has an asset for this platform.
pub fn check() -> Result<Option<Release>, String> {
    let body = get(
        &format!("https://api.github.com/repositories/{REPO_ID}/releases/latest"),
        "application/vnd.github+json",
        API_LIMIT,
    )?;
    let text = String::from_utf8_lossy(&body);
    Ok(parse_latest(&text).filter(|r| newer(current_version(), &r.version)))
}

// --- the window's side --------------------------------------------------------

/// The update state the window draws, filled by background threads.
#[derive(Clone)]
pub struct Updater {
    phase: Arc<Mutex<Phase>>,
}

impl Updater {
    /// Starts the periodic check. `repaint` wakes the window when it finds one.
    pub fn start(repaint: Box<dyn Fn() + Send>) -> Self {
        let phase = Arc::new(Mutex::new(Phase::Idle));
        let shared = phase.clone();
        let _ = std::thread::Builder::new()
            .name("update-check".into())
            .spawn(move || {
                std::thread::sleep(FIRST_CHECK_AFTER);
                loop {
                    let found = check();
                    let wait = if found.is_ok() { CHECK_EVERY } else { RETRY_AFTER };
                    if let Ok(Some(release)) = found {
                        if let Ok(mut p) = shared.lock() {
                            // Never interrupt an install, and never re-offer what
                            // already failed until a newer one appears.
                            let replace = match &*p {
                                Phase::Available(r) => r != &release,
                                Phase::Failed(r, _) => r.version != release.version,
                                other => other.replaceable(),
                            };
                            if replace {
                                *p = Phase::Available(release);
                                repaint();
                            }
                        }
                    }
                    let asked = std::time::SystemTime::now();
                    // `Err`: the clock was set back; ask rather than wait it out.
                    while asked.elapsed().is_ok_and(|waited| waited < wait) {
                        std::thread::sleep(CHECK_TICK);
                    }
                }
            });
        Self { phase }
    }

    pub fn phase(&self) -> Phase {
        self.phase.lock().map(|p| p.clone()).unwrap_or_default()
    }

    /// Checks right now, on a thread; the phase says what it found.
    pub fn check_now(&self, repaint: Box<dyn Fn() + Send>) {
        match self.phase.lock() {
            Ok(mut p) if p.replaceable() && !matches!(*p, Phase::Checking) => *p = Phase::Checking,
            _ => return,
        }
        let shared = self.phase.clone();
        let _ = std::thread::Builder::new()
            .name("update-check-now".into())
            .spawn(move || {
                let next = match check() {
                    Ok(Some(release)) => Phase::Available(release),
                    Ok(None) => Phase::Latest,
                    Err(e) => Phase::CheckFailed(e),
                };
                if let Ok(mut p) = shared.lock() {
                    if matches!(*p, Phase::Checking) {
                        *p = next;
                    }
                }
                repaint();
            });
    }

    /// Installs `release` on a thread of its own; the phase says how it went.
    pub fn install(&self, release: Release, repaint: Box<dyn Fn() + Send>) {
        if let Ok(mut p) = self.phase.lock() {
            *p = Phase::Installing(release.clone());
        }
        let shared = self.phase.clone();
        let _ = std::thread::Builder::new()
            .name("update-install".into())
            .spawn(move || {
                let next = match install(&release) {
                    Ok(()) => Phase::Done,
                    Err(e) => Phase::Failed(release, e),
                };
                if let Ok(mut p) = shared.lock() {
                    *p = next;
                }
                repaint();
            });
    }
}

// --- installing ---------------------------------------------------------------

/// Downloads, verifies and puts `release` in place of this copy, then starts it.
pub fn install(release: &Release) -> Result<(), String> {
    let bytes = get(&release.url, "application/octet-stream", ASSET_LIMIT)?;
    let got = sha256_hex(&bytes);
    if got != release.sha256 {
        return Err(format!(
            "контрольная сумма не совпала (ожидалась {}, получена {})",
            &release.sha256[..12],
            &got[..12]
        ));
    }
    install_bytes(release, &bytes)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

/// The `.app` this process runs from.
#[cfg(target_os = "macos")]
fn bundle_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.ancestors()
        .find(|p| p.extension().is_some_and(|e| e == "app"))
        .map(Path::to_path_buf)
}

#[cfg(target_os = "macos")]
fn install_bytes(release: &Release, bytes: &[u8]) -> Result<(), String> {
    use std::process::Command;
    let bundle = bundle_path().ok_or("приложение запущено не из .app — обновите вручную")?;
    let parent = bundle.parent().ok_or("нет папки приложения")?.to_path_buf();
    let name = bundle
        .file_name()
        .ok_or("нет имени приложения")?
        .to_string_lossy()
        .to_string();

    let work = std::env::temp_dir().join(format!("agp-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| format!("временная папка: {e}"))?;
    let result = (|| {
        let archive = work.join(&release.asset);
        std::fs::write(&archive, bytes).map_err(|e| format!("запись образа: {e}"))?;
        let fresh = extract_app(&archive, &work)?;
        // The new build has to say it is the version it was downloaded as.
        let exe = fresh.join("Contents/MacOS/ag_unlocker");
        let said = Command::new(&exe)
            .arg("--version")
            .output()
            .map_err(|e| format!("новая версия не запускается: {e}"))?;
        let said = String::from_utf8_lossy(&said.stdout);
        if !said.contains(&release.version) {
            return Err(format!("в архиве не та версия: {}", said.trim()));
        }

        let staged = parent.join(format!(".{name}.new"));
        let old = parent.join(format!(".{name}.old"));
        let _ = std::fs::remove_dir_all(&staged);
        let _ = std::fs::remove_dir_all(&old);
        let copied = Command::new("/usr/bin/ditto")
            .arg(&fresh)
            .arg(&staged)
            .status()
            .map_err(|e| format!("копирование: {e}"))?
            .success();
        if !copied {
            return Err(format!("не скопировать в {}", parent.display()));
        }
        crate::macos::strip_quarantine(&staged);
        std::fs::rename(&bundle, &old).map_err(|e| format!("старая версия не убирается: {e}"))?;
        if let Err(e) = std::fs::rename(&staged, &bundle) {
            let _ = std::fs::rename(&old, &bundle);
            return Err(format!("новая версия не встаёт на место: {e}"));
        }
        // Started by `open` once this process is gone, so the system sees one
        // instance of the app, not two.
        Command::new("/bin/sh")
            .arg("-c")
            .arg("sleep 1; /usr/bin/open -n \"$0\" --args \"$1\" \"$2\"")
            .arg(&bundle)
            .arg(AFTER_UPDATE_FLAG)
            .arg(&old)
            .spawn()
            .map_err(|e| format!("новая версия не запустилась: {e}"))?;
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

#[cfg(target_os = "macos")]
struct DetachGuard(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for DetachGuard {
    fn drop(&mut self) {
        let _ = std::process::Command::new("/usr/bin/hdiutil")
            .args(["detach", "-force"])
            .arg(&self.0)
            .output();
    }
}

#[cfg(target_os = "macos")]
fn extract_app(archive: &Path, work: &Path) -> Result<PathBuf, String> {
    use std::process::Command;
    let is_dmg = archive
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("dmg"));
    if is_dmg {
        let mount = work.join("mount");
        let unpack = work.join("unpack");
        std::fs::create_dir_all(&mount).map_err(|e| format!("точка монтирования: {e}"))?;
        std::fs::create_dir_all(&unpack).map_err(|e| format!("временная папка: {e}"))?;
        let ok = Command::new("/usr/bin/hdiutil")
            .arg("attach")
            .arg(archive)
            .args(["-nobrowse", "-readonly", "-mountpoint"])
            .arg(&mount)
            .output()
            .map_err(|e| format!("открытие .dmg: {e}"))?
            .status
            .success();
        if !ok {
            return Err("образ .dmg не открылся".to_string());
        }
        let _detach = DetachGuard(mount.clone());
        let mounted_app = find_app(&mount).ok_or("в образе .dmg нет приложения")?;
        let app_name = mounted_app
            .file_name()
            .ok_or("нет имени приложения")?;
        let copied = unpack.join(app_name);
        let copy_ok = Command::new("/usr/bin/ditto")
            .arg(&mounted_app)
            .arg(&copied)
            .status()
            .map_err(|e| format!("копирование из .dmg: {e}"))?
            .success();
        if !copy_ok {
            return Err("не удалось скопировать приложение из .dmg".to_string());
        }
        return Ok(copied);
    }

    let unpack = work.join("unpack");
    std::fs::create_dir_all(&unpack).map_err(|e| format!("временная папка: {e}"))?;
    let ok = Command::new("/usr/bin/tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(&unpack)
        .status()
        .map_err(|e| format!("распаковка: {e}"))?
        .success();
    if !ok {
        return Err("архив не распаковался".to_string());
    }
    find_app(&unpack).ok_or_else(|| "в архиве нет приложения".to_string())
}

#[cfg(target_os = "macos")]
fn find_app(dir: &Path) -> Option<PathBuf> {
    let entries: Vec<_> = std::fs::read_dir(dir).ok()?.flatten().collect();
    let mut subdirs = Vec::new();
    for entry in entries {
        let Ok(ft) = entry.file_type() else { continue };
        // Never follow symlinks (e.g. `Applications -> /Applications` inside a .dmg).
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "app") {
            return Some(path);
        }
        if ft.is_dir() {
            subdirs.push(path);
        }
    }
    for sub in subdirs {
        if let Some(found) = find_app(&sub) {
            return Some(found);
        }
    }
    None
}

#[cfg(windows)]
fn install_bytes(_release: &Release, bytes: &[u8]) -> Result<(), String> {
    use std::process::Command;
    let exe = std::env::current_exe().map_err(|e| format!("нет пути к exe: {e}"))?;
    let dir = exe.parent().ok_or("нет папки программы")?;
    // Always under the one name, so a shortcut to it outlives every update.
    let target = dir.join(STABLE_EXE);
    let part = dir.join(format!("{STABLE_EXE}.part"));
    std::fs::write(&part, bytes).map_err(|e| format!("запись в {}: {e}", dir.display()))?;
    // A running exe cannot be overwritten, but it can be renamed: this copy
    // steps aside to `.old`, and the new one takes its place.
    let old = dir.join(format!("{}.old", exe.file_name().unwrap_or_default().to_string_lossy()));
    let _ = std::fs::remove_file(&old);
    std::fs::rename(&exe, &old).map_err(|e| {
        let _ = std::fs::remove_file(&part);
        format!("текущая версия не отходит в сторону: {e}")
    })?;
    if target != exe {
        let _ = std::fs::remove_file(&target);
    }
    if let Err(e) = std::fs::rename(&part, &target) {
        let _ = std::fs::rename(&old, &exe);
        let _ = std::fs::remove_file(&part);
        return Err(format!("новая версия не встаёт на место: {e}"));
    }
    // The service's copy lives in ProgramData, which only an administrator
    // may write: a window without the rights starts the new copy behind a UAC
    // prompt, so the service is updated in the same step. Field report
    // 2026-12-05: «служба — нет: не скопировать exe: Отказано в доступе».
    // An elevated window starts it elevated anyway; a «Нет» to the prompt
    // starts it as it is, and the card offers «Починить» later.
    let service = crate::background::installed_exe().exists();
    if service && !crate::utils::is_admin() {
        let params = format!("{AFTER_UPDATE_FLAG} \"{}\"", old.display());
        if crate::utils::run_elevated(&target, &params) {
            return Ok(());
        }
    }
    Command::new(&target)
        .arg(AFTER_UPDATE_FLAG)
        .arg(&old)
        .spawn()
        .map_err(|e| format!("новая версия не запустилась: {e}"))?;
    Ok(())
}

#[cfg(not(any(target_os = "macos", windows)))]
fn install_bytes(_release: &Release, _bytes: &[u8]) -> Result<(), String> {
    Err("для этой системы обновление ставится вручную".into())
}

/// Run by the new copy when started with [`AFTER_UPDATE_FLAG`]: the old copy it
/// replaced, if one was named.
pub fn previous_copy() -> Option<PathBuf> {
    let args: Vec<String> = std::env::args().collect();
    let i = args.iter().position(|a| a == AFTER_UPDATE_FLAG)?;
    args.get(i + 1).map(PathBuf::from)
}

/// Removes the copy the update replaced. Waits for it to exit (Windows keeps a
/// running exe locked), and only ever removes what the installer named: the
/// `.app.old` beside this bundle, or an `AG_*.exe` that is not this one.
pub fn remove_previous(old: &Path) {
    let Ok(me) = std::env::current_exe() else { return };
    let name = old
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let expected = if cfg!(target_os = "macos") {
        name.starts_with('.') && name.ends_with(".app.old")
    } else {
        (name.starts_with("AG_") && name.ends_with(".exe") || name.ends_with(".exe.old")) && old != me
    };
    if !expected {
        return;
    }
    for _ in 0..30 {
        let gone = if old.is_dir() {
            std::fs::remove_dir_all(old).is_ok()
        } else {
            std::fs::remove_file(old).is_ok() || !old.exists()
        };
        if gone {
            return;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The Windows exe's one name, whatever the release: a shortcut to it keeps
/// working across updates, and the release asset the updater downloads (from
/// 2.36.9; 2.36.2-2.36.8 looked for `AG_<version>.exe`, which releases no
/// longer carry).
pub const STABLE_EXE: &str = "AntigravityPersonal.exe";

/// A copy started as `AG_<version>.exe` (downloaded by hand, or put there by
/// an older updater) copies itself to [`STABLE_EXE`] beside it, starts that
/// with the same arguments and asks the caller to exit. `false` when it is
/// already the stable name or the copy could not be made - then it simply
/// runs as it is.
#[cfg(windows)]
pub fn adopt_stable_name() -> bool {
    let Ok(me) = std::env::current_exe() else { return false };
    let name = me.file_name().unwrap_or_default().to_string_lossy().to_string();
    if name.eq_ignore_ascii_case(STABLE_EXE) || older_copies([name.as_str()], "999999").is_empty() {
        return false;
    }
    let Some(dir) = me.parent() else { return false };
    let target = dir.join(STABLE_EXE);
    // A window running from the stable name is closed by the new copy's
    // `close_others`; until then its file is locked, so try for a few seconds.
    let mut copied = false;
    for _ in 0..10 {
        if std::fs::copy(&me, &target).is_ok() {
            copied = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    if !copied {
        return false;
    }
    std::process::Command::new(&target)
        .args(std::env::args_os().skip(1))
        .spawn()
        .is_ok()
}

#[cfg(not(windows))]
pub fn adopt_stable_name() -> bool {
    false
}

/// Older releases of this exe in its own folder: `AG_<version>.exe` with a
/// version below this one. Field report 2026-12-05: on Windows every new
/// version - downloaded by hand before the updater existed, or left behind
/// when the old window could not be removed - piled up beside the last one.
pub fn older_copies<'a>(names: impl IntoIterator<Item = &'a str>, current: &str) -> Vec<&'a str> {
    names
        .into_iter()
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            lower
                .strip_prefix("ag_")
                .and_then(|rest| rest.strip_suffix(".exe"))
                .filter(|ver| ver.starts_with(|c: char| c.is_ascii_digit()))
                .is_some_and(|ver| newer(ver, current))
        })
        .collect()
}

/// Removes [`older_copies`] beside this exe, on a thread: a copy that is
/// still running (the window that just updated is exiting) is retried for
/// half a minute, and one that stays locked is left for the next start.
#[cfg(windows)]
pub fn sweep_old_copies() {
    let Some(dir) = std::env::current_exe().ok().and_then(|me| me.parent().map(Path::to_path_buf))
    else {
        return;
    };
    let _ = std::thread::Builder::new().name("sweep-old-copies".into()).spawn(move || {
        for _ in 0..10 {
            let Ok(entries) = std::fs::read_dir(&dir) else { return };
            let names: Vec<String> = entries
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect();
            // Running as the stable name, an `AG_` copy of this very version is
            // the one that handed over to it; and `.old` is what an update left.
            let as_stable = std::env::current_exe().ok().is_some_and(|me| {
                me.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(STABLE_EXE))
            });
            let ceiling = if as_stable { format!("{}.1", current_version()) } else { current_version().to_string() };
            let mut old = older_copies(names.iter().map(String::as_str), &ceiling);
            old.extend(names.iter().map(String::as_str).filter(|n| {
                n.eq_ignore_ascii_case(&format!("{STABLE_EXE}.old"))
            }));
            if old.is_empty() {
                return;
            }
            let mut left = false;
            for name in old {
                if std::fs::remove_file(dir.join(name)).is_err() {
                    left = true;
                }
            }
            if !left {
                return;
            }
            std::thread::sleep(Duration::from_secs(3));
        }
    });
}

#[cfg(not(windows))]
pub fn sweep_old_copies() {}

// --- a small HTTPS GET ---------------------------------------------------------

/// GET over HTTPS with redirects (GitHub sends assets to its CDN), `limit`
/// bytes at most.
pub fn get(url: &str, accept: &str, limit: usize) -> Result<Vec<u8>, String> {
    let mut url = url.to_string();
    for _ in 0..5 {
        let (host, path) = split_url(&url).ok_or_else(|| format!("не https-адрес: {url}"))?;
        let resp = request(&host, &path, accept, limit)?;
        match resp.status {
            200 => return Ok(resp.body),
            301 | 302 | 303 | 307 | 308 => {
                url = resp.location.ok_or("переадресация без адреса")?;
            }
            404 => return Err("релиз не найден".into()),
            s => return Err(format!("GitHub ответил {s}")),
        }
    }
    Err("слишком много переадресаций".into())
}

fn split_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if host.is_empty() || host.contains(['@', ':', ' ']) {
        return None;
    }
    Some((host.to_ascii_lowercase(), path.to_string()))
}

struct Response {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

fn request(host: &str, path: &str, accept: &str, limit: usize) -> Result<Response, String> {
    let addrs: Vec<_> = (host, 443u16)
        .to_socket_addrs()
        .map_err(|e| format!("{host}: {e}"))?
        .collect();
    let mut sock = None;
    let mut last = String::from("нет адресов");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_BUDGET) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => last = e.to_string(),
        }
    }
    let sock = sock.ok_or_else(|| format!("{host}: {last}"))?;
    request_on(sock, host, path, accept, limit, READ_BUDGET)
}

/// DNS over HTTPS at a known address: the raw reply to `query`, over the
/// default route.
pub fn doh_at(
    ip: std::net::Ipv4Addr,
    host: &str,
    query: &[u8],
    budget: Duration,
) -> Result<Vec<u8>, String> {
    let sock = TcpStream::connect_timeout(&(ip, 443).into(), budget).map_err(|e| e.to_string())?;
    let path = format!("/dns-query?dns={}", crate::doh::base64url(query));
    let resp = request_on(sock, host, &path, "application/dns-message", 64 * 1024, budget)?;
    if resp.status == 200 {
        Ok(resp.body)
    } else {
        Err(format!("{host} ответил {}", resp.status))
    }
}

fn request_on(
    sock: TcpStream,
    host: &str,
    path: &str,
    accept: &str,
    limit: usize,
    budget: Duration,
) -> Result<Response, String> {
    sock.set_read_timeout(Some(budget)).ok();
    sock.set_write_timeout(Some(budget)).ok();
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let tls = rustls::ClientConnection::new(crate::proxy::probe_config(), name)
        .map_err(|e| e.to_string())?;
    let mut stream = rustls::StreamOwned::new(tls, sock);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: {accept}\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("{host}: {e}"))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > limit + 64 * 1024 {
                    return Err("ответ слишком большой".into());
                }
            }
            // Servers that close without close_notify: what arrived is the answer.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("{host}: {e}")),
        }
    }
    parse_response(&raw)
}

fn parse_response(raw: &[u8]) -> Result<Response, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("ответ без заголовков")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("нет кода ответа")?;
    let mut location = None;
    let mut chunked = false;
    let mut length = None;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match k.as_str() {
            "location" => location = Some(v.to_string()),
            "transfer-encoding" => chunked = v.to_ascii_lowercase().contains("chunked"),
            "content-length" => length = v.parse::<usize>().ok(),
            _ => {}
        }
    }
    let body = &raw[split + 4..];
    let body = if chunked {
        dechunk(body).ok_or("оборванный ответ")?
    } else if let Some(n) = length {
        if body.len() < n {
            return Err("оборванный ответ".into());
        }
        body[..n].to_vec()
    } else {
        body.to_vec()
    };
    Ok(Response {
        status,
        location,
        body,
    })
}

fn dechunk(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = body.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&body[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if body.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number_not_by_text() {
        assert!(newer("2.36.1", "2.36.2"));
        assert!(newer("2.36.1", "2.37.0"));
        assert!(newer("2.9.0", "2.10.0"));
        assert!(newer("2.36", "2.36.1"));
        assert!(newer("2.36.1", "v3.0.0"));
        assert!(!newer("2.36.1", "2.36.1"));
        assert!(!newer("2.36.1", "2.36.0"));
        assert!(!newer("2.36.1", "garbage"));
    }

    fn release_json(digest: &str) -> String {
        let v = "9.9.9";
        let name = asset_name(v).unwrap_or_else(|| "none".into());
        format!(
            r#"{{"tag_name":"v{v}","draft":false,"prerelease":false,"assets":[
                {{"name":"other.zip","browser_download_url":"https://github.com/x/other.zip","digest":"sha256:{d}"}},
                {{"name":"{name}","browser_download_url":"https://github.com/x/antigravity-personal/releases/download/v{v}/{name}","digest":"{digest}"}}
            ]}}"#,
            d = "0".repeat(64)
        )
    }

    #[test]
    fn the_platform_asset_is_picked_and_needs_a_digest() {
        if asset_name("1").is_none() {
            return;
        }
        let digest = format!("sha256:{}", "AB".repeat(32));
        let r = parse_latest(&release_json(&digest)).expect("a release");
        assert_eq!(r.version, "9.9.9");
        assert_eq!(Some(r.asset.clone()), asset_name("9.9.9"));
        assert_eq!(r.sha256, "ab".repeat(32));
        assert!(parse_latest(&release_json("")).is_none(), "no digest, no install");
        assert!(parse_latest(&release_json("sha256:1234")).is_none());
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn macos_update_falls_back_to_tar_gz_and_find_app_skips_symlinks() {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let v = "9.9.9";
        let legacy_dmg = format!("Antigravity-Personal-{v}-macos-arm64.dmg");
        let json_dmg = format!(
            r#"{{"tag_name":"v{v}","draft":false,"prerelease":false,"assets":[
                {{"name":"{legacy_dmg}","browser_download_url":"https://github.com/x/r/releases/download/v{v}/{legacy_dmg}","digest":"{digest}"}}
            ]}}"#
        );
        assert_eq!(parse_latest(&json_dmg).expect("legacy dmg fallback").asset, legacy_dmg);

        let tar_name = format!("Antigravity-Personal-{v}-macos-arm64.tar.gz");
        let json = format!(
            r#"{{"tag_name":"v{v}","draft":false,"prerelease":false,"assets":[
                {{"name":"{tar_name}","browser_download_url":"https://github.com/x/r/releases/download/v{v}/{tar_name}","digest":"{digest}"}}
            ]}}"#
        );
        let rel = parse_latest(&json).expect("tar.gz fallback");
        assert_eq!(rel.asset, tar_name);

        let root = std::env::temp_dir().join(format!("agp-find-app-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let apps_target = root.join("AppsTarget");
        let dmg_mount = root.join("Mount");
        std::fs::create_dir_all(apps_target.join("Foreign.app/Contents")).unwrap();
        std::fs::create_dir_all(dmg_mount.join("Antigravity Personal.app/Contents")).unwrap();
        std::os::unix::fs::symlink(&apps_target, dmg_mount.join("Applications")).unwrap();

        let found = find_app(&dmg_mount).expect("app in mount");
        assert_eq!(found.file_name().and_then(|n| n.to_str()), Some("Antigravity Personal.app"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_prerelease_is_not_offered() {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let json = release_json(&digest).replace(r#""prerelease":false"#, r#""prerelease":true"#);
        assert!(parse_latest(&json).is_none());
    }

    #[test]
    fn responses_parse_with_length_chunks_and_redirects() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"hello"[..]));
        let r = parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=1\r\n world\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.body, b"hello world");
        let r = parse_response(b"HTTP/1.1 302 Found\r\nLocation: https://cdn.example/a\r\n\r\n").unwrap();
        assert_eq!((r.status, r.location.as_deref()), (302, Some("https://cdn.example/a")));
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort").is_err());
    }

    #[test]
    fn only_plain_https_urls_are_followed() {
        assert_eq!(
            split_url("https://api.github.com/repos/x"),
            Some(("api.github.com".into(), "/repos/x".into()))
        );
        assert!(split_url("http://github.com/").is_none());
        assert!(split_url("https://user@evil/").is_none());
        assert!(split_url("https://host:8443/").is_none());
    }

    #[test]
    fn the_digest_is_hex_sha256() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn only_older_releases_beside_it_are_swept() {
        let names = [
            "AG_2.35.4.exe",
            "AG_2.36.5.exe",
            "AG_2.36.6.exe",
            "AG_2.36.7.exe",
            "ag_2.36.1 (1).exe",
            "AG_Personal.exe",
            "notes.txt",
            "AG_2.36.5.exe.part",
        ];
        assert_eq!(
            older_copies(names, "2.36.6"),
            vec!["AG_2.35.4.exe", "AG_2.36.5.exe", "ag_2.36.1 (1).exe"]
        );
    }
}
