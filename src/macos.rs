//! What macOS needs that Linux does not (P7, S80).
//!
//! The patch itself is the same string rename as everywhere else; four things
//! around it are not:
//! - **Signatures.** An edited Mach-O carries page hashes that no longer match,
//!   and Apple Silicon kills it at exec («Code Signature Invalid»). Every binary
//!   the patcher writes is re-signed ad hoc *before* it is renamed into place, so
//!   the name never points at a file the kernel would refuse.
//! - **Bundles.** Installs are `.app` bundles in `/Applications` or
//!   `~/Applications`; the install root is `<bundle>/Contents`, whose `Resources`
//!   is capitalised (`Antigravity.app/Contents/Resources/bin/language_server`,
//!   measured from the 2.29.0 arm64 dmg). A patched bundle no longer matches its
//!   outer seal, so its quarantine flag is taken off: a still-quarantined bundle
//!   would be assessed by Gatekeeper on first launch and called damaged.
//! - **Services.** launchd user agents in `~/Library/LaunchAgents`, in place of
//!   systemd user units.
//! - **Environment.** `launchctl setenv` is what an app started from the Dock or
//!   Finder inherits; a RunAtLoad agent sets it again after a reboot.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Label prefix of every launchd job this tool owns.
pub const LABEL_PREFIX: &str = "com.agunlocker";

/// The job that re-sets the proxy variable at every login.
pub const ENV_LABEL: &str = "com.agunlocker.env";

pub fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_default())
}

/// `~/Library/Application Support` - where an Electron app keeps its profile
/// (`Antigravity/logs`, `Antigravity/User/settings.json`).
pub fn application_support() -> PathBuf {
    home().join("Library").join("Application Support")
}

/// The `Resources` directory of an install root, whichever case it is spelled
/// in. A bundle has `Contents/Resources`; on the default case-insensitive APFS
/// `resources` reaches it too, but a case-sensitive volume would not.
pub fn resources_dir(inst: &Path) -> PathBuf {
    let upper = inst.join("Resources");
    if upper.is_dir() {
        upper
    } else {
        inst.join("resources")
    }
}

/// Every Antigravity bundle in the two Applications folders, as install roots
/// (`<bundle>/Contents`).
pub fn app_bundles() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in [PathBuf::from("/Applications"), home().join("Applications")] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            if name.ends_with(".app") && name.contains("antigravity") {
                let contents = e.path().join("Contents");
                if contents.is_dir() {
                    out.push(contents);
                }
            }
        }
    }
    out
}

/// The `.app` directory `path` lives in, if any.
pub fn bundle_of(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")))
        .map(Path::to_path_buf)
}

/// Whether `data` is a Mach-O image (thin 64-bit, thin 32-bit or universal).
pub fn is_macho(data: &[u8]) -> bool {
    matches!(
        data.get(..4),
        Some([0xcf, 0xfa, 0xed, 0xfe])
            | Some([0xce, 0xfa, 0xed, 0xfe])
            | Some([0xca, 0xfe, 0xba, 0xbe])
            | Some([0xca, 0xfe, 0xba, 0xbf])
    )
}

/// Signs `path` ad hoc, keeping the identifier it had. Without the hardened
/// runtime flag, so the vendor's runtime entitlements (`allow-jit`, measured on
/// the 2.29.0 language server) are not needed; restricted ones would make AMFI
/// kill an ad-hoc binary, which is why entitlements are not carried over.
pub fn resign(path: &Path) -> Result<(), String> {
    let run = |preserve: bool| {
        let mut cmd = Command::new("/usr/bin/codesign");
        cmd.args(["--force", "--sign", "-"]);
        if preserve {
            cmd.arg("--preserve-metadata=identifier");
        }
        cmd.arg(path).stdout(Stdio::null()).output()
    };
    match run(true) {
        Ok(o) if o.status.success() => return Ok(()),
        _ => {}
    }
    // A binary that was never signed has no identifier to preserve.
    match run(false) {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!(
            "codesign: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(format!("codesign не запустился: {e}")),
    }
}

/// A cheap fingerprint of the bundle's patched state: the length and mtime of
/// the language server, written to a marker in the service's own directory
/// after a successful re-seal. The gate reseals only when the current
/// fingerprint differs from the marker, so a steady-state poll re-signs nothing
/// and an update (which rewrites the binary and re-stamps the Developer-ID
/// bundle) is caught on the next poll.
fn seal_fingerprint(app: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(app.join("Contents").join("MacOS").join(main_executable(app)?)).ok()?;
    // The last part is the way we seal: raised when it changes, so that apps
    // sealed the old way are sealed again. 2 = `allow_updates`,
    // 3 = `sign_installer`.
    Some(format!("{}:{}:3", m.len(), m.mtime_nsec()))
}

fn main_executable(app: &Path) -> Option<String> {
    plist_value(app, "CFBundleExecutable")
}

/// One value, read straight from Info.plist with PlistBuddy.
fn plist_value(app: &Path, key: &str) -> Option<String> {
    let out = Command::new("/usr/libexec/PlistBuddy")
        .args(["-c", &format!("Print :{key}")])
        .arg(app.join("Contents").join("Info.plist"))
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!name.is_empty()).then_some(name)
}

fn seal_marker_path(app: &Path) -> PathBuf {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    app.hash(&mut h);
    crate::dns_forwarder::log_dir().join(format!(".sealed-{:x}", h.finish()))
}

/// Whether the bundle must be (re-)sealed. True when its current fingerprint
/// does not match the one recorded after the last successful re-seal - which
/// covers a fresh patch, an install the new build has never sealed, and a
/// Developer-ID bundle restored by an update. Fingerprint-based rather than a
/// `codesign --verify`, because a top-level-only re-seal leaves a bundle that
/// *verifies* yet still cannot launch: its ad-hoc main image is refused the
/// Team-signed, library-validating Electron framework (the `--deep` re-seal
/// below is what makes the whole tree consistent).
pub fn bundle_needs_reseal(app: &Path) -> bool {
    let Some(now) = seal_fingerprint(app) else {
        return false;
    };
    let recorded = fs::read_to_string(seal_marker_path(app))
        .ok()
        .map(|s| s.trim().to_string());
    recorded.as_deref() != Some(now.as_str())
}

/// Re-seals a patched `.app` ad hoc, **deep**. Patching a Mach-O under
/// `Resources` invalidates the bundle's own signature, and a top-level-only
/// re-sign is not enough: it leaves the main executable ad hoc while the
/// Electron framework keeps its Developer-ID, library-validating signature, and
/// AMFI then refuses to load that framework into an ad-hoc process - the app
/// still shows as "damaged". Signing the whole tree ad hoc makes every image
/// consistent (no Team mismatch, no hardened runtime, no library validation),
/// so the shell loads its own framework and launches.
///
/// Identifiers kept so Keychain/TCC continuity is not lost. Hardened runtime and
/// entitlements are dropped, like `resign` does on the inner binary: a
/// restricted entitlement on an ad-hoc image makes AMFI kill it, and without the
/// hardened runtime the Electron shell gets JIT without the `allow-jit`
/// entitlement at all. On success the fingerprint marker is refreshed.
pub fn resign_bundle(app: &Path) -> Result<(), String> {
    let by_hash = ruled_by_hash(app);
    sign_installer(app)?;
    let run = |preserve: bool| {
        let mut cmd = Command::new("/usr/bin/codesign");
        cmd.args(["--force", "--deep", "--sign", "-"]);
        if preserve {
            cmd.arg("--preserve-metadata=identifier");
        }
        cmd.arg(app).stdout(Stdio::null()).output()
    };
    let res = match run(true) {
        Ok(o) if o.status.success() => Ok(()),
        _ => match run(false) {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(format!(
                "codesign (бандл): {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => Err(format!("codesign (бандл) не запустился: {e}")),
        },
    };
    let res = res.and_then(|()| allow_updates(app));
    if res.is_ok() {
        if by_hash {
            let _ = fs::write(old_seal_marker(app), "");
        }
        if let Some(fp) = seal_fingerprint(app) {
            let _ = fs::write(seal_marker_path(app), fp);
        }
    }
    res
}

/// Whether Antigravity around `inst` turns its own updates down: sealed the old
/// way, without `allow_updates`, or sealed anew under a copy still running with
/// the old signature.
pub fn refuses_updates(inst: &Path) -> bool {
    bundle_of(inst).is_some_and(|app| bundle_needs_reseal(&app) || runs_old_seal(&app))
}

/// Written when a seal with a hash for a rule is replaced; see `runs_old_seal`.
fn old_seal_marker(app: &Path) -> PathBuf {
    seal_marker_path(app).with_extension("old")
}

/// Whether the running copy of `app` was started before its hash-ruled seal was
/// replaced. The service replaces it without closing anything.
fn runs_old_seal(app: &Path) -> bool {
    let Some(age) = fs::metadata(old_seal_marker(app))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
    else {
        return false;
    };
    let Some(exe) = main_executable(app) else {
        return false;
    };
    let exe = app.join("Contents/MacOS").join(exe);
    let Ok(out) = Command::new("/bin/ps").args(["-axo", "etime=,comm="]).output() else {
        return false;
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.trim().split_once(' '))
        .filter(|(_, path)| Path::new(path.trim()) == exe)
        .filter_map(|(etime, _)| etime_secs(etime))
        .any(|up| up > age.as_secs())
}

/// `ps`'s `[[dd-]hh:]mm:ss` in seconds.
fn etime_secs(s: &str) -> Option<u64> {
    let (days, clock) = match s.split_once('-') {
        Some((d, rest)) => (d.parse::<u64>().ok()?, rest),
        None => (0, s),
    };
    let mut secs = 0;
    for part in clock.split(':') {
        secs = secs * 60 + part.parse::<u64>().ok()?;
    }
    Some(days * 86_400 + secs)
}

/// Whether the app's signature admits only this very build.
fn ruled_by_hash(app: &Path) -> bool {
    Command::new("/usr/bin/codesign")
        .args(["-d", "-r-"])
        .arg(app)
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("designated => cdhash"))
}

/// Seals the app around `inst` again, started anew so that the updater inside
/// reads the new signature. macOS lets a program change another one only with
/// «Управление приложениями»; without it the settings are opened there.
pub fn let_updates_in(inst: &Path) -> Result<(), String> {
    let app = bundle_of(inst).ok_or("приложение не найдено")?;
    if !bundle_needs_reseal(&app) {
        return crate::addons::restart_around(|| Ok(()));
    }
    if crate::elevate::needs_root(inst) {
        let _ = Command::new("/usr/bin/open")
            .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles")
            .status();
        return Err("нужно разрешение macOS. Включите Antigravity Personal в открывшемся \
                    списке «Управление приложениями» и нажмите кнопку ещё раз"
            .into());
    }
    crate::addons::restart_around(|| resign_bundle(&app))
}

/// Signs ShipIt, the program that puts a downloaded update in place. It lies in
/// Squirrel's `Resources`, where `--deep` does not look: it kept Google's
/// signature, and macOS refused it the frameworks we had signed («different
/// Team IDs»), so it died at start and the update was never installed.
fn sign_installer(app: &Path) -> Result<(), String> {
    let tool = app.join(
        "Contents/Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt",
    );
    if tool.is_file() {
        resign(&tool)
    } else {
        Ok(())
    }
}

/// Signs the bundle's top level once more, with a designated requirement its
/// own updates can meet.
///
/// Antigravity's updater (Squirrel) accepts a download only when it meets the
/// requirement of the running copy. An ad-hoc signature's default one is "this
/// very hash", which no update ever is: 2.40.0 was downloaded, the update
/// button showed for a second and went away with «did not pass validation»
/// (2026-12-12). The identifier alone is what both our seal and Google's own
/// build satisfy; the download itself is still checked by its SHA-512. Not
/// `--deep`: the helpers inside have identifiers of their own.
fn allow_updates(app: &Path) -> Result<(), String> {
    let id = plist_value(app, "CFBundleIdentifier").ok_or("в приложении нет идентификатора")?;
    let out = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--identifier", &id])
        .arg(format!("-r=designated => identifier \"{id}\""))
        .arg(app)
        .output()
        .map_err(|e| format!("codesign (обновления) не запустился: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "codesign (обновления): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Seals the service's copy of this app, whose executable goes by `exe`, under
/// the same rule as the app itself (`macos/package.sh`). macOS keeps one
/// permission for the two, by identifier; while the copy was a broken bundle
/// with a hash of its own, the window and the service took «Управление
/// приложениями» off each other.
pub fn sign_service_copy(bundle: &Path, exe: &str) -> Result<(), String> {
    const ID: &str = "local.antigravity.personal";
    let _ = Command::new("/usr/libexec/PlistBuddy")
        .args(["-c", &format!("Set :CFBundleExecutable {exe}")])
        .arg(bundle.join("Contents/Info.plist"))
        .output();
    let out = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--identifier", ID])
        .arg(format!("-r=designated => identifier \"{ID}\""))
        .arg(bundle)
        .output()
        .map_err(|e| format!("codesign (служба) не запустился: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "codesign (служба): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Takes the quarantine flag off `path` (recursively for a directory). Best
/// effort: a file that never had one makes `xattr` fail, which is fine.
pub fn strip_quarantine(path: &Path) {
    let _ = Command::new("/usr/bin/xattr")
        .args(["-dr", "com.apple.quarantine"])
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// The hint for a write into a bundle that macOS refused. Since Ventura a
/// signed app's bundle is protected: only a process with «Управление
/// приложениями» (App Management) may change it, even when the files are the
/// user's own - and the error is a plain EPERM.
pub fn app_management_hint(path: &Path, err: &str) -> String {
    if bundle_of(path).is_some()
        && (err.contains("Operation not permitted") || err.contains("os error 1)"))
    {
        format!(
            "{err}. macOS не дал изменить приложение: Системные настройки → \
             Конфиденциальность и безопасность → Управление приложениями → \
             включите Терминал (или программу, из которой запущен разблокировщик), \
             затем повторите"
        )
    } else {
        err.to_string()
    }
}

// ---------------------------------------------------------------------------
// launchd
// ---------------------------------------------------------------------------

extern "C" {
    fn getuid() -> u32;
}

fn gui_domain() -> String {
    // SAFETY: getuid has no preconditions and cannot fail.
    format!("gui/{}", unsafe { getuid() })
}

fn launchctl(args: &[&str]) -> Option<std::process::Output> {
    Command::new("/bin/launchctl")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .ok()
}

pub fn agent_plist_path(label: &str) -> PathBuf {
    home()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{label}.plist"))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A user agent's plist. `keep_alive` restarts it when it exits (a service);
/// without it the job runs once per login (the environment setter).
pub fn agent_plist(
    label: &str,
    args: &[String],
    env: &[(&str, String)],
    keep_alive: bool,
) -> String {
    let mut s = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n",
    );
    s.push_str(&format!(
        "  <key>Label</key>\n  <string>{}</string>\n",
        xml_escape(label)
    ));
    s.push_str("  <key>ProgramArguments</key>\n  <array>\n");
    for a in args {
        s.push_str(&format!("    <string>{}</string>\n", xml_escape(a)));
    }
    s.push_str("  </array>\n");
    if !env.is_empty() {
        s.push_str("  <key>EnvironmentVariables</key>\n  <dict>\n");
        for (k, v) in env {
            s.push_str(&format!(
                "    <key>{}</key>\n    <string>{}</string>\n",
                xml_escape(k),
                xml_escape(v)
            ));
        }
        s.push_str("  </dict>\n");
    }
    s.push_str("  <key>RunAtLoad</key>\n  <true/>\n");
    if keep_alive {
        s.push_str("  <key>KeepAlive</key>\n  <true/>\n");
        s.push_str("  <key>ThrottleInterval</key>\n  <integer>5</integer>\n");
    }
    s.push_str("</dict>\n</plist>\n");
    s
}

/// Whether launchd has the job loaded in this user's GUI domain.
pub fn agent_is_loaded(label: &str) -> bool {
    launchctl(&["print", &format!("{}/{label}", gui_domain())]).is_some_and(|o| o.status.success())
}

/// Whether the job's process is up right now.
pub fn agent_is_running(label: &str) -> bool {
    launchctl(&["print", &format!("{}/{label}", gui_domain())]).is_some_and(|o| {
        o.status.success() && String::from_utf8_lossy(&o.stdout).contains("state = running")
    })
}

/// Writes the plist and (re)loads the job. A job whose plist changed, or that
/// is not loaded, is booted out and bootstrapped again so launchd reads the
/// new file; one already loaded from the same file is left running.
pub fn agent_install(label: &str, plist: &str) -> Result<bool, String> {
    let path = agent_plist_path(label);
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("не создать {}: {e}", dir.display()))?;
    }
    let changed = fs::read_to_string(&path).map_or(true, |old| old != plist);
    if changed {
        fs::write(&path, plist).map_err(|e| format!("не записать {}: {e}", path.display()))?;
    }
    let loaded = agent_is_loaded(label);
    if changed && loaded {
        launchctl(&["bootout", &format!("{}/{label}", gui_domain())]);
    }
    if changed || !loaded {
        let p = path.display().to_string();
        let ok = launchctl(&["bootstrap", &gui_domain(), &p]).is_some_and(|o| o.status.success())
            // Older launchctl, or a session where bootstrap is refused.
            || launchctl(&["load", "-w", &p]).is_some_and(|o| o.status.success());
        if !ok && !agent_is_loaded(label) {
            return Err(format!("launchd не загрузил {label}"));
        }
    }
    Ok(changed)
}

/// Kills and restarts the job's process (it keeps its plist).
pub fn agent_restart(label: &str) -> bool {
    launchctl(&["kickstart", "-k", &format!("{}/{label}", gui_domain())])
        .is_some_and(|o| o.status.success())
}

/// Unloads the job and removes its plist. Quiet when there was none.
pub fn agent_remove(label: &str) {
    launchctl(&["bootout", &format!("{}/{label}", gui_domain())]);
    let _ = fs::remove_file(agent_plist_path(label));
}

pub fn agent_exists(label: &str) -> bool {
    agent_plist_path(label).exists()
}

// ---------------------------------------------------------------------------
// The launchd environment
// ---------------------------------------------------------------------------

/// A variable as launchd hands it to apps started from now on.
pub fn getenv(name: &str) -> Option<String> {
    let out = launchctl(&["getenv", name])?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !v.is_empty()).then_some(v)
}

pub fn setenv(name: &str, value: &str) -> bool {
    launchctl(&["setenv", name, value]).is_some_and(|o| o.status.success())
}

pub fn unsetenv(name: &str) -> bool {
    launchctl(&["unsetenv", name]).is_some_and(|o| o.status.success())
}

/// Where a variable to be set at every login is kept: one file per name in the
/// data dir. The background service sets them when it starts at login. They
/// used to have a login agent of their own (`com.agunlocker.env`), which
/// System Settings listed as a bare «launchctl».
fn env_file(name: &str) -> PathBuf {
    crate::dns_forwarder::log_dir().join(format!("launchd-env-{name}"))
}

/// The value the old login agent set `name` to, read back from its plist.
fn legacy_persisted_env(name: &str) -> Option<String> {
    let text = fs::read_to_string(agent_plist_path(ENV_LABEL)).ok()?;
    let needle = format!("<string>{}</string>", xml_escape(name));
    let rest = &text[text.find(&needle)? + needle.len()..];
    let start = rest.find("<string>")? + "<string>".len();
    let end = rest[start..].find("</string>")? + start;
    let v = rest[start..end]
        .replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&");
    (!v.trim().is_empty()).then_some(v)
}

/// The value `name` is set to at every login.
pub fn persisted_env(name: &str) -> Option<String> {
    fs::read_to_string(env_file(name))
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .or_else(|| legacy_persisted_env(name))
}

/// Sets `name` now and at every later login. Returns whether anything changed.
pub fn persist_env(name: &str, value: &str) -> Result<bool, String> {
    let file = env_file(name);
    let changed = fs::read_to_string(&file).map_or(true, |old| old.trim() != value);
    if changed {
        if let Some(dir) = file.parent() {
            fs::create_dir_all(dir).map_err(|e| format!("не создать {}: {e}", dir.display()))?;
        }
        fs::write(&file, value).map_err(|e| format!("не записать {}: {e}", file.display()))?;
    }
    if agent_exists(ENV_LABEL) {
        agent_remove(ENV_LABEL);
    }
    let live = getenv(name).as_deref() == Some(value);
    if !live && !setenv(name, value) {
        return Err(format!("launchctl setenv {name} не удался"));
    }
    Ok(changed || !live)
}

/// Takes `name` off now and for later logins. Returns whether it was there.
pub fn unpersist_env(name: &str) -> bool {
    let had_agent = agent_exists(ENV_LABEL);
    if had_agent {
        agent_remove(ENV_LABEL);
    }
    let had_file = fs::remove_file(env_file(name)).is_ok();
    let had_live = getenv(name).is_some();
    if had_live {
        unsetenv(name);
    }
    had_agent || had_file || had_live
}

/// The service's first step at login: the variables kept for every login,
/// set at once, before the listener is up, as the old login agent did.
pub fn restore_persisted_env(names: &[&str]) {
    for name in names {
        if let Some(v) = persisted_env(name) {
            if getenv(name).as_deref() != Some(v.as_str()) {
                setenv(name, &v);
            }
        }
    }
}

/// Moves what the old `com.agunlocker.env` login agent set into the file the
/// service reads, and removes the agent. Quiet when there is none.
pub fn migrate_env_agent(names: &[&str]) {
    if !agent_exists(ENV_LABEL) {
        return;
    }
    for name in names {
        if let Some(v) = legacy_persisted_env(name) {
            if fs::write(env_file(name), &v).is_err() {
                return;
            }
        }
    }
    agent_remove(ENV_LABEL);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live: patches and seals the copy of Antigravity.app at `AG_BUNDLE`, then
    /// asks whether the untouched build at `AG_UPDATE` would be let in.
    #[test]
    #[ignore]
    fn a_sealed_copy_accepts_an_update() {
        let (Ok(app), Ok(update)) = (std::env::var("AG_BUNDLE"), std::env::var("AG_UPDATE")) else {
            return;
        };
        let server = Path::new(&app).join("Contents/Resources/bin/language_server");
        println!("{:?}", crate::patch_binary::repatch_if_needed(&server));
        resign_bundle(Path::new(&app)).unwrap();
        assert!(!bundle_needs_reseal(Path::new(&app)));
        let run = |args: &[&str]| Command::new("/usr/bin/codesign").args(args).output().unwrap();
        let said = run(&["-d", "-r-", &app]);
        let said = String::from_utf8_lossy(&said.stdout).into_owned();
        let rule = said.split("designated => ").nth(1).unwrap().trim();
        println!("{rule}");
        assert!(run(&["--verify", "--deep", "--strict", &app]).status.success());
        assert!(run(&["--verify", "-R", &format!("={rule}"), &update]).status.success());
        // Started bare, ShipIt says what it lacks; unable to load it says nothing.
        let shipit = Path::new(&app)
            .join("Contents/Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt");
        let out = Command::new(shipit).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(said.contains("ShipIt quitting"), "{said}");
        let _ = fs::remove_file(seal_marker_path(Path::new(&app)));
    }

    #[test]
    fn ps_running_times_are_read() {
        assert_eq!(etime_secs("00:07"), Some(7));
        assert_eq!(etime_secs("02:01:05"), Some(7265));
        assert_eq!(etime_secs("3-00:00:01"), Some(259_201));
        assert_eq!(etime_secs("x"), None);
    }

    #[test]
    fn macho_magics_are_recognised() {
        assert!(is_macho(&[0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0, 0, 1]));
        assert!(is_macho(&[0xca, 0xfe, 0xba, 0xbe]));
        assert!(!is_macho(b"\x7fELF"));
        assert!(!is_macho(b"MZ"));
    }

    #[test]
    fn a_plist_escapes_what_xml_would_choke_on() {
        let p = agent_plist(
            "com.agunlocker.x",
            &["/a b/c&d".into()],
            &[("K", "<v>".into())],
            true,
        );
        assert!(p.contains("<string>/a b/c&amp;d</string>"));
        assert!(p.contains("<string>&lt;v&gt;</string>"));
        assert!(p.contains("<key>KeepAlive</key>"));
    }

    #[test]
    fn the_bundle_of_a_language_server_is_its_app() {
        let p = Path::new("/Applications/Antigravity.app/Contents/Resources/bin/language_server");
        assert_eq!(
            bundle_of(p),
            Some(PathBuf::from("/Applications/Antigravity.app"))
        );
        assert_eq!(bundle_of(Path::new("/Users/x/.gemini/bin/agy")), None);
    }
}
