// Keeping the DNS relay alive across reboots.
//
// The Windows implementation is a logon-triggered scheduled task; the Linux
// implementation is, for now, a set of honest stubs - the DNS/relay layer is the
// last part of the port (kb/patch.md), and until it lands the binary/JS patch is
// what lifts the gate on a permitted exit (kb/rivals.md Fact 2). The stubs report
// "not running / nothing to do" so menu 1's DNS branch is simply skipped rather
// than half-run.

/// Hidden flag that turns the unlocker into the relay. Handled before any UI.
pub const FORWARDER_FLAG: &str = "--dns-forwarder";
/// Hidden flag that runs ONLY the update watchdog - no relay, no DNS, no network.
/// Handled before any UI, same as the relay flag.
pub const WATCHDOG_FLAG: &str = "--watchdog";
/// Hidden flag that runs ONLY the local CONNECT proxy (`proxy::run`) - the Linux
/// phase-2 region route. No DNS listener, so no systemd-resolved conflict.
pub const PROXY_FLAG: &str = "--proxy";

#[cfg(target_os = "windows")]
pub use windows_impl::*;

#[cfg(not(target_os = "windows"))]
pub use unix_impl::*;

#[cfg(target_os = "windows")]
mod windows_impl {
    use std::env;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::thread;
    use std::time::Duration;

    use super::{FORWARDER_FLAG, WATCHDOG_FLAG};
    use crate::dns_forwarder;
    use crate::utils::{bounded_output, no_window, powershell};

    // A scheduled task rather than a real service: a Windows service has to
    // implement StartServiceCtrlDispatcher and a control handler or the SCM kills
    // the process after ~30 seconds, which is a protocol to maintain for exactly
    // the same result. A logon-triggered task is a plain background process, and
    // enable/disable is one cmdlet each.
    //
    // Registered through the ScheduledTasks cmdlets, not schtasks.exe: the
    // defaults of the latter are wrong here in two ways that only surface on a
    // laptop weeks later - a task is stopped when the machine goes on battery, and
    // it is killed after a 72-hour execution limit. Both are switched off below.
    //
    // It also restarts on failure. The relay is compiled with `panic = "abort"`,
    // so any thread that goes down takes the whole process with it - and with it
    // the DNS the routed names depend on, until the next logon. A restart policy
    // is the only backstop available for that, since the panic cannot be caught.

    const TASK_NAME: &str = "AG Personal DNS";
    /// The watchdog's own logon task, separate from the relay's. Decoupling the
    /// re-patch survival from the relay is what lets it keep working when the relay
    /// is stopped (menu 4), has died, or was never installed (a future patch-only
    /// machine) - the case G9 describes today, where no relay means no watchdog.
    const WATCHDOG_TASK_NAME: &str = "AG Personal Watchdog";
    const EXE_NAME: &str = "ag_dns.exe";

    /// ProgramData, **not** LOCALAPPDATA. Measured on a real machine: a scheduled
    /// task launching anything out of `%LOCALAPPDATA%` fails with 0x80070002, and a
    /// stock `ping.exe` copied there fails identically - it is an anti-persistence
    /// heuristic (a task autostarting an exe from AppData is the classic malware
    /// shape), not something about our binary. The same probe from ProgramData and
    /// Program Files starts cleanly.
    pub fn install_dir() -> PathBuf {
        PathBuf::from(env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_string()))
            .join("AGPersonal")
    }

    pub fn installed_exe() -> PathBuf {
        install_dir().join(EXE_NAME)
    }

    /// Limit for the small helpers here (`tasklist`, `taskkill`). Short, because
    /// they answer in milliseconds when they answer at all - and this runs on the
    /// path a user is watching.
    const HELPER_LIMIT: Duration = Duration::from_secs(15);

    /// Whether the scheduled task exists, asked of `schtasks.exe` rather than of
    /// PowerShell.
    ///
    /// Same question, same answer, roughly a tenth of the wall clock: starting
    /// PowerShell costs several hundred milliseconds before it reads the first
    /// character of the script, and this is asked twice on every status refresh —
    /// which is a large part of why flipping a switch took seconds. `schtasks` is
    /// a plain Win32 binary shipped with every Windows since XP; it exits 0 when
    /// the task is there and non-zero when it is not, and the task is registered
    /// in the root folder, so the bare name is the whole query.
    fn task_exists(task_name: &str) -> bool {
        // The task's own file first: no process to spawn, so no timeout to
        // misread. A `schtasks` that did not answer in time once read as "no
        // task", and `ensure_installed` then killed a working relay to copy a
        // file and never started it again (field report, 2.19.1).
        let tasks = PathBuf::from(env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
            .join("System32")
            .join("Tasks");
        if tasks.join(task_name).exists() {
            return true;
        }
        let mut cmd = Command::new("schtasks");
        cmd.args(["/Query", "/TN", task_name]);
        bounded_output(no_window(&mut cmd), HELPER_LIMIT).is_some_and(|o| o.status.success())
    }

    /// True when the logon task exists. Says nothing about whether the relay is
    /// running right now - `is_running` answers that.
    pub fn is_enabled() -> bool {
        task_exists(TASK_NAME)
    }

    /// True when the watchdog's own logon task exists.
    #[allow(dead_code)]
    pub fn is_watchdog_enabled() -> bool {
        task_exists(WATCHDOG_TASK_NAME)
            || (crate::settings::auto_patch_wanted() && task_exists(TASK_NAME))
    }

    pub fn is_running() -> bool {
        let mut cmd = Command::new("tasklist");
        cmd.args(["/FI", &format!("IMAGENAME eq {}", EXE_NAME), "/NH"]);
        bounded_output(no_window(&mut cmd), HELPER_LIMIT).map_or(false, |o| {
            String::from_utf8_lossy(&o.stdout).contains(EXE_NAME)
        })
    }

    /// Kills the running relay and waits for it to actually let go.
    ///
    /// `taskkill /F` returns once the kill is *requested*, not once the process
    /// has exited and released its image file. Copying over it immediately then
    /// fails with os error 32 - "the file is in use by another process" - which is
    /// what a user upgrading from an older relay saw instead of an install.
    /// Reported from a real machine, never reproduced here, because it only
    /// happens when a relay is already running.
    fn stop_process() {
        let mut cmd = Command::new("taskkill");
        cmd.args(["/F", "/IM", EXE_NAME]);
        bounded_output(no_window(&mut cmd), HELPER_LIMIT);

        for _ in 0..STOP_WAIT_TRIES {
            if !is_running() {
                // Even gone from the task list, the image handle can outlive the
                // process by a moment. Cheaper to pause once than to explain a
                // failed upgrade.
                thread::sleep(STOP_SETTLE);
                return;
            }
            thread::sleep(STOP_SETTLE);
        }
    }

    const STOP_SETTLE: Duration = Duration::from_millis(300);
    const STOP_WAIT_TRIES: usize = 10;

    /// Copies this exe next to its log and registers the logon task. The copy is
    /// what makes autostart survive the user moving or deleting the download; it is
    /// removed again by `disable`.
    pub fn enable() -> Result<(), String> {
        let src = env::current_exe().map_err(|e| format!("не найден путь к exe: {}", e))?;
        let dir = install_dir();
        let dst = installed_exe();

        fs::create_dir_all(&dir).map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
        // The file cannot be replaced while the previous relay holds it open.
        stop_process();
        if src != dst {
            copy_over(&src, &dst)?;
        }

        // S4U is what keeps the logon silent. A task action run under the default
        // Interactive principal is handed a *visible* console (measured), so the
        // relay flashes a window on every logon during the moment before it can
        // call FreeConsole. S4U runs it outside any interactive session - same
        // user, no password stored, and the console it gets is hidden. It needs
        // the "log on as a batch job" right, so a machine that refuses falls back
        // to the old principal rather than ending up with no task at all.
        let cmd = format!(
            "Stop-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue; \
             $a=New-ScheduledTaskAction -Execute '{exe}' -Argument '{flag}'; \
             $t=New-ScheduledTaskTrigger -AtLogOn; \
             $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries \
                  -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew \
                  -ExecutionTimeLimit ([TimeSpan]::Zero) \
                  -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1); \
             $d='Antigravity Personal: локальный DNS-релей'; \
             try {{ \
               $p=New-ScheduledTaskPrincipal -UserId \"$env:USERDOMAIN\\$env:USERNAME\" \
                    -LogonType S4U -RunLevel Limited; \
               Register-ScheduledTask -TaskName '{task}' -Action $a -Trigger $t -Settings $s \
                    -Principal $p -Description $d -Force -ErrorAction Stop | Out-Null }} \
             catch {{ \
               Register-ScheduledTask -TaskName '{task}' -Action $a -Trigger $t -Settings $s \
                    -Description $d -Force -ErrorAction Stop | Out-Null }}; \
             Start-ScheduledTask -TaskName '{task}'",
            exe = dst.display(),
            flag = FORWARDER_FLAG,
            task = TASK_NAME
        );

        let out = powershell(&cmd).ok_or_else(|| "не удалось запустить PowerShell".to_string())?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                "не удалось зарегистрировать задачу".to_string()
            } else {
                stderr
            });
        }
        // Stamped here rather than left to the relay: the answer has to be right
        // the moment the upgrade finishes, not a second later when the new process
        // gets around to writing it, or the menu redraws still saying "outdated".
        dns_forwarder::record_version();

        // Registering the task is not the same as the relay running. It is a
        // console process that exits 1 when it cannot bind 127.0.0.53:53, and the
        // previous one can still be holding the socket for a moment after
        // `stop_process()` returned - the task then sits at Ready with
        // LastTaskResult 1 and there is no relay, while this function has already
        // reported success. Observed exactly once, which is once more than a
        // silent one should happen.
        if wait_for_relay() {
            return Ok(());
        }
        // Say what the task scheduler knows: 0x80070002 = the exe was blocked,
        // 0x1 = it ran and exited, 0x41303 = it never ran.
        let mut last = last_task_result();

        // 0x41303 on a task that was just registered and started: the S4U
        // principal was accepted by Register-ScheduledTask and then never run -
        // Task Scheduler refuses a batch logon for the account (the right was
        // withdrawn, a policy changed; seen 2026-11-11 with even a one-line test
        // task, while an Interactive one ran at once, G93). The old principal is
        // the fallback the comment above promises, so it is used for this too,
        // not only when registering throws. Costs a console flash at logon.
        if last.as_deref() == Some("41303") {
            let cmd = format!(
                "Stop-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue; \
                 $a=New-ScheduledTaskAction -Execute '{exe}' -Argument '{flag}'; \
                 $t=New-ScheduledTaskTrigger -AtLogOn; \
                 $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries \
                      -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew \
                      -ExecutionTimeLimit ([TimeSpan]::Zero) \
                      -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1); \
                 Register-ScheduledTask -TaskName '{task}' -Action $a -Trigger $t \
                      -Settings $s -Description 'Antigravity Personal: локальный DNS-релей' \
                      -Force -ErrorAction Stop | Out-Null; \
                 Start-ScheduledTask -TaskName '{task}'",
                exe = dst.display(),
                flag = FORWARDER_FLAG,
                task = TASK_NAME
            );
            if powershell(&cmd).is_some_and(|o| o.status.success()) {
                if wait_for_relay() {
                    return Ok(());
                }
                last = last_task_result();
            }
        }
        Err(match last {
            Some(code) => format!(
                "задача создана, но релей не запустился (код задачи 0x{code}; подробности в forwarder.log)"
            ),
            None => "задача создана, но релей не запустился".to_string(),
        })
    }

    /// How long to give the relay to appear: about 18 s in all. A cold start of a
    /// fresh exe under antivirus can take well over the 3.6 s this used to allow.
    /// Waits for the relay process to appear after its task was started.
    fn wait_for_relay() -> bool {
        for attempt in 0..RELAY_START_TRIES {
            thread::sleep(RELAY_START_SETTLE);
            if is_running() {
                return true;
            }
            // Re-poke the task only twice, a few seconds apart: a cold first start
            // (antivirus scan of a fresh exe in ProgramData) is slow, and a start
            // request on top of a still-starting instance is ignored anyway.
            if attempt + 1 < RELAY_START_TRIES && attempt % 4 == 3 {
                powershell(&format!("Start-ScheduledTask -TaskName '{}'", TASK_NAME));
            }
        }
        false
    }

    /// The task's last result as hex digits, or `None` when it cannot be read.
    fn last_task_result() -> Option<String> {
        powershell(&format!(
            "'{{0:X}}' -f (Get-ScheduledTaskInfo -TaskName '{}').LastTaskResult",
            TASK_NAME
        ))
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
    }

    const RELAY_START_SETTLE: Duration = Duration::from_millis(1500);
    const RELAY_START_TRIES: usize = 12;

    /// Replaces `dst` with `src`, retrying while the old file is still held.
    ///
    /// Belt and braces on top of `stop_process`: whatever it is that holds the
    /// image open - antivirus reading it, the loader unmapping it - is transient,
    /// and a second of patience beats an upgrade that silently does not happen.
    fn copy_over(src: &Path, dst: &Path) -> Result<(), String> {
        let mut last = String::new();
        for attempt in 0..COPY_TRIES {
            match fs::copy(src, dst) {
                Ok(_) => return Ok(()),
                Err(e) => {
                    last = e.to_string();
                    if attempt + 1 < COPY_TRIES {
                        thread::sleep(STOP_SETTLE);
                    }
                }
            }
        }
        Err(format!("не скопировать exe: {}", last))
    }

    const COPY_TRIES: usize = 6;

    fn same_file_bytes(a: &Path, b: &Path) -> bool {
        match (fs::read(a), fs::read(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        }
    }

    /// True when the installed relay is byte for byte this build.
    ///
    /// Without this check an upgrade is a no-op: a task exists and a process is
    /// alive, so `ensure_running` would leave the *previous* exe installed. That
    /// is how a build that fixes a background bug would keep reproducing it - the
    /// running relay is still the old one.
    fn installed_copy_is_current() -> bool {
        match env::current_exe() {
            Ok(src) => same_file_bytes(&src, &installed_exe()),
            Err(_) => false,
        }
    }

    /// True when a relay is installed and it is an older generation than this build
    /// ships - the case the user has to be told about, because the relay keeps
    /// running from `%ProgramData%` across reboots and a newer unlocker on its own
    /// changes nothing about it.
    ///
    /// Deliberately two cheap filesystem calls and no PowerShell: the menu redraws
    /// around this, and `is_enabled()` costs a few hundred milliseconds. The exe
    /// being there is what makes "no version file" mean "a relay from before
    /// versioning" rather than "no relay at all".
    pub fn relay_is_outdated() -> bool {
        installed_exe().exists()
            && (dns_forwarder::installed_version() < dns_forwarder::RELAY_VERSION
                || dns_forwarder::installed_app_version().is_none_or(|v| {
                    crate::update::newer(&v, crate::update::current_version())
                }))
    }

    /// Brings the relay up, reinstalling it whenever the installed copy is not this
    /// build. Cheap when everything is already current, so the patch flow can call
    /// it every time.
    pub fn ensure_running() -> Result<(), String> {
        if is_enabled() && is_running() && installed_copy_is_current() {
            return remove_watchdog_task();
        }
        enable()?;
        crate::launch_guard::uninstall()?;
        remove_watchdog_task()
    }

    /// Puts this build in `%ProgramData%` for the watchdog task **without**
    /// starting the relay.
    ///
    /// Auto-patch is not the 400 bypass. It used to reach for `ensure_running`,
    /// which registered and started the relay, and a running relay is the bypass
    /// (it answers the gate hosts and writes the proxy variable) - so a user who
    /// switched on only «Автопатч» found «Снять ошибку 400» on as well. With the
    /// relay already wanted it is kept current the usual way; otherwise only the
    /// file is copied, and stamped so the copy does not read as an outdated relay.
    pub fn ensure_installed() -> Result<(), String> {
        // A running relay is the bypass, whatever the task query said: it is
        // replaced and restarted by `ensure_running`, never killed for a copy.
        // "Running" by its fresh record, not the image name: the watchdog runs
        // the same exe, and auto-patch alone must not switch the bypass on.
        let relay_alive = is_running() && crate::gate::read().is_some_and(|r| !r.is_stale());
        if is_enabled() || relay_alive {
            return ensure_running();
        }
        if installed_copy_is_current() {
            return Ok(());
        }
        let src = env::current_exe().map_err(|e| format!("не найден путь к exe: {}", e))?;
        let dir = install_dir();
        fs::create_dir_all(&dir).map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
        // An older watchdog may be running the copy about to be replaced.
        disable_watchdog();
        stop_process();
        copy_over(&src, &installed_exe())?;
        dns_forwarder::record_version();
        Ok(())
    }

    /// Registers a standalone watchdog only without a running relay. The relay
    /// already runs the same loop in-process; keeping both tasks duplicated work
    /// and could close/reopen the client twice for one update.
    ///
    /// Assumes the exe is already in `%ProgramData%` - the relay's `enable()` put
    /// it there, and menu 1 always runs the relay first. Best-effort by design: a
    /// failure here must not fail the patch (the relay's watchdog still covers the
    /// common case), so the caller treats an error as non-fatal.
    pub fn enable_watchdog() -> Result<(), String> {
        // The relay already owns a watchdog thread. A separate task is needed
        // only on a patch-only installation.
        if is_enabled() && is_running() && crate::gate::read().is_some_and(|r| !r.is_stale()) {
            return remove_watchdog_task();
        }
        let exe = installed_exe();
        if !exe.exists() {
            return Err("exe не установлен в %ProgramData%".to_string());
        }
        let _ = crate::launch_guard::uninstall();
        let cmd = format!(
            "Stop-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue; \
             $a=New-ScheduledTaskAction -Execute '{exe}' -Argument '{flag}'; \
             $t=New-ScheduledTaskTrigger -AtLogOn; \
             $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries \
                  -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew \
                  -ExecutionTimeLimit ([TimeSpan]::Zero) \
                  -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1); \
             $d='Antigravity Personal: сторож патча'; \
             try {{ \
               $p=New-ScheduledTaskPrincipal -UserId \"$env:USERDOMAIN\\$env:USERNAME\" \
                    -LogonType S4U -RunLevel Limited; \
               Register-ScheduledTask -TaskName '{task}' -Action $a -Trigger $t -Settings $s \
                    -Principal $p -Description $d -Force -ErrorAction Stop | Out-Null }} \
             catch {{ \
               Register-ScheduledTask -TaskName '{task}' -Action $a -Trigger $t -Settings $s \
                    -Description $d -Force -ErrorAction Stop | Out-Null }}; \
             Start-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue",
            exe = exe.display(),
            flag = WATCHDOG_FLAG,
            task = WATCHDOG_TASK_NAME
        );
        let out = powershell(&cmd).ok_or_else(|| "не удалось запустить PowerShell".to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    /// Removes the standalone watchdog task. `Stop-ScheduledTask` ends only this
    /// task's own process instance, so it does not disturb the relay (which shares
    /// the exe image name). Called by both undo paths alongside the relay teardown.
    fn remove_watchdog_task() -> Result<(), String> {
        let script = format!(
            "$ErrorActionPreference='Stop'; \
             $t=Get-ScheduledTask | Where-Object {{$_.TaskName -eq '{WATCHDOG_TASK_NAME}' -and $_.TaskPath -eq '\\'}}; \
             if ($t) {{ $t | Stop-ScheduledTask; $t | Unregister-ScheduledTask -Confirm:$false }}"
        );
        let out = powershell(&script).ok_or("watchdog removal timed out")?;
        if out.status.success() { Ok(()) } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    pub fn disable_watchdog() {
        if let Err(e) = crate::launch_guard::uninstall() {
            crate::watchdog::log(&format!("Could not remove Desktop launch guard: {e}"));
        }
        let cmd = format!(
            "Stop-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue; \
             Unregister-ScheduledTask -TaskName '{task}' -Confirm:$false -ErrorAction SilentlyContinue",
            task = WATCHDOG_TASK_NAME
        );
        powershell(&cmd);
    }

    pub fn disable() -> Result<(), String> {
        // Never remove the executable while Windows still redirects launches
        // to it. A failed registry operation must leave the helper available.
        crate::launch_guard::uninstall()?;
        let cmd = format!(
            "Stop-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue; \
             Unregister-ScheduledTask -TaskName '{task}' -Confirm:$false -ErrorAction SilentlyContinue",
            task = TASK_NAME
        );
        powershell(&cmd);
        stop_process();
        fs::remove_file(installed_exe()).ok();
        fs::remove_file(dns_forwarder::log_path()).ok();
        fs::remove_file(dns_forwarder::version_path()).ok();
        // Both only succeed while the directory is empty, which is what we want.
        fs::remove_dir(install_dir()).ok();
        fs::remove_dir(dns_forwarder::log_dir()).ok();
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A name nothing could have registered must read as absent — i.e. a
        /// non-zero exit from `schtasks` is "no such task", not "the query
        /// failed". Deterministic on any machine.
        #[test]
        fn a_task_that_cannot_exist_reads_as_absent() {
            assert!(!task_exists("AG Personal no-such-task 4f2b9c"));
        }

        /// Live: `schtasks` and PowerShell must give the same answer for the two
        /// real task names.
        ///
        /// The point of the swap is speed (35 ms against 830 ms, and it is asked
        /// twice per status refresh) and speed is only worth having if the answer
        /// is the same one — a reader that silently says "no task" would draw both
        /// switches off on a machine where they are on. Ignored because it can
        /// only assert anything on a machine that has actually installed the
        /// relay:
        ///
        ///     cargo test schtasks_and_powershell_agree -- --ignored --nocapture
        #[test]
        #[ignore = "needs the relay/watchdog tasks registered on this machine"]
        fn schtasks_and_powershell_agree_about_the_tasks() {
            for name in [TASK_NAME, WATCHDOG_TASK_NAME] {
                let via_ps = powershell(&format!(
                    "if (Get-ScheduledTask -TaskName '{}' -ErrorAction SilentlyContinue) \
                     {{ 'yes' }} else {{ 'no' }}",
                    name
                ))
                .map_or(false, |o| {
                    String::from_utf8_lossy(&o.stdout).trim() == "yes"
                });
                let via_schtasks = task_exists(name);
                println!("{name}: schtasks={via_schtasks} powershell={via_ps}");
                assert_eq!(via_schtasks, via_ps, "readers disagree about {name}");
            }
        }

        /// The exe must not sit under the user profile: a scheduled task cannot
        /// launch anything from there on a machine with anti-persistence
        /// heuristics.
        #[test]
        fn the_relay_is_installed_outside_the_user_profile() {
            let exe = installed_exe();
            assert_eq!(exe.parent(), Some(install_dir().as_path()));

            let program_data = env::var("ProgramData").unwrap_or_default();
            assert!(!program_data.is_empty());
            assert!(exe.starts_with(&program_data), "got {}", exe.display());

            if let Ok(local) = env::var("LOCALAPPDATA") {
                assert!(
                    !exe.starts_with(&local),
                    "the task would refuse to start it"
                );
            }
        }

        /// The upgrade path depends on spotting a stale installed copy.
        #[test]
        fn a_differing_installed_copy_is_detected() {
            let dir = env::temp_dir().join("ag_relay_copy_test");
            fs::create_dir_all(&dir).expect("temp dir");
            let (a, b) = (dir.join("a.bin"), dir.join("b.bin"));

            fs::write(&a, b"build-one").unwrap();
            fs::write(&b, b"build-one").unwrap();
            assert!(
                same_file_bytes(&a, &b),
                "identical files must compare equal"
            );

            fs::write(&b, b"build-two").unwrap();
            assert!(!same_file_bytes(&a, &b), "a new build must be spotted");

            // A missing installation counts as "not current", so it gets installed.
            assert!(!same_file_bytes(&a, &dir.join("nothing-here.bin")));

            fs::remove_dir_all(&dir).ok();
        }

        /// The log goes the other way round - the relay runs unelevated and cannot
        /// write next to an exe an administrator installed.
        #[test]
        fn the_log_stays_in_the_user_profile() {
            let log = dns_forwarder::log_path();
            let local = env::var("LOCALAPPDATA").unwrap_or_default();
            assert!(!local.is_empty());
            assert!(log.starts_with(&local), "got {}", log.display());
            assert_eq!(log.parent(), Some(dns_forwarder::log_dir().as_path()));
            assert_ne!(log.parent(), Some(install_dir().as_path()));
        }
    }

    /// After an in-place update: the service and auto-patch onto this build.
    /// Needs an administrator, like every service change here; without one the
    /// window's «Служба обхода устарела» card offers the repair.
    pub fn refresh_after_update() -> Result<(), String> {
        if is_enabled() {
            ensure_running()?;
        }
        if is_watchdog_enabled() {
            enable_watchdog()?;
        }
        Ok(())
    }

    /// Only the macOS agents changed shape.
    pub fn migrate_legacy() {}
}

// Linux: phase 2 is the **proxy route**, not the DNS relay. This runs the local
// CONNECT proxy (`proxy::run`, via `--proxy`) as a systemd **user** unit - no
// root, no `:53` listener, so systemd-resolved is never touched. The DNS relay
// (phase 5) would be a separate, privileged story; this is deliberately the
// unprivileged half that already lifts the region gate through a permitted exit.
#[cfg(not(target_os = "windows"))]
mod unix_impl {
    use std::fs;
    use std::path::PathBuf;
    #[cfg(not(target_os = "macos"))]
    use std::process::Command;

    use super::{PROXY_FLAG, WATCHDOG_FLAG};

    #[cfg(not(target_os = "macos"))]
    const UNIT_NAME: &str = "ag-unlocker-proxy.service";
    #[cfg(not(target_os = "macos"))]
    const WATCHDOG_UNIT_NAME: &str = "ag-unlocker-watchdog.service";

    fn home() -> String {
        std::env::var("HOME").unwrap_or_default()
    }

    fn xdg(var: &str, default_suffix: &str) -> PathBuf {
        let base = std::env::var(var)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{}/{}", home(), default_suffix));
        PathBuf::from(base)
    }

    /// The proxy's own copy of the exe, under the XDG data dir - a user unit needs
    /// no root, so unlike Windows there is no `%ProgramData%` anti-persistence
    /// dance.
    pub fn install_dir() -> PathBuf {
        xdg("XDG_DATA_HOME", ".local/share").join("agunlocker")
    }

    #[cfg(not(target_os = "macos"))]
    pub fn installed_exe() -> PathBuf {
        install_dir().join("ag_proxy")
    }

    /// macOS: «Объекты входа» in System Settings names a background item by
    /// its executable's file name, so the service's copy carries the app's
    /// name instead of `ag_proxy`. (The icon stays the generic one: macOS draws
    /// an app's own only for a Developer ID signature.)
    #[cfg(target_os = "macos")]
    const SERVICE_BUNDLE: &str = "Antigravity Personal.app";
    #[cfg(target_os = "macos")]
    const SERVICE_EXE: &str = "Antigravity Personal";

    #[cfg(target_os = "macos")]
    pub fn installed_exe() -> PathBuf {
        install_dir()
            .join(SERVICE_BUNDLE)
            .join("Contents/MacOS")
            .join(SERVICE_EXE)
    }

    /// The bare `ag_proxy` the agents ran before the copy became a bundle.
    #[cfg(target_os = "macos")]
    fn legacy_exe() -> PathBuf {
        install_dir().join("ag_proxy")
    }

    #[cfg(not(target_os = "macos"))]
    fn unit_path() -> PathBuf {
        xdg("XDG_CONFIG_HOME", ".config")
            .join("systemd/user")
            .join(UNIT_NAME)
    }

    #[cfg(not(target_os = "macos"))]
    fn watchdog_unit_path() -> PathBuf {
        xdg("XDG_CONFIG_HOME", ".config")
            .join("systemd/user")
            .join(WATCHDOG_UNIT_NAME)
    }

    /// Runs `systemctl --user ...`; true on success. Best-effort: a machine
    /// without a user systemd manager (rare on a desktop) just fails the enable.
    #[cfg(not(target_os = "macos"))]
    fn systemctl(args: &[&str]) -> bool {
        Command::new("systemctl")
            .arg("--user")
            .args(args)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// The unit file existing is what "enabled" means here.
    #[cfg(not(target_os = "macos"))]
    pub fn is_enabled() -> bool {
        unit_path().exists()
    }

    /// The auto-patch watcher is a user unit of its own, beside the proxy's: the
    /// switch must be able to stand without the 400 bypass (it is the whole
    /// reason `ensure_installed` exists), and an update that replaces
    /// `language_server` under a running Antigravity is as real here as on
    /// Windows. The unit file existing is what "enabled" means, as for the proxy.
    #[cfg(not(target_os = "macos"))]
    pub fn is_watchdog_enabled() -> bool {
        watchdog_unit_path().exists()
    }

    #[cfg(not(target_os = "macos"))]
    pub fn is_running() -> bool {
        Command::new("systemctl")
            .args(["--user", "is-active", "--quiet", UNIT_NAME])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// No versioned relay on Linux, so nothing to call outdated.
    pub fn relay_is_outdated() -> bool {
        false
    }

    /// Installs the exe under the XDG data dir, writes a systemd **user** unit that
    /// runs it with `--proxy`, and starts it. No root: `systemctl --user` targets
    /// the caller's own session manager, which is why the whole Linux flow runs
    /// unprivileged (and "Run as a Program" works without a password prompt).
    #[cfg(not(target_os = "macos"))]
    pub fn ensure_running() -> Result<(), String> {
        let replaced = install_copy()?;

        let up = unit_path();
        if let Some(p) = up.parent() {
            fs::create_dir_all(p).map_err(|e| format!("не создать {}: {}", p.display(), e))?;
        }
        // The window finds the service's `gate.json` through `log_dir()`, which
        // follows `XDG_DATA_HOME`. The systemd user manager does not always carry
        // the desktop session's value, and a service writing into a different
        // directory than the window reads leaves the card on «Служба запускается»
        // for good - so the unit is given the directory the window uses.
        let unit = unit_text("Antigravity Personal local proxy", PROXY_FLAG);
        // A unit from an older build lacks the data-dir line; running on under
        // it keeps the service writing where the window does not look.
        let unit_changed = fs::read_to_string(&up).map_or(true, |old| old != unit);
        fs::write(&up, unit).map_err(|e| format!("не записать юнит: {}", e))?;

        systemctl(&["daemon-reload"]);
        if !systemctl(&["enable", "--now", UNIT_NAME]) {
            return Err("не удалось запустить systemd-юнит (systemctl --user)".to_string());
        }
        // `enable --now` leaves a unit that is already running alone, so a copy
        // just replaced would sit unused until the next login.
        if (replaced || unit_changed) && !systemctl(&["restart", UNIT_NAME]) {
            return Err(
                "новая версия прокси записана, но служба не перезапустилась (systemctl --user)"
                    .to_string(),
            );
        }
        // The watcher runs the same copy: left on the old inode it would keep
        // the previous version's patch routines until the next login.
        if replaced && is_watchdog_enabled() {
            systemctl(&["restart", WATCHDOG_UNIT_NAME]);
        }
        Ok(())
    }

    /// A user unit running the installed copy with `flag`.
    #[cfg(not(target_os = "macos"))]
    fn unit_text(description: &str, flag: &str) -> String {
        let data_home = crate::dns_forwarder::log_dir()
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%");
        format!(
            "[Unit]\n\
             Description={description}\n\
             After=default.target\n\n\
             [Service]\n\
             Environment=\"XDG_DATA_HOME={data_home}\"\n\
             ExecStart={exe} {flag}\n\
             Restart=on-failure\n\
             RestartSec=5\n\n\
             [Install]\n\
             WantedBy=default.target\n",
            exe = installed_exe().display(),
        )
    }

    /// Puts this exe where the units run it from. True when the copy on disk
    /// changed (a unit already running it then has to be restarted).
    #[cfg(not(target_os = "macos"))]
    fn install_copy() -> Result<bool, String> {
        let src = std::env::current_exe().map_err(|e| format!("нет пути к exe: {}", e))?;
        let dir = install_dir();
        let exe = installed_exe();
        fs::create_dir_all(&dir).map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
        // Copy self so the unit survives the download folder being moved/removed.
        //
        // Never *over* the installed copy: Linux will not open a file a process
        // is executing for writing - ETXTBSY, «Text file busy (os error 26)» -
        // and that is exactly the state every upgrade finds, the previous
        // version's unit being up. A new file beside it renamed over the name is
        // allowed: the running process keeps the old inode, the name now points at
        // the new one, and the restart below starts it. Skipped when the bytes are
        // already the same, so switching the bypass on again does not cut the
        // tunnels a running proxy is carrying.
        let replaced = src != exe && !same_contents(&src, &exe);
        if replaced {
            use std::os::unix::fs::PermissionsExt;
            let fresh = dir.join(".ag_proxy.new");
            fs::copy(&src, &fresh).map_err(|e| format!("копия exe: {}", e))?;
            let _ = fs::set_permissions(&fresh, fs::Permissions::from_mode(0o755));
            // A copy of a browser download keeps its quarantine flag, and
            // launchd would then be refused the binary by Gatekeeper.
            #[cfg(target_os = "macos")]
            crate::macos::strip_quarantine(&fresh);
            fs::rename(&fresh, &exe).map_err(|e| {
                let _ = fs::remove_file(&fresh);
                format!("замена exe: {}", e)
            })?;
        }
        Ok(replaced)
    }

    /// macOS: the whole bundle this exe runs from (Info.plist, icon, seal),
    /// copied with `ditto` beside the old one and swapped in by rename, so a
    /// running service keeps its files until the restart. Outside a bundle (a
    /// `cargo run` build) a minimal one is made around the bare binary.
    #[cfg(target_os = "macos")]
    fn install_copy() -> Result<bool, String> {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        let src = std::env::current_exe().map_err(|e| format!("нет пути к exe: {}", e))?;
        let dir = install_dir();
        let exe = installed_exe();
        fs::create_dir_all(&dir).map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
        // Spotlight and Launchpad must not list the service as a second app.
        let _ = fs::write(dir.join(".metadata_never_index"), b"");
        if src == exe {
            return Ok(false);
        }
        // The copy is signed anew, so its bytes are not the source's: what it
        // was made from is kept beside it.
        let made_from = dir.join("relay.source");
        let source = {
            use std::hash::{Hash, Hasher};
            let bytes = fs::read(&src).map_err(|e| format!("копия exe: {}", e))?;
            let mut h = std::collections::hash_map::DefaultHasher::new();
            bytes.hash(&mut h);
            format!("{:016x}", h.finish())
        };
        if exe.is_file() && fs::read_to_string(&made_from).is_ok_and(|s| s == source) {
            return Ok(false);
        }
        let fresh = dir.join(".bundle.new");
        let _ = fs::remove_dir_all(&fresh);
        let src_bundle = src
            .parent()
            .and_then(|m| m.parent())
            .and_then(|c| c.parent())
            .filter(|b| b.extension().is_some_and(|e| e == "app"))
            .filter(|b| b.join("Contents/Info.plist").is_file());
        match src_bundle {
            Some(b) => {
                let ok = Command::new("/usr/bin/ditto")
                    .arg(b)
                    .arg(&fresh)
                    .status()
                    .is_ok_and(|s| s.success());
                if !ok {
                    let _ = fs::remove_dir_all(&fresh);
                    return Err("копия приложения (ditto) не удалась".to_string());
                }
                let name = src.file_name().unwrap_or_default();
                let macos = fresh.join("Contents/MacOS");
                fs::rename(macos.join(name), macos.join(SERVICE_EXE))
                    .map_err(|e| format!("копия exe: {}", e))?;
            }
            None => {
                let macos = fresh.join("Contents/MacOS");
                fs::create_dir_all(&macos).map_err(|e| format!("копия exe: {}", e))?;
                fs::copy(&src, macos.join(SERVICE_EXE)).map_err(|e| format!("копия exe: {}", e))?;
                let _ = fs::write(
                    fresh.join("Contents/Info.plist"),
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                     <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
                     \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                     <plist version=\"1.0\"><dict>\
                     <key>CFBundleExecutable</key><string>Antigravity Personal</string>\
                     <key>CFBundleIdentifier</key><string>local.antigravity.personal</string>\
                     <key>CFBundleName</key><string>Antigravity Personal</string>\
                     <key>CFBundlePackageType</key><string>APPL</string>\
                     </dict></plist>\n",
                );
            }
        }
        let _ = fs::set_permissions(
            fresh.join("Contents/MacOS").join(SERVICE_EXE),
            fs::Permissions::from_mode(0o755),
        );
        // A copy of a browser download keeps its quarantine flag, and launchd
        // would then be refused the binary by Gatekeeper.
        crate::macos::strip_quarantine(&fresh);
        crate::macos::sign_service_copy(&fresh, SERVICE_EXE)?;
        let target = dir.join(SERVICE_BUNDLE);
        let old = dir.join(".bundle.old");
        let _ = fs::remove_dir_all(&old);
        if target.exists() {
            fs::rename(&target, &old).map_err(|e| format!("замена копии: {}", e))?;
        }
        if let Err(e) = fs::rename(&fresh, &target) {
            let _ = fs::rename(&old, &target);
            let _ = fs::remove_dir_all(&fresh);
            return Err(format!("замена копии: {}", e));
        }
        let _ = fs::remove_dir_all(&old);
        let _ = fs::write(&made_from, source);
        Ok(true)
    }

    /// Whether two files hold the same bytes. Unreadable counts as different, so
    /// the copy is attempted and says what went wrong.
    #[cfg(not(target_os = "macos"))]
    fn same_contents(a: &std::path::Path, b: &std::path::Path) -> bool {
        match (fs::metadata(a), fs::metadata(b)) {
            (Ok(ma), Ok(mb)) if ma.len() == mb.len() => {}
            _ => return false,
        }
        match (fs::read(a), fs::read(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn enable() -> Result<(), String> {
        ensure_running()?;
        let _ = systemctl(&["restart", UNIT_NAME]);
        Ok(())
    }

    /// Writes the watcher's user unit and starts it. Only the file and the unit:
    /// the proxy unit is not touched, so auto-patch on its own never switches the
    /// 400 bypass on.
    #[cfg(not(target_os = "macos"))]
    pub fn enable_watchdog() -> Result<(), String> {
        let replaced = install_copy()?;
        let up = watchdog_unit_path();
        if let Some(p) = up.parent() {
            fs::create_dir_all(p).map_err(|e| format!("не создать {}: {}", p.display(), e))?;
        }
        let unit = unit_text("Antigravity Personal auto-patch", WATCHDOG_FLAG);
        let unit_changed = fs::read_to_string(&up).map_or(true, |old| old != unit);
        fs::write(&up, unit).map_err(|e| format!("не записать юнит: {}", e))?;
        systemctl(&["daemon-reload"]);
        if !systemctl(&["enable", "--now", WATCHDOG_UNIT_NAME]) {
            return Err("не удалось запустить systemd-юнит (systemctl --user)".to_string());
        }
        if (replaced || unit_changed) && !systemctl(&["restart", WATCHDOG_UNIT_NAME]) {
            return Err(
                "автопатч записан, но служба не перезапустилась (systemctl --user)".to_string(),
            );
        }
        Ok(())
    }

    /// The copy the units run from has to be there before either of them starts.
    /// Starting the proxy here would switch the 400 bypass on behind the user's
    /// back, so this is only the file.
    #[cfg(not(target_os = "macos"))]
    pub fn ensure_installed() -> Result<(), String> {
        install_copy().map(|_| ())
    }

    /// macOS: the one agent puts the copy in place itself when it is (re)written,
    /// so it can tell a replaced copy and restart onto it.
    #[cfg(target_os = "macos")]
    pub fn ensure_installed() -> Result<(), String> {
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    pub fn disable_watchdog() {
        systemctl(&["disable", "--now", WATCHDOG_UNIT_NAME]);
        let _ = fs::remove_file(watchdog_unit_path());
        systemctl(&["daemon-reload"]);
    }

    /// Stops and removes the user unit and the installed copy. Quiet success even
    /// when nothing was installed, so the undo menus never error.
    #[cfg(not(target_os = "macos"))]
    pub fn disable() -> Result<(), String> {
        systemctl(&["disable", "--now", UNIT_NAME]);
        let _ = fs::remove_file(unit_path());
        systemctl(&["daemon-reload"]);
        // The watcher runs the same copy: while its unit is there the file stays.
        if !is_watchdog_enabled() {
            let _ = fs::remove_file(installed_exe());
            let _ = fs::remove_dir(install_dir());
        }
        Ok(())
    }

    // ---- macOS: one launchd user agent for both jobs. It runs the relay
    // (`--proxy`), the auto-patch watcher (`--watchdog`) or both in one process,
    // as its arguments say; those arguments are the state. Two agents of one
    // binary showed in «Объекты входа» as two identical `ag_proxy` items.

    #[cfg(target_os = "macos")]
    const PROXY_LABEL: &str = "com.agunlocker.proxy";
    /// The watcher's own agent before it moved into the proxy's.
    #[cfg(target_os = "macos")]
    const LEGACY_WATCHDOG_LABEL: &str = "com.agunlocker.watchdog";

    /// The agent's plist: the installed copy with `flags`, kept alive, with the
    /// data dir the window reads (`log_dir()` follows `XDG_DATA_HOME`, which
    /// launchd does not carry).
    #[cfg(target_os = "macos")]
    fn agent_text(flags: &[&str]) -> String {
        let data_home = crate::dns_forwarder::log_dir()
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let mut args = vec![installed_exe().display().to_string()];
        args.extend(flags.iter().map(|f| f.to_string()));
        crate::macos::agent_plist(PROXY_LABEL, &args, &[("XDG_DATA_HOME", data_home)], true)
    }

    #[cfg(target_os = "macos")]
    fn agent_runs(flag: &str) -> bool {
        fs::read_to_string(crate::macos::agent_plist_path(PROXY_LABEL))
            .is_ok_and(|t| t.contains(&format!("<string>{flag}</string>")))
    }

    #[cfg(target_os = "macos")]
    pub fn is_enabled() -> bool {
        agent_runs(PROXY_FLAG)
    }

    #[cfg(target_os = "macos")]
    pub fn is_watchdog_enabled() -> bool {
        agent_runs(WATCHDOG_FLAG) || crate::macos::agent_exists(LEGACY_WATCHDOG_LABEL)
    }

    #[cfg(target_os = "macos")]
    pub fn is_running() -> bool {
        is_enabled() && crate::macos::agent_is_running(PROXY_LABEL)
    }

    /// Writes the one agent for what is wanted and loads it; with nothing
    /// wanted, removes it and the copy. A changed plist is reloaded by
    /// `agent_install`; a replaced copy under an unchanged plist needs a
    /// kickstart to leave the old binary.
    #[cfg(target_os = "macos")]
    fn apply(relay: bool, watchdog: bool) -> Result<(), String> {
        crate::macos::agent_remove(LEGACY_WATCHDOG_LABEL);
        if !relay && !watchdog {
            crate::macos::agent_remove(PROXY_LABEL);
            let _ = fs::remove_dir_all(install_dir().join(SERVICE_BUNDLE));
            let _ = fs::remove_file(legacy_exe());
            let _ = fs::remove_file(install_dir().join(".metadata_never_index"));
            let _ = fs::remove_dir(install_dir());
            return Ok(());
        }
        let replaced = install_copy()?;
        let mut flags = Vec::new();
        if relay {
            flags.push(PROXY_FLAG);
        }
        if watchdog {
            flags.push(WATCHDOG_FLAG);
        }
        let changed = crate::macos::agent_install(PROXY_LABEL, &agent_text(&flags))?;
        let _ = fs::remove_file(legacy_exe());
        if replaced && !changed && !crate::macos::agent_restart(PROXY_LABEL) {
            return Err(
                "новая версия службы записана, но служба не перезапустилась (launchctl)"
                    .to_string(),
            );
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub fn ensure_running() -> Result<(), String> {
        apply(true, is_watchdog_enabled())
    }

    #[cfg(target_os = "macos")]
    pub fn enable() -> Result<(), String> {
        ensure_running()?;
        let _ = crate::macos::agent_restart(PROXY_LABEL);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub fn enable_watchdog() -> Result<(), String> {
        apply(is_enabled(), true)
    }

    #[cfg(target_os = "macos")]
    pub fn disable_watchdog() {
        let _ = apply(is_enabled(), false);
    }

    #[cfg(target_os = "macos")]
    pub fn disable() -> Result<(), String> {
        apply(false, is_watchdog_enabled())
    }

    /// After an in-place update: the agent onto this build.
    #[cfg(target_os = "macos")]
    pub fn refresh_after_update() -> Result<(), String> {
        if is_enabled() || is_watchdog_enabled() {
            apply(is_enabled(), is_watchdog_enabled())?;
            crate::macos::agent_restart(PROXY_LABEL);
        }
        Ok(())
    }

    /// Folds the two agents of older builds (relay and watcher, each running a
    /// bare `ag_proxy`) into the one bundle-backed agent. Quiet when there is
    /// nothing old.
    #[cfg(target_os = "macos")]
    pub fn migrate_legacy() {
        crate::macos::migrate_env_agent(&[crate::endpoint::PROXY_ENV_VAR]);
        let old_watchdog = crate::macos::agent_exists(LEGACY_WATCHDOG_LABEL);
        let old_copy = !agent_runs(&installed_exe().display().to_string())
            && (is_enabled() || agent_runs(WATCHDOG_FLAG));
        if old_watchdog || old_copy {
            let _ = apply(is_enabled(), is_watchdog_enabled());
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn migrate_legacy() {}

    #[cfg(not(target_os = "macos"))]
    pub fn refresh_after_update() -> Result<(), String> {
        if is_enabled() {
            ensure_running()?;
        }
        Ok(())
    }
}
