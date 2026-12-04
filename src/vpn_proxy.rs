//! A VPN client that works as a **system proxy** rather than a tunnel.
//!
//! Throne, v2rayN, Hiddify, Clash and their kin start in "system proxy" mode
//! by default: no adapter, no route, only a loopback listener (Throne:
//! `127.0.0.1:2080`) written into the system's proxy settings. The routing
//! table shows nothing, so the tunnel check never saw a VPN, and with
//! third-party services off the window said «Нужен VPN или свой прокси»
//! while the VPN was on. Field report 2026-12-05, Throne on Windows.
//!
//! What this reads is the system setting itself - WinINet on Windows,
//! `scutil --proxy` on macOS - and only a proxy on this machine's loopback
//! counts: that is a VPN client's front door. A proxy on another host is a
//! corporate or user choice, not a VPN, and the user's own proxy has its own
//! field. The `Vpn` route uses the tunnel when one is up and this otherwise.

use crate::upstream::Upstream;
use std::sync::Mutex;

static CURRENT: Mutex<Option<Upstream>> = Mutex::new(None);

/// The VPN client's proxy as last read, if there is one.
pub fn current() -> Option<Upstream> {
    CURRENT.lock().ok().and_then(|c| c.clone())
}

/// Reads the system setting again. `true` when the answer changed.
pub fn refresh() -> bool {
    let now = read_system();
    match CURRENT.lock() {
        Ok(mut c) if *c != now => {
            *c = now;
            true
        }
        _ => false,
    }
}

/// WinINet's own setting, the one the system tray toggles: `ProxyEnable` and
/// `ProxyServer` under the user's `Internet Settings`. `reg.exe`, not
/// PowerShell: this runs on every warm pass and should cost milliseconds.
#[cfg(target_os = "windows")]
fn read_system() -> Option<Upstream> {
    use std::process::Command;
    let mut cmd = Command::new("reg");
    cmd.args([
        "query",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
    ]);
    let out = crate::utils::bounded_output(
        crate::utils::no_window(&mut cmd),
        std::time::Duration::from_secs(5),
    )?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut enabled = false;
    let mut server = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        match (parts.next(), parts.next(), parts.next()) {
            (Some("ProxyEnable"), Some(_), Some(v)) => {
                enabled = u32::from_str_radix(v.trim_start_matches("0x"), 16).unwrap_or(0) != 0;
            }
            (Some("ProxyServer"), Some(_), Some(v)) => server = Some(v.to_string()),
            _ => {}
        }
    }
    if !enabled {
        return None;
    }
    from_setting(&server?)
}

/// The HTTPS proxy of the primary service, as `scutil --proxy` prints it.
#[cfg(target_os = "macos")]
fn read_system() -> Option<Upstream> {
    use std::process::Command;
    let out = crate::utils::bounded_output(
        Command::new("/usr/sbin/scutil").arg("--proxy"),
        std::time::Duration::from_secs(5),
    )?;
    let text = String::from_utf8_lossy(&out.stdout);
    let field = |name: &str| {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim() == name).then(|| v.trim().to_string())
        })
    };
    if field("HTTPSEnable").as_deref() != Some("1") {
        return None;
    }
    from_setting(&format!("{}:{}", field("HTTPSProxy")?, field("HTTPSPort")?))
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn read_system() -> Option<Upstream> {
    None
}

/// One proxy setting as the system stores it: `127.0.0.1:2080`, or the
/// per-protocol form `http=127.0.0.1:2080;https=127.0.0.1:2080;socks=…`. The
/// HTTPS entry first, then HTTP; a SOCKS-only setting is not something an
/// HTTP CONNECT can talk to. `None` for anything not on loopback.
pub fn from_setting(raw: &str) -> Option<Upstream> {
    let raw = raw.trim();
    let pick = if raw.contains('=') {
        let entry = |scheme: &str| {
            raw.split(';').find_map(|e| {
                let (k, v) = e.split_once('=')?;
                k.trim().eq_ignore_ascii_case(scheme).then(|| v.trim())
            })
        };
        entry("https").or_else(|| entry("http"))?
    } else {
        raw.split(';').next()?.trim()
    };
    let up = crate::upstream::parse(pick).ok()?;
    if up.auth.is_some() || !is_loopback(&up.host) {
        return None;
    }
    Some(up)
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(raw: &str) -> Option<String> {
        from_setting(raw).map(|u| format!("{}:{}", u.host, u.port))
    }

    #[test]
    fn a_vpn_clients_plain_setting_is_read() {
        assert_eq!(addr("127.0.0.1:2080").as_deref(), Some("127.0.0.1:2080"));
        assert_eq!(addr(" localhost:10809 ").as_deref(), Some("localhost:10809"));
        assert_eq!(addr("http://127.0.0.1:7890").as_deref(), Some("127.0.0.1:7890"));
    }

    #[test]
    fn the_per_protocol_form_takes_https_then_http_and_never_socks() {
        assert_eq!(
            addr("http=127.0.0.1:1;https=127.0.0.1:2;socks=127.0.0.1:3").as_deref(),
            Some("127.0.0.1:2")
        );
        assert_eq!(addr("http=127.0.0.1:1;socks=127.0.0.1:3").as_deref(), Some("127.0.0.1:1"));
        assert_eq!(addr("socks=127.0.0.1:3"), None);
    }

    #[test]
    fn a_proxy_elsewhere_is_not_a_vpn_client() {
        assert_eq!(addr("proxy.corp.local:3128"), None);
        assert_eq!(addr("10.0.0.5:8080"), None);
        assert_eq!(addr(""), None);
    }
}
