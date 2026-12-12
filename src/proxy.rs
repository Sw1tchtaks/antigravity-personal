use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection};

use crate::routes;
use crate::upstream;
use crate::utils::no_window;

// The fallback route: unblock the traffic instead of the name.
//
// The DNS layer can only help with a name some provider still substitutes, and
// it cannot help with how slow that provider's proxy is. `cloudcode-pa` is
// substituted by nobody (S9), and `daily-cloudcode-pa` only by geohide, which
// has been measured taking 1.4-14.8 s over a TLS handshake xbox does in 249 ms
// (P6). So this is a second route, working at the traffic level rather than at
// the name.
//
// It is a loopback CONNECT proxy and nothing else. A gate host goes through the
// authenticated relay in the private `relay` module - a CONNECT tunnel whose TLS
// stays end to end with Google, so no certificate of ours is anywhere near it.
// Everything else, *including* every other `*.googleapis.com`, is a raw byte
// tunnel: sign-in, token refresh and every other program on the machine keep
// exactly the TLS they had before this tool existed.
//
// It used to terminate the client's TLS with a CA generated on this machine and
// carry blocked names in under an SNI the unblock proxies accept - they are
// SNI-whitelisted forwarders (N13), but Google's frontend routes
// `*.googleapis.com` on the HTTP **Host** header, so a carrier SNI reaches the
// right backend. That whole route is gone: the relay reaches the same backends
// with no CA at all, and intercepting the rest black-screened the Desktop app
// with `BadCertificate`. The CA helpers below survive for one purpose - removing
// a certificate an older version installed. Measurements: kb/dns.md.

/// Loopback only. The port is stable because the proxy variable is a static
/// string in the user's environment - an ephemeral port would need rewriting on
/// every relay start, and would be wrong for any process that read it earlier.
pub const LISTEN_IP: &str = "127.0.0.1";
/// The port the proxy starts on, and keeps for as long as it can have it.
pub const DEFAULT_PORT: u16 = 53129;
/// Where it moves when it cannot (P26). 53129 is inside Windows' dynamic range
/// (49152-65535), which is where Hyper-V, WSL 2 and Docker reserve ports and
/// where every outgoing connection borrows one; these sit below it, where
/// neither happens on a default Windows.
const FALLBACK_PORTS: [u16; 6] = [43129, 44129, 45129, 46129, 47129, 48129];

/// The port this process bound, 0 until it has (the relay's own answer).
static PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

/// The file the relay records a moved port in, beside `settings.json` - the one
/// place the window (another process, as the same user) and the relay agree on.
/// Absent while the proxy is on `DEFAULT_PORT`.
fn port_file() -> PathBuf {
    crate::dns_forwarder::log_dir().join("proxy_port")
}

/// The port the local proxy listens on: the one this process bound, else the
/// one the relay recorded, else the default. Everything that names the proxy -
/// the variable, the door's hop, the egress probe - asks this.
pub fn port() -> u16 {
    match PORT.load(std::sync::atomic::Ordering::Relaxed) {
        0 => fs::read_to_string(port_file())
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .filter(|p| *p != 0)
            .unwrap_or(DEFAULT_PORT),
        p => p,
    }
}

/// Takes `port` as this machine's, in this process and on disk.
fn adopt(port: u16) {
    PORT.store(port, std::sync::atomic::Ordering::Relaxed);
    // Never from a test: the file is the real user's, and the relay reads it.
    if cfg!(test) {
        return;
    }
    if port == DEFAULT_PORT {
        fs::remove_file(port_file()).ok();
    } else {
        let path = port_file();
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).ok();
        }
        fs::write(path, port.to_string()).ok();
    }
}

/// The URL the variable held before any move - still ours, never a foreign
/// proxy to stand aside for (`endpoint::is_ours_on_any_port`).
pub fn default_url() -> String {
    format!("http://{}:{}", LISTEN_IP, DEFAULT_PORT)
}

/// Common name of the certificate authority older versions generated on this
/// machine. Nothing creates one any more; the name is kept so the three helpers
/// below can find and remove one that is still installed.
const CA_NAME: &str = "AG Personal local CA";

// The fast relay route's whole method - host, CONNECT-with-credential logic and
// the credential itself - lives in the gitignored `src/relay.rs`, compiled in
// only under `cfg(relay)` (set by build.rs when that file and `.relay_key` are
// both present). A build from the public source has neither, compiles the stub
// below, and runs the DNS route. `relay_available()` is the only symbol the rest
// of the crate needs; everything else stays private to that module.
#[cfg(relay)]
#[path = "relay.rs"]
mod relay;
// `relay_available` is used inside this module (`relay::relay_available()`); it is
// no longer re-exported because 2.11.0_1 stopped turning the carrier on from
// `main` by default (kb/rivals.md). `#[allow(unused_imports)]` keeps the stub
// build (cfg(not(relay))) honest without a second cfg arm.
#[cfg(relay)]
pub use relay::{note_answer as note_relay_answer, probe_relay, relay_is_benched};

#[cfg(not(relay))]
pub fn relay_available() -> bool {
    false
}

/// No relay route to check in a build that has no relay module.
#[cfg(not(relay))]
pub fn probe_relay() {}

#[cfg(not(relay))]
pub fn relay_is_benched() -> bool {
    false
}

/// No relay route to credit in a build that has no relay module.
#[cfg(not(relay))]
pub fn note_relay_answer() {}

// The built-in exits - third-party CONNECT proxies that already egress in a
// permitted region - live in the gitignored `src/exits.rs` with their address
// list in `.exits`, compiled in only under `cfg(exits)`. Same arrangement as the
// relay, for a different reason: the method here is not secret (it is the plain
// CONNECT `upstream.rs` already speaks in public source), the addresses are, and
// only because naming somebody else's free proxy in a public repository is how it
// stops being one.
#[cfg(exits)]
#[path = "exits.rs"]
mod exits;
#[cfg(exits)]
pub use exits::probe_health as probe_exits;

/// No built-in exits to check in a build that has no exits module.
#[cfg(not(exits))]
pub fn probe_exits() {}

/// The built-in exits' addresses, for the window to show (owner, 2.31.0). Empty
/// in a build without them.
#[cfg(exits)]
pub fn exit_addresses() -> Vec<String> {
    exits::addresses()
}

#[cfg(not(exits))]
pub fn exit_addresses() -> Vec<String> {
    Vec::new()
}

// The byte pump's timings, the upstream handshake and `would_block` below are
// the primitives the private relay module is built on, and its only users. A
// public build has no such module, so each is marked dead-code-allowed under
// `cfg(not(relay))` - a clone should compile without a wall of warnings, and
// silencing them one by one is honest about *why* they look unused.

/// How long the byte pump sleeps when both directions are idle. It starts at the
/// minimum and doubles to the maximum, so an active connection never sleeps and
/// an idle one costs a wakeup every 50 ms.
#[cfg_attr(not(relay), allow(dead_code))]
pub(crate) const PUMP_MIN_SLEEP: Duration = Duration::from_millis(1);
#[cfg_attr(not(relay), allow(dead_code))]
pub(crate) const PUMP_MAX_SLEEP: Duration = Duration::from_millis(50);
/// How long a freshly accepted socket may stay silent before it is dropped.
/// Long, because a pooling client legitimately opens sockets before it has
/// anything to send; bounded, so an abandoned one does not hold a thread.
const REQUEST_IDLE: Duration = Duration::from_secs(120);

/// Proxy status lines, kept as named constants rather than written inline.
///
/// The CRLF pairs in them are load-bearing and easy to lose: a tool that
/// normalises line endings turns the escape into a bare newline, rustc accepts
/// that without a word, and the result is a response no HTTP client will parse.
/// `status_lines_are_crlf_terminated` is what stops that reaching a release.
pub const RESP_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const RESP_BAD_GATEWAY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\n\r\n";
const RESP_NOT_ALLOWED: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\n\r\n";

// Cleanup only, from here to `untrust_ca`. Up to 2.9.1_27 the fallback route
// terminated TLS and needed a per-machine CA; the relay route replaced it and
// needs none, so nothing here creates or signs anything. What is left finds the
// old certificate and takes it out, because a machine that ran an earlier build
// still has a root certificate in its user store and both undo paths (menu 4 and
// menu 5) have to remove it. Delete these only once no installed build can still
// have one.

/// Where an older build kept its CA. Beside the relay's log rather than beside
/// its exe: the relay runs unelevated and cannot write into the directory an
/// administrator installed it into (the same reason the log is there).
pub fn ca_dir() -> PathBuf {
    PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_default()).join("AGPersonal")
}

pub fn ca_cert_path() -> PathBuf {
    ca_dir().join("ca.pem")
}

fn ca_key_path() -> PathBuf {
    ca_dir().join("ca.key")
}

/// The proxy URL that goes into the environment of the processes being routed.
pub fn proxy_url() -> String {
    url_at(port())
}

/// The URL naming the proxy on `port`.
pub fn url_at(port: u16) -> String {
    format!("http://{}:{}", LISTEN_IP, port)
}

/// Waits up to `budget` for **our** proxy to answer, and says on which port -
/// the one a variable written after this has to name (I53).
///
/// The port is read again on every try: the relay can move it while this waits
/// (P26), and a URL built from the port read before the wait named the one it
/// had just left - a dead port in `AG_LS_PROXY` that the watchdog, asking about
/// the new one, would never take back off. "Ours": in the relay, the listener
/// this process bound; elsewhere on Windows, a listener owned by the relay's exe,
/// because somebody else's program on the default port answers too and naming it
/// would route Antigravity into it. Linux has no table to ask, and there the
/// proxy never moves.
pub fn wait_for_our_listener(budget: Duration) -> Option<u16> {
    let deadline = Instant::now() + budget;
    loop {
        let p = port();
        if ours_answers(p) {
            return Some(p);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(POLL_FOR_LISTENER);
    }
}

fn ours_answers(port: u16) -> bool {
    if bound() {
        // The relay asking about itself: `PORT` is set before `PROXY_BOUND`.
        return PORT.load(std::sync::atomic::Ordering::Relaxed) == port;
    }
    if !answers_at(addr_at(port)) {
        return false;
    }
    #[cfg(windows)]
    {
        let relay = crate::background::installed_exe();
        let mine = std::env::current_exe().ok();
        let names: Vec<String> = [Some(relay), mine]
            .into_iter()
            .flatten()
            .filter_map(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().to_ascii_lowercase())
            })
            .collect();
        // A name that cannot be read is given the benefit of the doubt: the
        // relay writes the variable itself anyway, and a refusal here would
        // only keep the window from doing it too.
        return crate::portcheck::listener_image(addr_at(port))
            .is_none_or(|n| names.contains(&n.to_ascii_lowercase()));
    }
    #[cfg(not(windows))]
    true
}

/// The address the listener holds, as a `SocketAddr`. The IP is a literal in
/// this file, so it cannot fail.
pub(crate) fn listen_addr() -> std::net::SocketAddr {
    addr_at(port())
}

fn addr_at(port: u16) -> std::net::SocketAddr {
    std::net::SocketAddr::from((LISTEN_IP.parse::<Ipv4Addr>().unwrap(), port))
}

/// Whether something accepts connections on the proxy's address right now.
///
/// This is the one precondition for `HTTPS_PROXY` naming this port. The variable
/// is user-wide, so a value pointing at a socket nobody holds does not merely
/// leave Antigravity unrouted - it takes every proxy-aware program on the machine
/// with it, the language server's own OAuth call included (G31). Nothing may set
/// that variable without asking this first.
pub fn listener_answers() -> bool {
    answers_at(listen_addr())
}

/// The check above, with the address given: the product asks about its own port,
/// and a test needs one nothing else on the machine can be holding. Waiting for
/// the listener to come up is `wait_for_our_listener`, which re-reads the port.
///
/// A refused connection means no listener and must read as `false`. Spelled out
/// because the version this replaces answered `true` on its own parse failure, so
/// a mistake there would have hidden a dead proxy rather than reported one.
fn answers_at(addr: std::net::SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok()
}

#[cfg(test)]
fn wait_at(addr: std::net::SocketAddr, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        if answers_at(addr) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(POLL_FOR_LISTENER);
    }
}

const POLL_FOR_LISTENER: Duration = Duration::from_millis(250);

/// Takes the CA back out of the trust store and deletes its key.
///
/// Deliberately best-effort and idempotent: revert must not stop half way and
/// leave a root certificate behind, so every step runs even if an earlier one
/// found nothing to do.
pub fn untrust_ca() {
    let mut cmd = std::process::Command::new("certutil");
    cmd.args(["-user", "-delstore", "Root", CA_NAME]);
    no_window(&mut cmd).output().ok();
    fs::remove_file(ca_cert_path()).ok();
    fs::remove_file(ca_key_path()).ok();
}

// There used to be a `ca_is_trusted()` here, to decide whether `untrust_ca` had
// anything to do. It was the gate on the revert, and the gate is what let a
// machine come out of a revert with its proxy variables still set. `untrust_ca`
// is idempotent and costs one `certutil` call, so asking first bought nothing
// and could only ever skip work that needed doing.

/// The same client configuration, for the resolver's handshake probe.
///
/// Shared deliberately: the probe has to negotiate what the real connection will
/// negotiate, or it measures something the client never does.
pub fn probe_config() -> Arc<ClientConfig> {
    upstream_config()
}

fn upstream_config() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let mut cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    })
    .clone()
}

/// What to put in a `CONNECT` to the proxy at `proxy_host` for `host`.
///
/// The name, except for a gate host through a proxy on this machine or the
/// local network while the loopback door is up: that proxy would resolve the
/// name through the system resolver, get our own loopback address, and dial
/// back into us (a loop with no end). It gets genuine Google's address instead
/// (`resolvers::genuine_a`), or the name when none is known.
pub fn connect_target(proxy_host: &str, host: &str) -> String {
    if !is_gate_host(host) || !crate::loopback::active() || !is_local_host(proxy_host) {
        return host.to_string();
    }
    crate::resolvers::genuine_a(host)
        .first()
        .map_or_else(|| host.to_string(), |ip| ip.to_string())
}

/// A host on this machine or on a private network - where a proxy resolves
/// names the way this machine does.
fn is_local_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match h.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback() || v6.is_unspecified(),
        // A name: a machine on the LAN by its hostname resolves like we do, and
        // a public proxy by name resolves remotely. Only the first loops, and a
        // bare single-label name is the shape it comes in.
        Err(_) => !h.contains('.'),
    }
}

/// The region-gated endpoints - the only names that ever need a route other
/// than a plain direct tunnel: the two CloudCode hosts, and `aicode`, which
/// carries the voice session (`[voice-rap]` in the client log, one lookup of it
/// per `voice_session_start`, measured 2026-11-06; revises D6). Everything else reaches genuine
/// Google unaided, so it is never sent through anybody's proxy.
///
/// Lives here rather than in the private relay module because it is policy, not
/// method: every route has to agree on which hosts it applies to, and a second
/// copy of a list like this drifts.
pub fn is_gate_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "cloudcode-pa.googleapis.com"
        || h == "daily-cloudcode-pa.googleapis.com"
        || h == "aicode.googleapis.com"
}

/// A connection to a gate host through the user's own proxy.
///
/// Health is judged by the warm loop's probe, not by what happens here, with one
/// exception: a proxy that will not even accept the `CONNECT` is unambiguously
/// down and says so immediately.
fn open_own(host: &str, port: u16) -> Result<TcpStream, String> {
    let up = upstream::configured()
        .filter(|_| upstream::available())
        .ok_or_else(|| "не настроен или отложен".to_string())?;
    // The route's name, never its address, goes to the log: it ends up in the
    // report users paste into a public chat, and the address carries their login.
    upstream::open(&up, host, port, upstream::LIVE_OPEN_BUDGET).inspect_err(|_| {
        upstream::OWN.health.note(false);
    })
}

/// Longest the direct route may spend connecting to a gate host before the next
/// route deserves the client. Spread across every address the name resolves to,
/// so a black-holing first address does not spend it all (G7).
const DIRECT_OPEN_BUDGET: Duration = Duration::from_secs(4);
/// The same for a host that has no other route: long enough for a slow edge,
/// short enough that an abandoned socket does not hold a thread for Windows'
/// own 21 s per address.
const TUNNEL_OPEN_BUDGET: Duration = Duration::from_secs(10);

/// The substituted address of a gate host, from the provider pool, and the
/// interface to reach it through.
///
/// Linux too, although it has no DNS layer: the pool is this process's own
/// code, not the relay's. It used to take the system resolver there, which on
/// most machines answers with Google itself - the region gate, from a Russian
/// address - so once the exits and the relay were benched, "напрямую" was a
/// route to 400s that the log called «the DNS route».
fn gate_direct_addrs(host: &str, port: u16) -> Result<(Vec<std::net::SocketAddr>, u32), String> {
    let if_index = crate::net::pin_interface();
    let addrs = crate::dns_route::addresses(host);
    if addrs.is_empty() {
        return Err("нет проверенных доступных DNS-прокси".into());
    }
    let addrs = addrs
        .into_iter()
        .map(|a| std::net::SocketAddr::from((a, port)))
        .collect();
    Ok((addrs, if_index))
}

/// The direct route for a gate host: the address the relay's own pool
/// substituted for the name, pinned to the ISP link while a VPN holds the
/// default route (N25). Not through the system resolver: with the loopback
/// listener up it answers a gate host with *our own* address.
fn connect_gate_direct(host: &str, port: u16, budget: Duration) -> Result<TcpStream, String> {
    let (addrs, pin) = gate_direct_addrs(host, port)?;
    connect_addrs(addrs, budget, pin)
}

/// Connects to `host:port` inside `budget`, walking every address the name
/// resolves to and giving each a slice rather than the remainder.
fn connect_bounded(host: &str, port: u16, budget: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("имя не разрешается: {}", e))?
        .collect();
    connect_addrs(addrs, budget, 0)
}

/// Walks `addrs` inside `budget`, a slice each, leaving through `pin` when it is
/// not 0.
fn connect_addrs(
    mut addrs: Vec<std::net::SocketAddr>,
    budget: Duration,
    pin: u32,
) -> Result<TcpStream, String> {
    let deadline = Instant::now() + budget;
    if addrs.is_empty() {
        return Err("имя не разрешается".to_string());
    }
    // IPv4 first. Every substituted address is IPv4 - the providers' proxies
    // are - while an AAAA answer for the same name is genuine Google, and on a
    // machine with global IPv6 the resolver may list it first. Connecting there
    // would reach the gate from the blocked region with the DNS layer "working".
    addrs.sort_by_key(|a| a.is_ipv6());
    // A slice per address, at least a second each, so three addresses get a
    // real attempt inside a four-second budget.
    let slice = (budget / addrs.len().max(1) as u32).max(Duration::from_secs(1));
    let mut last = "время вышло".to_string();
    for addr in addrs {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match crate::net::connect(addr, slice.min(left), pin) {
            Ok(sock) => return Ok(sock),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("не подключиться: {}", last))
}

/// How the user's VPN is reached right now: a tunnel holding the route, or -
/// with no tunnel - a VPN client's proxy on loopback (`vpn_proxy`).
pub enum VpnPath {
    Tunnel,
    Proxy(upstream::Upstream),
}

pub fn vpn_path() -> Option<VpnPath> {
    if crate::net::tunnel_up() {
        Some(VpnPath::Tunnel)
    } else {
        crate::vpn_proxy::current().map(VpnPath::Proxy)
    }
}

/// Whether the machine has a VPN of either kind.
pub fn vpn_present() -> bool {
    vpn_path().is_some()
}

/// A connection to genuine `host` through the user's VPN: D13's "the VPN
/// decides" as a row of the table (D25). A refusal benches the row and the next
/// connection takes another.
fn open_vpn(host: &str, port: u16, budget: Duration) -> Result<TcpStream, String> {
    match vpn_path() {
        Some(VpnPath::Tunnel) => {
            let addrs: Vec<_> = crate::resolvers::genuine_a(host)
                .into_iter()
                .map(|a| std::net::SocketAddr::from((a, port)))
                .collect();
            connect_addrs(addrs, budget, 0)
        }
        Some(VpnPath::Proxy(up)) => upstream::open(&up, host, port, budget)
            .map_err(|why| format!("прокси VPN-клиента: {}", why)),
        None => Err("VPN не включён".to_string()),
    }
}

/// What the relay found out about the tunnel's exit: `Some(true)` for a
/// country the gate lets through, `Some(false)` for one it does not, `None`
/// before anything was measured. The `Vpn` row is only offered on `Some(true)`:
/// a tunnel exiting in Russia would hand the first request of every session to
/// the gate.
static VPN_EXIT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

pub fn set_vpn_exit(permitted: Option<bool>) {
    let v = match permitted {
        None => 0,
        Some(true) => 1,
        Some(false) => 2,
    };
    VPN_EXIT.store(v, std::sync::atomic::Ordering::Relaxed);
}

pub fn vpn_exit() -> Option<bool> {
    match VPN_EXIT.load(std::sync::atomic::Ordering::Relaxed) {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    }
}

fn vpn_usable() -> bool {
    vpn_present() && vpn_exit_usable(vpn_exit(), crate::settings::third_party_allowed())
}

/// Whether a tunnel exiting as `exit` says may carry the gate hosts.
///
/// An exit in a blocked region never: every request would be refused. An exit
/// nobody could read (the trace hosts unreachable) only when there is nothing
/// else - without third-party services the VPN is the one route left, and a
/// refusal benches it like any other route.
fn vpn_exit_usable(exit: Option<bool>, third_party: bool) -> bool {
    match exit {
        Some(permitted) => permitted,
        None => !third_party,
    }
}

/// Whether `kind` is worth offering the next gate connection to. The route
/// table orders; this says who is in the running at all.
///
/// A region bench (`routes::is_penalised`) is deliberately **not** asked about
/// here, for any route. It is an ordering signal - `order_with` puts benched
/// routes last, soonest-to-expire first - and answering it here as well took
/// four of the five kinds out of the table altogether, leaving that branch to
/// run for `Exits` alone. A field report showed what the asymmetry costs: with
/// every other route benched out of existence, the table fell through to a
/// relay that carried nothing, while the benched built-in exit - the only one
/// answering - stayed in only because its arm never asked. Being last is the
/// punishment; disappearing is not.
///
/// What is asked about here is whether the route exists at all on this machine
/// right now: a proxy the user has not given us, a tunnel that is not up, a
/// pool with nothing in it, a name the DNS layer is not substituting.
pub fn route_usable(kind: routes::Kind, host: &str) -> bool {
    match kind {
        routes::Kind::Own => upstream::available(),
        routes::Kind::Group => crate::settings::group_proxy_enabled() && crate::group::available(),
        // The window's switch, checked at the one place the route is offered
        // from. Off means the route is simply not usable, which the table
        // already knows how to deal with - it is the same answer an exit that
        // failed its probe gives.
        routes::Kind::Exits => exits_available(),
        routes::Kind::Relay => relay_usable(),
        routes::Kind::Direct => direct_usable(host),
        routes::Kind::Vpn => vpn_usable(),
    }
}

/// The direct tunnel reaches something useful when the relay last answered the
/// name with a substituted address, or when the client is inside a tunnel and
/// the tunnel decides (D13) - and in neither case while a region 400 just came
/// through it. An unanswered name gets the benefit of the doubt, as the rules
/// do (S37): a needless hop costs one connection, a missing route costs every
/// request.
fn direct_usable(host: &str) -> bool {
    !crate::dns_route::addresses(host).is_empty()
}

#[cfg(exits)]
fn exits_available() -> bool {
    exits::available()
}

#[cfg(not(exits))]
fn exits_available() -> bool {
    false
}

#[cfg(relay)]
fn relay_usable() -> bool {
    relay::relay_available() && !relay::relay_is_benched()
}

#[cfg(not(relay))]
fn relay_usable() -> bool {
    // The stub says false; asked through it so a public build keeps the one
    // symbol the rest of the crate is written against.
    relay_available()
}

/// The host the direct-route probe asks for: the one the IDE actually uses, so
/// the row measures the path a request takes.
const DIRECT_PROBE_HOST: &str = "daily-cloudcode-pa.googleapis.com";
/// Longest the probe's own request may take once connected.
const DIRECT_PROBE_BUDGET: Duration = Duration::from_secs(15);

/// Times the direct route the way the other routes are timed: connect, TLS to
/// Google, one small request, an answer. Feeds the `Direct` row of the route
/// table; run on the warm loop, never with a client's request (I38).
///
/// Resolves through the relay's own pool, so it measures the address a client
/// would be handed - a substituted proxy normally, the tunnel's genuine Google
/// while the relay stands down for a VPN.
pub(crate) fn probe_dns_endpoint(host: &str, ip: Ipv4Addr, pin: u32) -> crate::dns_route::Probe {
    let started = Instant::now();
    let probe = (|| {
        let mut sock = crate::net::connect((ip, 443).into(), Duration::from_secs(3), pin)
            .map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(Duration::from_secs(3))).map_err(|e| e.to_string())?;
        sock.set_write_timeout(Some(Duration::from_secs(3))).map_err(|e| e.to_string())?;
        let cutoff = sock.try_clone().map_err(|e| e.to_string())?;
        thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            scope.spawn(move || {
                if matches!(rx.recv_timeout(Duration::from_secs(6)), Err(std::sync::mpsc::RecvTimeoutError::Timeout)) {
                    let _ = cutoff.shutdown(std::net::Shutdown::Both);
                }
            });
            let result = (|| {
                let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
                let mut tls = ClientConnection::new(probe_config(), name).map_err(|e| e.to_string())?;
                let mut stream = rustls::Stream::new(&mut tls, &mut sock);
                write!(stream, "POST /v1internal:loadCodeAssist HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n{{}}")
                    .map_err(dns_probe_io_error)?;
                let response = read_dns_probe(&mut stream)?;
                classify_dns_probe(&response, started.elapsed())
            })();
            // Cancels the deadline even on TLS/HTTP failure; no detached timers.
            let _ = tx.send(());
            result
        })
    })();
    probe.unwrap_or_else(crate::dns_route::Probe::Failed)
}

fn dns_probe_io_error(error: io::Error) -> String {
    // A certificate's SANs can identify a private upstream. Log the validation
    // failure without copying those names into a report or a public log.
    if matches!(error.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::InvalidCertificate(_))) {
        "TLS certificate validation failed for the requested Google host".into()
    } else {
        error.to_string()
    }
}

/// Stop on the HTTP message boundary, not TLS close_notify: some proxies keep
/// the connection open or close TCP without a TLS shutdown after a whole reply.
fn read_dns_probe(reader: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    loop {
        if raw.len() >= 16 * 1024 { return Err("DNS probe response is too large".into()); }
        let mut buf = [0; 1024];
        let n = reader.read(&mut buf).map_err(dns_probe_io_error)?;
        raw.extend_from_slice(&buf[..n]);
        if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
            let body = &raw[end + 4..];
            if head.lines().any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked")) {
                if let Some(decoded) = dns_probe_chunks(body)? {
                    let mut response = raw[..end + 4].to_vec();
                    response.extend(decoded);
                    return Ok(response);
                }
            } else if let Some(length) = head.lines().find_map(|l| l.strip_prefix("content-length:")) {
                let length: usize = length.trim().parse().map_err(|_| "invalid probe Content-Length")?;
                if length > 16 * 1024 { return Err("DNS probe body is too large".into()); }
                if body.len() >= length { return Ok(raw[..end + 4 + length].to_vec()); }
            } else if n == 0 {
                return Ok(raw);
            }
        }
        if n == 0 { return Err("truncated DNS probe response".into()); }
    }
}

fn dns_probe_chunks(mut raw: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    loop {
        let Some(end) = raw.windows(2).position(|w| w == b"\r\n") else { return Ok(None); };
        let line = std::str::from_utf8(&raw[..end]).map_err(|_| "invalid probe chunk")?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "invalid probe chunk size")?;
        raw = &raw[end + 2..];
        if size == 0 {
            return Ok((raw.starts_with(b"\r\n") || raw.windows(4).any(|w| w == b"\r\n\r\n")).then_some(out));
        }
        let end = size.checked_add(2).filter(|n| *n <= 16 * 1024).ok_or("probe chunk too large")?;
        if raw.len() < end { return Ok(None); }
        if &raw[size..end] != b"\r\n" { return Err("invalid probe chunk boundary".into()); }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[end..];
    }
}

fn classify_dns_probe(response: &[u8], latency: Duration) -> Result<crate::dns_route::Probe, String> {
    let text = String::from_utf8_lossy(response).to_ascii_lowercase();
    let status = text.lines().next().and_then(|line| {
        let mut parts = line.split_whitespace();
        parts.next().filter(|v| v.starts_with("http/"))?;
        parts.next()?.parse::<u16>().ok()
    }).ok_or("ответ не похож на HTTP")?;
    if text.contains("user location is not supported") {
        return Ok(crate::dns_route::Probe::Refused);
    }
    match status {
        200..=299 | 401 | 403 | 404 => Ok(crate::dns_route::Probe::Reachable(latency)),
        _ => Err(format!("Google HTTP {status}")),
    }
}

#[cfg(test)]
mod dns_probe_tests {
    use super::*;

    #[test]
    fn reads_a_complete_reply_without_waiting_for_tls_shutdown() {
        struct Reply;
        impl Read for Reply {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let reply = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\n{}";
                if buf.len() < reply.len() { panic!("fixture buffer too small"); }
                buf[..reply.len()].copy_from_slice(reply);
                Ok(reply.len())
            }
        }
        let response = read_dns_probe(&mut Reply).unwrap();
        assert!(matches!(classify_dns_probe(&response, Duration::ZERO), Ok(crate::dns_route::Probe::Reachable(_))));
    }

    #[test]
    fn a_chunked_region_refusal_is_not_a_reachable_proxy() {
        let raw = b"HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\nc\r\nUser locatio\r\n12\r\nn is not supported\r\n0\r\n\r\n";
        let response = read_dns_probe(&mut &raw[..]).unwrap();
        assert!(matches!(classify_dns_probe(&response, Duration::ZERO), Ok(crate::dns_route::Probe::Refused)));
    }

    #[test]
    fn truncated_or_failing_http_is_not_accepted() {
        assert!(read_dns_probe(&mut &b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 8\r\n\r\n{}"[..]).is_err());
        assert!(read_dns_probe(&mut &b"HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\nffffffffff\r\n"[..]).is_err());
        assert!(classify_dns_probe(b"HTTP/1.1 503 Unavailable\r\n\r\n", Duration::ZERO).is_err());
    }
}

/// Times the user's VPN as a route, the same request as the others. Only while
/// a VPN is up (a tunnel or a VPN client's proxy) and exits somewhere usable; otherwise the
/// row is simply unmeasured.
pub fn probe_vpn() {
    if !vpn_present() || vpn_exit() != Some(true) {
        routes::record_failure(routes::Kind::Vpn);
        return;
    }
    let started = Instant::now();
    let outcome = open_vpn(DIRECT_PROBE_HOST, 443, DIRECT_OPEN_BUDGET).and_then(probe_request);
    match outcome {
        Ok(()) => routes::record(routes::Kind::Vpn, started.elapsed()),
        Err(why) => {
            routes::probe_failed(routes::Kind::Vpn);
            crate::dns_forwarder::log_proxy(&format!("через VPN не отвечает: {}", why));
        }
    }
}

/// One small request over an open socket: TLS to the gate host, a `GET`, an
/// HTTP answer. What every route is timed by.
fn probe_request(mut sock: TcpStream) -> Result<(), String> {
    sock.set_read_timeout(Some(DIRECT_PROBE_BUDGET)).ok();
    sock.set_write_timeout(Some(DIRECT_PROBE_BUDGET)).ok();
    let name =
        rustls::pki_types::ServerName::try_from(DIRECT_PROBE_HOST).map_err(|e| e.to_string())?;
    let mut tls = ClientConnection::new(probe_config(), name).map_err(|e| e.to_string())?;
    let mut stream = rustls::Stream::new(&mut tls, &mut sock);
    let req = format!(
        "GET /v1internal:probe HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        DIRECT_PROBE_HOST
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("рукопожатие: {}", e))?;
    let mut buf = [0u8; 64];
    let n = stream
        .read(&mut buf)
        .map_err(|e| format!("ответа нет: {}", e))?;
    if n > 0 && buf.starts_with(b"HTTP/") {
        Ok(())
    } else {
        Err("ответ не похож на HTTP".to_string())
    }
}

/// `CONNECT host:port HTTP/1.1` and the headers after it, up to the blank line.
///
/// Returns the target. Anything that is not a CONNECT is refused rather than
/// guessed at: this proxy exists for one client and one method.
fn read_connect(sock: &mut TcpStream) -> Request {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8 * 1024 {
            return Request::Malformed;
        }
        match sock.read(&mut byte) {
            // The client hung up, or never spoke inside REQUEST_IDLE. Neither is
            // a request to refuse, and answering one is worse than silence: a
            // pooling client - Node opens proxy sockets before it has anything
            // to send - would find a status line where its CONNECT response
            // belongs. That was the whole of "Proxy connection ended before
            // receiving CONNECT response": a 10 s timeout writing 405 into a
            // socket the client had not used yet.
            Ok(0) | Err(_) => return Request::Gone,
            Ok(_) => head.push(byte[0]),
        }
    }
    match parse_connect(&String::from_utf8_lossy(&head)) {
        Some((host, port)) => Request::Connect(host, port),
        None => Request::Malformed,
    }
}

/// What arrived on a freshly accepted socket.
#[derive(Debug, PartialEq, Eq)]
enum Request {
    Connect(String, u16),
    /// Something that is not a CONNECT. Answered, because the client is there.
    Malformed,
    /// Nothing arrived. Closed in silence, because there is nobody to answer.
    Gone,
}

fn parse_connect(head: &str) -> Option<(String, u16)> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    if !parts.next()?.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let target = parts.next()?;
    let (host, port) = target.rsplit_once(':')?;
    // An IPv6 literal is bracketed; strip them so the name is usable as an SNI.
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port.parse().ok()?))
}

#[cfg_attr(not(relay), allow(dead_code))]
pub(crate) fn would_block(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

/// Raw byte tunnel, for everything this proxy has no business decrypting.
fn tunnel(mut client: TcpStream, host: &str, port: u16) {
    let Ok(upstream) = connect_bounded(host, port, TUNNEL_OPEN_BUDGET) else {
        // The client is still waiting for a status line; without one it sits
        // there until it gives up, which reads as "the proxy hung" rather than
        // "that host is unreachable".
        client.write_all(RESP_BAD_GATEWAY).ok();
        return;
    };
    if client.write_all(RESP_ESTABLISHED).is_err() {
        return;
    }
    splice(client, upstream);
}

/// A writer that records what it actually handed on, for the tunnel's own
/// activity stamp.
///
/// The *writer* and not the reader: bytes read from one socket may still be
/// sitting in this process, and a tunnel is carrying only what the far end has
/// taken. It costs `io::copy`'s fd-to-fd specialisation on Linux, which is a
/// trade this tunnel can afford - it moves a token stream, not a file.
struct Marked<'a, W: Write> {
    inner: &'a mut W,
    activity: Option<&'a routes::Activity>,
    to_client: bool,
}

impl<W: Write> Write for Marked<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            if let Some(a) = self.activity {
                if self.to_client {
                    a.to_client(n as u64);
                } else {
                    a.to_upstream(n as u64);
                }
            }
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Moves raw bytes between two sockets until one of them ends.
///
/// Split out of `tunnel` because a tunnel through the user's proxy is the same
/// splice with a socket that was opened differently - and a second copy of the
/// teardown discipline below would be a second place to get it wrong.
pub(crate) fn splice(mut client: TcpStream, mut upstream: TcpStream) {
    // A tunnel sets its own idle policy, whatever the two sockets were carrying
    // when they got here - the accept loop's silence limit on one, a CONNECT
    // reply budget on the other. Neither is a tunnel policy, and a stray one is
    // not harmless: `upstream::open`'s ten-second reply budget rode into the
    // splice and killed every pooled connection at 10.3 s of silence. `io::copy`
    // reads a timeout as the end of the stream, so the tunnel simply closed; the
    // language server saw its pooled connection die on the next write and
    // reconnected, over and over - 35 tunnels in 25 seconds, which is what a long
    // hang on "Authenticating" looks like from this side. Only the relay route
    // escaped it, because it pumps its own sockets (I37).
    //
    // None, rather than a reaper: expiring an idle tunnel is a real policy with a
    // real risk of cutting a live stream (P4), and it belongs with the payload
    // clock in the relay's pump, not smuggled in as a socket option.
    for s in [&client, &upstream] {
        s.set_read_timeout(None).ok();
        s.set_write_timeout(None).ok();
    }
    let Ok(mut client_w) = client.try_clone() else {
        return;
    };
    let Ok(mut upstream_w) = upstream.try_clone() else {
        return;
    };
    // Raw bytes need no shared TLS state, so the simple two-thread shape works
    // here even though the intercepted path cannot use it.
    //
    // A gate tunnel's upstream is handed to the route table, so a refused
    // route's tunnels can be closed on *both* sides (`routes::blame`, D26):
    // closing only the client side left the other direction in a blocking read
    // on an idle Google connection until Google closed it, minutes later (G52).
    routes::attach_upstream(&upstream);
    // What the tunnel is carrying, and when it last carried anything. The route
    // table reads it to tell an answer still streaming from a pooled connection
    // the client keeps feeding refused requests (D32). `None` for every tunnel
    // that is not a gate tunnel - `splice` carries those too.
    let activity = routes::serving_activity();
    let up_activity = activity.clone();
    let up = thread::spawn(move || {
        let moved = {
            let mut sink = Marked {
                inner: &mut upstream_w,
                activity: up_activity.as_deref(),
                to_client: false,
            };
            io::copy(&mut client, &mut sink)
        };
        match moved {
            // The client finished sending. Pass the half-close on rather than
            // tearing the socket down: a client that half-closes still wants
            // the answer, and the upstream closing its side in turn is what
            // ends the other direction.
            Ok(_) => {
                upstream_w.shutdown(std::net::Shutdown::Write).ok();
            }
            // Broken, or cut from outside: nobody will read anything more.
            Err(_) => {
                upstream_w.shutdown(std::net::Shutdown::Both).ok();
            }
        }
        moved
    });
    {
        let mut sink = Marked {
            inner: &mut client_w,
            activity: activity.as_deref(),
            to_client: true,
        };
        io::copy(&mut upstream, &mut sink).ok();
    }
    // FIN first, and only then the full shutdown that releases the thread still
    // reading from this socket. Going straight to `Both` closes it with whatever
    // the client had already sent still unread, and Windows answers unread bytes
    // with RST - which a pooling client reports as "An existing connection was
    // forcibly closed by the remote host" instead of quietly reconnecting.
    client_w.shutdown(std::net::Shutdown::Write).ok();
    thread::sleep(PUMP_MAX_SLEEP);
    client_w.shutdown(std::net::Shutdown::Both).ok();
    up.join().ok();
}

/// Longest one candidate address may take - connect *and* TLS together - before
/// the next one deserves the rest of the budget.
///
/// Sized so a pool of several is actually walked: the relay's whole-route budget
/// is 8 s, and at this slice three addresses get a real attempt instead of one
/// black-holing address consuming almost all of it.
#[cfg_attr(not(relay), allow(dead_code))]
pub const UPSTREAM_PROBE_BUDGET: Duration = Duration::from_millis(2500);

/// Drives `conn` to a completed handshake over `sock` before `deadline`, or gives
/// up.
///
/// Blocking with timeouts on purpose: this runs before the client has been told
/// anything, so waiting here is honest, and the alternative - discovering a dead
/// upstream halfway through a tunnel - has no way back.
#[cfg_attr(not(relay), allow(dead_code))]
fn handshake(
    conn: &mut ClientConnection,
    sock: &mut TcpStream,
    deadline: Instant,
) -> Result<(), String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("таймаут".to_string());
    }
    sock.set_nonblocking(false).ok();
    // The socket timeouts come from the caller's deadline, not from a constant of
    // our own. A fixed six seconds here is not a local decision: it is spent out of
    // whatever budget the caller is holding, and one address that completes TCP and
    // then black-holes TLS ate almost all of the relay pool's eight seconds, so the
    // address that actually worked was never reached (G7, one layer up).
    sock.set_read_timeout(Some(left)).ok();
    sock.set_write_timeout(Some(left)).ok();
    while conn.is_handshaking() {
        if Instant::now() >= deadline {
            return Err("таймаут".to_string());
        }
        if conn.wants_write() {
            conn.write_tls(sock).map_err(|e| e.to_string())?;
        }
        if conn.wants_read() {
            match conn.read_tls(sock) {
                Ok(0) => return Err("апстрим закрыл соединение".to_string()),
                Ok(_) => conn.process_new_packets().map_err(|e| e.to_string())?,
                Err(e) => return Err(e.to_string()),
            };
        }
    }
    Ok(())
}

/// Tries the fast relay route for a gate host, else hands the client straight
/// back so `serve` uses the direct tunnel. The only place the private relay
/// module is touched: a build compiled from the public source has no such module
/// (`cfg(not(relay))`) and always falls through to the DNS route.
#[cfg(relay)]
fn try_relay_route(client: TcpStream, host: &str, port: u16) -> Result<(), TcpStream> {
    if port == 443 && relay::relay_available() && is_gate_host(host) {
        relay::relay_tunnel(client, host, port)
    } else {
        Err(client)
    }
}

#[cfg(not(relay))]
fn try_relay_route(client: TcpStream, _host: &str, _port: u16) -> Result<(), TcpStream> {
    Err(client)
}

fn try_group(client: TcpStream, host: &str, port: u16) -> Result<(), TcpStream> {
    if port == 443 && is_gate_host(host) && crate::group::available() {
        crate::group::tunnel(client, host, port)
    } else {
        Err(client)
    }
}

/// Tries the built-in exits for a gate host, else hands the client straight back.
/// The only place the private exits module is touched; a build from the public
/// source has no such module and falls through to the relay and the DNS route.
#[cfg(exits)]
fn try_builtin_exit(client: TcpStream, host: &str, port: u16) -> Result<(), TcpStream> {
    if port == 443 && is_gate_host(host) && exits::available() {
        exits::tunnel(client, host, port)
    } else {
        Err(client)
    }
}

#[cfg(not(exits))]
fn try_builtin_exit(client: TcpStream, _host: &str, _port: u16) -> Result<(), TcpStream> {
    Err(client)
}

fn serve(mut client: TcpStream, _if_index: u32) {
    client.set_read_timeout(Some(REQUEST_IDLE)).ok();
    let (host, port) = match read_connect(&mut client) {
        Request::Connect(host, port) => (host, port),
        Request::Malformed => {
            client.write_all(RESP_NOT_ALLOWED).ok();
            return;
        }
        Request::Gone => return,
    };

    // Four routes for a gate host, each handing the client back untouched if it
    // cannot serve it, in the order the route table puts them (routes.rs):
    //
    //   - the user's own proxy, when they gave us one, always first. They typed
    //     it in by hand, it is theirs rather than a third party we chose for
    //     them, and silently overriding what somebody configured is not a speed
    //     optimisation.
    //   - the rest by measured speed: a plain direct tunnel to the address the
    //     DNS layer substituted (0.28 s when last measured), a built-in exit -
    //     somebody else's CONNECT proxy in a permitted region, which lifts the
    //     gate outright (S25) - and the relay, cert-free but revocable.
    //
    // The table, not a fixed ladder, because the ladder was a guess about speed
    // that the measurements contradicted (kb/rivals.md Fact 3); and a route
    // that just carried a region 400 goes to the back (ls_log). Nothing is
    // decided before `200 Connection Established` goes out, so falling from
    // one to the next costs the client nothing (I35), and a tunnel already
    // open keeps its route whatever the table says next.
    if port == 443 && is_gate_host(&host) {
        let _gate = routes::begin_gate_connection(&client, &host);
        serve_gate(client, &host, port);
        return;
    }

    // Everything that is not a gate host is a plain direct tunnel - including
    // every other `*.googleapis.com` (e.g. `storage.googleapis.com`, which the
    // Desktop app loads at startup). The proxy terminates no TLS and holds no CA:
    // MITMing those hosts with a certificate no client trusts is exactly what
    // black-screened the Desktop app with `BadCertificate`. The gate hosts are
    // reached cert-free through the routes above; nothing here needs a CA.
    client.set_read_timeout(None).ok();
    tunnel(client, &host, port);
}

/// The most one gate connection may spend walking routes that fail to open.
/// A client that came in through the loopback door is already in its TLS
/// handshake timer (10 s in Go) while this runs; past this the connection is
/// given up, and the routes that failed on it have stepped aside
/// (`routes::stumble`), so the client's retry goes straight to one that opens.
const GATE_OPEN_BUDGET: Duration = Duration::from_secs(12);

/// How long a gate connection waits for *any* route to become usable before
/// the table is walked at all.
///
/// With no route in the running - the tunnel the `Vpn` route needs is down or
/// its exit is not measured yet, the network is changing - the table used to be
/// empty and the client got `502` within milliseconds. That is the worst moment
/// to answer: a client starting up (or one that a language pack just relaunched)
/// makes its account-setup call right then, and Antigravity turns a failed setup
/// into the "problem setting up your account" screen whose only button is to
/// sign in again - although its token is fine (field report 2026-12-03: VPN
/// down 20:28-20:33, Antigravity relaunched at 20:32, `Auth succeeded` and then
/// `loadCodeAssist: Bad Gateway`). Waiting turns the gap into a slow request.
///
/// 25 s: past the seconds a tunnel takes to come back and have its exit
/// measured (7 s in that report), and with `GATE_OPEN_BUDGET` still inside the
/// minute Go allows a proxy's `CONNECT` answer.
const ROUTE_WAIT_BUDGET: Duration = Duration::from_secs(25);
const ROUTE_WAIT_POLL: Duration = Duration::from_millis(500);

/// Polls `ready` every `poll` until it is true or `budget` runs out. Returns how
/// long it waited when it became true, `None` when it never did.
fn wait_until(budget: Duration, poll: Duration, ready: impl Fn() -> bool) -> Option<Duration> {
    let started = Instant::now();
    loop {
        if ready() {
            return Some(started.elapsed());
        }
        if started.elapsed() >= budget {
            return None;
        }
        thread::sleep(poll.min(budget.saturating_sub(started.elapsed())));
    }
}

/// Whether at least one route could carry a gate connection to `host` now.
pub fn route_ready(host: &str) -> bool {
    !routes::order(|k| route_usable(k, host)).is_empty()
}

/// Holds a gate connection while no route is usable (`ROUTE_WAIT_BUDGET`).
/// Silent in the common case - a route is there at once.
fn wait_for_a_route(host: &str) {
    let any = || route_ready(host);
    if any() {
        return;
    }
    crate::dns_forwarder::log_proxy(&format!(
        "{}: ни одного маршрута — соединение ждёт до {} с, а не получает 502 сразу",
        host,
        ROUTE_WAIT_BUDGET.as_secs()
    ));
    match wait_until(ROUTE_WAIT_BUDGET, ROUTE_WAIT_POLL, any) {
        Some(waited) => crate::dns_forwarder::log_proxy(&format!(
            "{}: маршрут появился через {:.1} с",
            host,
            waited.as_secs_f32()
        )),
        None => crate::dns_forwarder::log_proxy(&format!(
            "{}: маршрут не появился за {} с",
            host,
            ROUTE_WAIT_BUDGET.as_secs()
        )),
    }
}

/// How long a route that accepted the connection may stay silent after the
/// client's ClientHello before the next one is tried beside it. A far VPN
/// answers in under two seconds; the client itself gives up at ten.
const HELLO_WAIT: Duration = Duration::from_secs(4);
/// ...and how long all of them together are listened to once there is nothing
/// more to try. The client normally hangs up first.
const HELLO_LAST_WAIT: Duration = Duration::from_secs(20);
/// A connection opened for the client and unused this long is opened anew.
const STALE_AFTER: Duration = Duration::from_secs(10);
/// Larger than any real ClientHello; past it the bytes are simply passed on.
const HELLO_MAX: usize = 64 * 1024;

/// The client's first flight.
struct Hello {
    bytes: Vec<u8>,
    /// A whole TLS ClientHello: nothing has been answered yet, so the same
    /// bytes can be offered to another route and the client never knows.
    replayable: bool,
}

/// Reads the first flight whole. `None` when the client hung up first.
fn read_hello(client: &mut impl Read) -> Option<Hello> {
    let mut bytes = Vec::new();
    let mut handshake = 0usize;
    loop {
        let at = bytes.len();
        let mut head = [0u8; 5];
        // One byte first: something that is not TLS may never send five.
        client.read_exact(&mut head[..1]).ok()?;
        if head[0] != 0x16 {
            bytes.push(head[0]);
            return Some(Hello { bytes, replayable: false });
        }
        client.read_exact(&mut head[1..]).ok()?;
        bytes.extend_from_slice(&head);
        let len = u16::from_be_bytes([head[3], head[4]]) as usize;
        bytes.resize(at + 5 + len, 0);
        client.read_exact(&mut bytes[at + 5..]).ok()?;
        handshake += len;
        if bytes.len() > HELLO_MAX {
            return Some(Hello { bytes, replayable: false });
        }
        // A handshake message may span records: its own header has the length.
        if at == 0 && len < 4 {
            return Some(Hello { bytes, replayable: false });
        }
        let need = 4 + u32::from_be_bytes([0, bytes[6], bytes[7], bytes[8]]) as usize;
        if handshake >= need {
            return Some(Hello { bytes, replayable: true });
        }
    }
}

/// What came of listening to the routes a ClientHello was sent to.
#[derive(Debug, PartialEq, Eq)]
enum First {
    /// This one started answering.
    Answer(usize),
    /// Nobody did inside the time given, or every one of them closed.
    Silence,
    /// The client hung up.
    ClientGone,
}

/// Waits until one of `held` has bytes for the client. Nothing is consumed:
/// the splice that follows carries the bytes. A route that closes without an
/// answer leaves the list.
fn first_answer(
    client: &TcpStream,
    held: &mut Vec<(routes::Kind, TcpStream)>,
    budget: Duration,
) -> First {
    let deadline = Instant::now() + budget;
    let mut byte = [0u8; 1];
    client.set_nonblocking(true).ok();
    for (_, up) in held.iter() {
        up.set_nonblocking(true).ok();
    }
    let outcome = loop {
        let mut i = 0;
        let mut answered = None;
        while i < held.len() {
            match held[i].1.peek(&mut byte) {
                Ok(n) if n > 0 => {
                    answered = Some(i);
                    break;
                }
                Err(e) if would_block(&e) => i += 1,
                _ => {
                    let (kind, _) = held.remove(i);
                    crate::dns_forwarder::log_proxy(&format!(
                        "{}: соединение закрыто без ответа",
                        kind.label()
                    ));
                }
            }
        }
        if let Some(i) = answered {
            break First::Answer(i);
        }
        match client.peek(&mut byte) {
            Ok(n) if n > 0 => {}
            Err(e) if would_block(&e) => {}
            _ => break First::ClientGone,
        }
        if held.is_empty() || Instant::now() >= deadline {
            break First::Silence;
        }
        thread::sleep(Duration::from_millis(15));
    };
    client.set_nonblocking(false).ok();
    for (_, up) in held.iter() {
        up.set_nonblocking(false).ok();
    }
    outcome
}

/// Opens `kind` towards a gate host. Only the routes this process can dial
/// itself; `None` for the private ones, which take the client whole.
fn open_route(kind: routes::Kind, host: &str, port: u16) -> Option<Result<TcpStream, String>> {
    match kind {
        routes::Kind::Own => Some(open_own(host, port)),
        routes::Kind::Direct => Some(connect_gate_direct(host, port, DIRECT_OPEN_BUDGET)),
        routes::Kind::Vpn => Some(open_vpn(host, port, DIRECT_OPEN_BUDGET)),
        routes::Kind::Group | routes::Kind::Exits | routes::Kind::Relay => None,
    }
}

/// What to check when the VPN takes connections and carries nothing, or takes
/// them out in the wrong country. A per-program rule for Antigravity does not
/// cover its traffic: the connection to Google is made by this service.
pub fn vpn_rule_hint() -> String {
    // By program and not by domain: the exit's country is read from another
    // site, so a rule for Google's names alone leaves the route refused.
    let exe = std::env::current_exe().unwrap_or_default();
    let name = exe.file_name().unwrap_or_default().to_string_lossy().into_owned();
    format!(
        "Если в VPN-клиенте правила по программам, направьте в VPN программу {name} ({}): к Google подключается она, а не сам Antigravity",
        exe.display()
    )
}

/// Said at most this often: the hint is for a person, not for every retry.
fn say_vpn_hint() {
    static SAID: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);
    let Ok(mut at) = SAID.lock() else { return };
    if at.is_none_or(|t| t.elapsed() > Duration::from_secs(10 * 60)) {
        *at = Some(Instant::now());
        crate::dns_forwarder::log_proxy(&vpn_rule_hint());
    }
}

/// Hands the client to the route that answered.
fn commit(client: TcpStream, up: TcpStream, kind: routes::Kind, host: &str, sent: usize) {
    routes::note_used(kind);
    if let Some(a) = routes::serving_activity() {
        a.to_upstream(sent as u64);
    }
    note_path(kind, host);
    splice(client, up);
}

/// One line when a host starts travelling by another route, not one per
/// connection.
fn note_path(kind: routes::Kind, host: &str) {
    static LAST: std::sync::Mutex<Vec<(String, routes::Kind)>> = std::sync::Mutex::new(Vec::new());
    let Ok(mut last) = LAST.lock() else { return };
    match last.iter_mut().find(|(h, _)| h == host) {
        Some((_, k)) if *k == kind => return,
        Some((_, k)) => *k = kind,
        None => last.push((host.to_string(), kind)),
    }
    drop(last);
    crate::dns_forwarder::log_proxy(&format!("{host}: соединение идёт «{}»", kind.label()));
}

/// Walks the route table for one gate connection.
///
/// A route is judged by the first byte it brings back, not by accepting the
/// connection. A VPN client (Throne and every other sing-box or Xray front)
/// answers `200`, or completes TCP on its virtual adapter, *before* it has
/// dialled anything, so a route that carried nothing looked open, got the
/// client, and Antigravity sat in «TLS handshake timeout» with nothing in our
/// log (field report 2026-12-12). The ClientHello is kept and offered to the
/// next route while the silent one is still listened to; whichever answers
/// first gets the client.
fn serve_gate(client: TcpStream, host: &str, port: u16) {
    wait_for_a_route(host);
    let mut queue = routes::order(|k| route_usable(k, host));
    // Where the direct route was left out of the table it is tried anyway as
    // the last resort: the refusal it may earn is what the watch learns from.
    let listed = queue.len();
    if !queue.contains(&routes::Kind::Direct) {
        queue.push(routes::Kind::Direct);
    }
    walk_routes(client, host, port, queue, listed, open_route);
}

fn walk_routes(
    mut client: TcpStream,
    host: &str,
    port: u16,
    mut queue: Vec<routes::Kind>,
    listed: usize,
    open: impl Fn(routes::Kind, &str, u16) -> Option<Result<TcpStream, String>>,
) {
    let log = |line: &str| crate::dns_forwarder::log_proxy(line);
    let mut clock = Instant::now();
    let mut hello: Option<Hello> = None;
    let mut held: Vec<(routes::Kind, TcpStream)> = Vec::new();
    let mut retried = false;
    let mut at = 0;
    loop {
        if at == queue.len() {
            // One fresh connection on the best route that opened: a single
            // lost connection is commoner than a dead route.
            let again = queue.iter().copied().find(|k| open_before(&held, *k));
            match again {
                Some(kind) if !retried => {
                    retried = true;
                    queue.push(kind);
                }
                _ => break,
            }
        }
        if clock.elapsed() >= GATE_OPEN_BUDGET {
            break;
        }
        let kind = queue[at];
        let last_resort = at >= listed && !retried;
        at += 1;
        let opened = match open(kind, host, port) {
            Some(o) => o,
            None if hello.is_some() => continue,
            None => {
                let attempt = match kind {
                    routes::Kind::Group => try_group(client, host, port),
                    routes::Kind::Exits => try_builtin_exit(client, host, port),
                    _ => try_relay_route(client, host, port),
                };
                match attempt {
                    Ok(()) => return,
                    Err(returned) => client = returned,
                }
                routes::stumble(kind);
                continue;
            }
        };
        let mut up = match opened {
            Ok(up) => up,
            // Failed before any `200`: not the gate, just a route that would
            // not open. Out of the way of the next few connections.
            Err(why) => {
                if !last_resort {
                    log(&format!("{} {host}: {why}", kind.label()));
                    routes::stumble(kind);
                }
                continue;
            }
        };
        if hello.is_none() {
            if client.write_all(RESP_ESTABLISHED).is_err() {
                return;
            }
            // No limit: a pooling client opens connections ahead of use.
            client.set_read_timeout(None).ok();
            let waiting = Instant::now();
            let Some(first) = read_hello(&mut client) else {
                return;
            };
            clock = Instant::now();
            let stale = waiting.elapsed() > STALE_AFTER;
            if !first.replayable {
                if up.write_all(&first.bytes).is_ok() {
                    commit(client, up, kind, host, first.bytes.len());
                }
                return;
            }
            hello = Some(first);
            // Opened ahead of use and left idle: the VPN may have changed, or
            // the user's proxy been switched off, since. Dialled again.
            if stale {
                at -= 1;
                continue;
            }
        }
        let Some(first) = hello.as_ref() else { return };
        if let Err(e) = up.write_all(&first.bytes) {
            log(&format!("{} {host}: соединение оборвалось: {e}", kind.label()));
            continue;
        }
        held.push((kind, up));
        match first_answer(&client, &mut held, HELLO_WAIT) {
            First::Answer(i) => {
                let (kind, up) = held.swap_remove(i);
                if clock.elapsed() >= HELLO_WAIT {
                    log(&format!(
                        "{host}: ответ пришёл «{}» через {:.1} с",
                        kind.label(),
                        clock.elapsed().as_secs_f32()
                    ));
                }
                // The ones that lost must not stay open for the whole tunnel.
                held.clear();
                return commit(client, up, kind, host, first.bytes.len());
            }
            First::ClientGone => return client_gave_up(host, clock),
            First::Silence => {
                if held.iter().any(|(k, _)| *k == kind) {
                    log(&format!(
                        "{} {host}: соединение принято, но за {} с ни байта в ответ — пробую ещё раз",
                        kind.label(),
                        HELLO_WAIT.as_secs()
                    ));
                }
                if kind == routes::Kind::Vpn {
                    say_vpn_hint();
                }
                routes::bench_dropping(kind);
            }
        }
    }
    let Some(first) = hello else {
        log(&format!("{host}: ни один маршрут не открылся — Antigravity получит ошибку"));
        client.write_all(RESP_BAD_GATEWAY).ok();
        return;
    };
    match first_answer(&client, &mut held, HELLO_LAST_WAIT) {
        First::Answer(i) => {
            let (kind, up) = held.swap_remove(i);
            log(&format!(
                "{host}: ответ пришёл «{}» через {:.1} с",
                kind.label(),
                clock.elapsed().as_secs_f32()
            ));
            held.clear();
            commit(client, up, kind, host, first.bytes.len());
        }
        First::ClientGone => client_gave_up(host, clock),
        First::Silence => log(&format!(
            "{host}: ни один маршрут не ответил за {:.0} с — соединение закрыто",
            clock.elapsed().as_secs_f32()
        )),
    }
}

/// Whether `kind` is worth one more connection: it is still being listened to,
/// or nothing is and any of them will do.
fn open_before(held: &[(routes::Kind, TcpStream)], kind: routes::Kind) -> bool {
    held.is_empty() || held.iter().any(|(k, _)| *k == kind)
}

fn client_gave_up(host: &str, clock: Instant) {
    crate::dns_forwarder::log_proxy(&format!(
        "{host}: Antigravity не дождался ответа и закрыл соединение через {:.1} с (у него это «TLS handshake timeout»)",
        clock.elapsed().as_secs_f32()
    ));
}

/// Whether the proxy's listener is bound. The loopback listener hands its
/// connections to this one, so it is only worth answering DNS with a loopback
/// address while both are up.
static PROXY_BOUND: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn bound() -> bool {
    PROXY_BOUND.load(std::sync::atomic::Ordering::Relaxed)
}

/// How long a taken port is given to come free, and how often it is retried.
/// Fifteen seconds: long enough for somebody's ephemeral socket to close, short
/// enough that a permanently reserved port is reported while the user is still
/// looking at the menu.
const BIND_TRIES: u32 = 6;
const BIND_RETRY_WAIT: Duration = Duration::from_secs(3);

/// Takes the fixed port, retrying while something else holds it.
///
/// 53129 is inside Windows' **default dynamic port range** (49152-65535), so it
/// can be sitting in somebody's ephemeral client socket at the moment the relay
/// starts - a race that resolves itself in seconds. It can also be inside a range
/// Hyper-V/WSL/Docker has reserved (`netsh int ipv4 show excludedportrange`),
/// which never resolves; the retries cost 15 s and the log line then says which
/// of the two it was. Either way the caller must not claim the route: without a
/// listener the `HTTPS_PROXY` naming it breaks the machine's proxy-aware traffic
/// (G31), which is why the variable is only set once this has succeeded.
///
/// Since `2.15.0_2` a port that cannot be had is diagnosed (`portcheck`) and,
/// unless the refusal is security software's (which follows this program to any
/// port), the proxy moves to one outside the dynamic range and records it
/// (`adopt`), so the variable written after it names the port that answers.
fn bind_listener() -> Result<TcpListener, crate::gate::Blocker> {
    bind_from(port(), &FALLBACK_PORTS)
}

fn bind_from(first: u16, fallbacks: &[u16]) -> Result<TcpListener, crate::gate::Blocker> {
    let mut failed: Option<(std::io::Error, crate::portcheck::Cause)> = None;
    for attempt in 0..BIND_TRIES {
        match TcpListener::bind(addr_at(first)) {
            Ok(listener) => {
                if attempt > 0 {
                    crate::dns_forwarder::log_proxy(&format!(
                        "порт {} освободился с {}-й попытки",
                        first,
                        attempt + 1
                    ));
                }
                adopt(first);
                return Ok(listener);
            }
            Err(e) => {
                // Looked at once: which of the causes it is does not change
                // between tries, and the look costs a `netsh`.
                let cause = match failed.take() {
                    Some((_, cause)) => cause,
                    None => crate::portcheck::diagnose(addr_at(first), &e),
                };
                // A reservation or another program's listener does not go away
                // in fifteen seconds; a borrowed ephemeral port does.
                let lasting = matches!(
                    cause,
                    crate::portcheck::Cause::Reserved | crate::portcheck::Cause::Held(_)
                );
                failed = Some((e, cause));
                if lasting {
                    break;
                }
                if attempt + 1 < BIND_TRIES {
                    thread::sleep(BIND_RETRY_WAIT);
                }
            }
        }
    }
    let Some((err, cause)) = failed else {
        unreachable!("BIND_TRIES is not zero")
    };
    if cause.another_port_helps() {
        for other in fallbacks.iter().copied().filter(|p| *p != first) {
            if let Ok(listener) = TcpListener::bind(addr_at(other)) {
                crate::dns_forwarder::log_proxy(&format!(
                    "порт {} недоступен ({}) — локальный прокси перенесён на {}",
                    first, err, other
                ));
                adopt(other);
                return Ok(listener);
            }
        }
    }
    Err(cause.blocker("proxy", addr_at(first), &err))
}

/// How often a listener that could not be bound is tried again. A user who adds
/// the antivirus exception or closes the program holding the port gets the
/// bypass back within a minute, without a restart (P53).
pub const REBIND_EVERY: Duration = Duration::from_secs(60);

/// Runs the proxy until the process ends. Never returns while the socket holds;
/// while it cannot be had, says why (`gate::set_blocker`) and keeps trying.
pub fn run(if_index: u32) -> Result<(), String> {
    let mut said: Option<crate::gate::Blocker> = None;
    let listener = loop {
        match bind_listener() {
            Ok(listener) => {
                if said.is_some() {
                    crate::dns_forwarder::log_proxy(&format!(
                        "локальный прокси поднялся на порту {}",
                        port()
                    ));
                    crate::gate::set_blocker("proxy", None);
                }
                break listener;
            }
            Err(blocker) => {
                // Logged when the reason changes, not every minute.
                if said.as_ref() != Some(&blocker) {
                    crate::dns_forwarder::log_proxy(&format!(
                        "not started: не занять {} — {} ({})",
                        blocker.addr,
                        blocker.error,
                        match blocker.cause.as_str() {
                            "held" if !blocker.by.is_empty() =>
                                format!("порт занят программой {}", blocker.by),
                            "held" => "порт занят другой программой".to_string(),
                            "reserved" => "порт зарезервирован Windows".to_string(),
                            "denied" => "доступ запрещён — антивирус или файрвол".to_string(),
                            _ => "причина не определена".to_string(),
                        }
                    ));
                    said = Some(blocker.clone());
                }
                // Written every try, not only on a change: the record is dropped
                // as stale after `gate::STALE_AFTER`, and on Linux this is the
                // only thing that writes it - the card would go while the
                // problem stayed.
                crate::gate::set_blocker("proxy", Some(blocker));
                thread::sleep(REBIND_EVERY);
            }
        }
    };
    PROXY_BOUND.store(true, std::sync::atomic::Ordering::Relaxed);
    // Costs a loopback socket and nothing else: no key is generated, nothing is
    // put in a trust store, and a client that never points at this port never
    // notices it is here.

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        thread::spawn(move || serve(stream, if_index));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO: [u8; 13] = [0x16, 3, 1, 0, 8, 1, 0, 0, 4, 9, 9, 9, 9];

    /// A server that takes a connection, reads a ClientHello and then does what
    /// `answer` says: `Some(bytes)` to reply, `None` to say nothing.
    fn route_stub(answer: Option<&'static [u8]>) -> std::net::SocketAddr {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = l.local_addr().unwrap();
        thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                thread::spawn(move || {
                    let mut got = [0u8; HELLO.len()];
                    if s.read_exact(&mut got).is_err() {
                        return;
                    }
                    assert_eq!(got, HELLO);
                    if let Some(a) = answer {
                        s.write_all(a).ok();
                    }
                    let mut rest = Vec::new();
                    s.read_to_end(&mut rest).ok();
                });
            }
        });
        addr
    }

    fn client_pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (client, l.accept().unwrap().0)
    }

    /// The field case: the VPN client accepts and never answers. The client's
    /// own ClientHello has to reach the route that does.
    #[test]
    fn a_route_that_accepts_and_stays_silent_loses_the_client_to_one_that_answers() {
        let silent = route_stub(None);
        let good = route_stub(Some(b"server-hello"));
        let (mut client, served) = client_pair();
        thread::spawn(move || {
            walk_routes(
                served,
                "h",
                443,
                vec![routes::Kind::Vpn, routes::Kind::Direct],
                2,
                move |k, _, _| {
                    let to = if k == routes::Kind::Vpn { silent } else { good };
                    Some(TcpStream::connect(to).map_err(|e| e.to_string()))
                },
            )
        });
        client.set_read_timeout(Some(Duration::from_secs(9))).unwrap();
        let mut ok = vec![0u8; RESP_ESTABLISHED.len()];
        client.read_exact(&mut ok).unwrap();
        assert_eq!(ok, RESP_ESTABLISHED);
        client.write_all(&HELLO).unwrap();
        let mut got = [0u8; 12];
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"server-hello");
    }

    /// A slow route is not abandoned while the second connection is tried.
    #[test]
    fn the_first_of_the_held_routes_to_speak_wins_and_nothing_is_consumed() {
        let silent = TcpStream::connect(route_stub(None)).unwrap();
        let mut slow = TcpStream::connect(route_stub(Some(b"late"))).unwrap();
        slow.write_all(&HELLO).unwrap();
        let (_client, served) = client_pair();
        let mut held = vec![(routes::Kind::Vpn, silent), (routes::Kind::Own, slow)];
        let first = first_answer(&served, &mut held, Duration::from_secs(5));
        assert_eq!(first, First::Answer(1));
        let mut got = [0u8; 4];
        held[1].1.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"late");
    }

    #[test]
    fn a_client_that_hangs_up_ends_the_wait() {
        let silent = TcpStream::connect(route_stub(None)).unwrap();
        let (client, served) = client_pair();
        drop(client);
        let mut held = vec![(routes::Kind::Vpn, silent)];
        let first = first_answer(&served, &mut held, Duration::from_secs(5));
        assert_eq!(first, First::ClientGone);
    }

    #[test]
    fn a_hello_is_read_whole_even_across_records_and_other_bytes_pass_through() {
        let h = read_hello(&mut &HELLO[..]).unwrap();
        assert!(h.replayable);
        assert_eq!(h.bytes, HELLO);
        // The same message cut into two records.
        let split = [0x16, 3, 1, 0, 5, 1, 0, 0, 4, 9, 0x16, 3, 1, 0, 3, 9, 9, 9];
        let h = read_hello(&mut &split[..]).unwrap();
        assert!(h.replayable);
        assert_eq!(h.bytes, split);
        let h = read_hello(&mut &b"GET / HTTP/1.1"[..]).unwrap();
        assert!(!h.replayable);
        assert_eq!(h.bytes, b"G");
        assert!(read_hello(&mut &b""[..]).is_none());
    }

    /// Live: what the direct route would dial for each gate host - on Linux the
    /// provider pool's substituted address, never the system resolver's Google.
    ///
    ///     cargo test the_direct_route_dials_a_substituted_address -- --ignored --nocapture
    #[test]
    #[ignore = "needs a live network from a gated region; run with --ignored"]
    fn the_direct_route_dials_a_substituted_address() {
        for host in [
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
        ] {
            match gate_direct_addrs(host, 443) {
                Ok((addrs, pin)) => println!("{host:<36} -> {addrs:?} (pin {pin})"),
                Err(why) => println!("{host:<36} -> refused: {why}"),
            }
        }
    }

    /// The listener check must answer about the socket, and a refused connection
    /// must read as "no listener".
    ///
    /// This is the gate in front of `HTTPS_PROXY` (G31, I53). The helper it
    /// replaces returned `true` when it could not parse its own URL, i.e. it
    /// reported a dead proxy as a live one - the exact direction of error that
    /// leaves a user-wide variable pointing at nothing.
    #[test]
    fn a_socket_nobody_holds_reads_as_no_listener() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("ephemeral port");
        let addr = listener.local_addr().expect("addr");

        assert!(answers_at(addr), "a bound port must answer");
        assert!(
            wait_at(addr, Duration::from_secs(1)),
            "waiting on a bound port must return at once"
        );

        drop(listener);
        // The tests beside this one may be handed the port just freed, so a few
        // fresh ones are tried. A check that always says yes still fails.
        let closed = !answers_at(addr)
            || (0..5).any(|_| {
                let l = TcpListener::bind(("127.0.0.1", 0)).expect("ephemeral port");
                let addr = l.local_addr().expect("addr");
                drop(l);
                !answers_at(addr)
            });
        assert!(closed, "a closed port must not answer");
    }

    /// And it must keep looking for the whole budget rather than deciding on one
    /// probe: the port can be held for a few seconds by somebody's ephemeral
    /// socket while `bind_listener` retries it.
    #[test]
    fn waiting_for_a_listener_that_never_comes_costs_the_budget_and_says_no() {
        // Port 1, not an ephemeral one just released: the OS hands those out
        // again, and any other test in this process that binds a listener while
        // this one is waiting made it fail for a reason that has nothing to do
        // with what it tests. Nothing listens on tcpmux on Windows.
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 1));

        let budget = Duration::from_millis(600);
        let started = Instant::now();
        assert!(!wait_at(addr, budget));
        assert!(
            started.elapsed() >= budget,
            "gave up after {:?}, before the budget was spent",
            started.elapsed()
        );
    }

    /// A status line that lost its carriage returns is still valid Rust and
    /// still compiles - it just produces a response no HTTP client accepts.
    /// Written as raw byte values so no tool can normalise the test itself.
    #[test]
    fn status_lines_are_crlf_terminated() {
        for line in [RESP_ESTABLISHED, RESP_BAD_GATEWAY, RESP_NOT_ALLOWED] {
            assert_eq!(&line[line.len() - 4..], &[13u8, 10, 13, 10], "{:?}", line);
            assert!(!line[..line.len() - 4].contains(&10u8), "{:?}", line);
        }
    }

    /// A tunnel must not be closed by a budget that was only ever meant to bound
    /// the CONNECT handshake.
    ///
    /// The regression this pins: `upstream::open` left its ten-second reply budget
    /// on the socket it returned, `splice` handed that socket to `io::copy`, and a
    /// timeout reads as end-of-stream - so every tunnel through the user's own
    /// proxy or a built-in exit died at 10.3 s of silence. A pooling client
    /// reconnects on the failed reuse, which showed up as a long hang on
    /// "Authenticating" and 35 tunnels in 25 seconds in the log.
    ///
    /// Sixteen seconds of silence, comfortably past the old ten, then the tunnel
    /// is used - a live client would fail here, not at the handshake.
    ///
    ///     cargo test an_idle_tunnel_outlives_the_connect_budget -- --ignored --nocapture
    #[test]
    #[ignore = "holds a tunnel open for 16 s against a real route; needs a live network"]
    fn an_idle_tunnel_outlives_the_connect_budget() {
        use rustls::pki_types::ServerName;
        use rustls::ClientConnection;
        use std::net::TcpListener;

        const HOST: &str = "daily-cloudcode-pa.googleapis.com";
        const IDLE: Duration = Duration::from_secs(16);

        let listener = TcpListener::bind("127.0.0.1:0").expect("bound");
        let addr = listener.local_addr().expect("addr");
        thread::spawn(move || {
            let (sock, _) = listener.accept().expect("accepted");
            serve(sock, 0);
        });

        let mut client = TcpStream::connect(addr).expect("connected");
        client
            .write_all(
                format!("CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n").as_bytes(),
            )
            .expect("sent CONNECT");
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(client.read(&mut byte).expect("reply"), 1, "proxy hung up");
            head.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&head).contains(" 200"));

        let name = ServerName::try_from(HOST).expect("name");
        let mut tls = ClientConnection::new(probe_config(), name).expect("tls");
        let mut stream = rustls::Stream::new(&mut tls, &mut client);
        // Complete the handshake before going quiet, so the silence is measured on
        // an established tunnel - which is the state a pooled connection sits in.
        stream.flush().ok();

        thread::sleep(IDLE);

        stream
            .write_all(
                format!(
                    "GET /v1internal:probe HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("the tunnel was closed under an idle client");
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).expect("no answer after idling");
        assert!(
            buf[..n].starts_with(b"HTTP/"),
            "not an HTTP answer: {:?}",
            String::from_utf8_lossy(&buf[..n])
        );
        println!(
            "tunnel survived {} s idle and still carried a request",
            IDLE.as_secs()
        );
    }

    #[test]
    fn reads_the_connect_target() {
        assert_eq!(
            parse_connect(
                "CONNECT jetski-webchannel.googleapis.com:443 HTTP/1.1\r\nHost: x\r\n\r\n"
            ),
            Some(("jetski-webchannel.googleapis.com".to_string(), 443))
        );
        assert_eq!(
            parse_connect("connect example.com:8443 HTTP/1.1\r\n\r\n"),
            Some(("example.com".to_string(), 8443))
        );
        assert_eq!(
            parse_connect("CONNECT [::1]:443 HTTP/1.1\r\n\r\n"),
            Some(("::1".to_string(), 443))
        );
    }

    /// The bug the IDE actually hit. A client that opens a proxy socket and has
    /// not spoken yet must be closed in silence: answering it puts a status line
    /// where its CONNECT response belongs, and the client reports only "Proxy
    /// connection ended before receiving CONNECT response".
    #[test]
    fn a_socket_that_says_nothing_is_closed_without_an_answer() {
        use std::net::TcpListener;

        fn ask(send: Option<&'static [u8]>) -> Request {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            let writer = thread::spawn(move || {
                let mut c = TcpStream::connect(addr).unwrap();
                match send {
                    Some(bytes) => {
                        c.write_all(bytes).unwrap();
                        // Held open so the read cannot end on the socket closing
                        // instead of on the request being complete.
                        thread::sleep(Duration::from_millis(200));
                    }
                    None => drop(c),
                }
            });
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let got = read_connect(&mut sock);
            writer.join().ok();
            got
        }

        assert_eq!(ask(None), Request::Gone);
        assert_eq!(
            ask(Some(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")),
            Request::Malformed
        );
        assert_eq!(
            ask(Some(
                b"CONNECT a.googleapis.com:443 HTTP/1.1\r\nHost: a\r\n\r\n"
            )),
            Request::Connect("a.googleapis.com".to_string(), 443)
        );
    }

    /// Anything that is not a CONNECT is refused rather than guessed at.
    #[test]
    fn a_non_connect_request_is_refused() {
        assert_eq!(parse_connect("GET / HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_connect("CONNECT nohost HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_connect("CONNECT :443 HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_connect(""), None);
    }

    #[test]
    fn a_proxy_on_this_machine_or_the_lan_is_local_and_a_public_one_is_not() {
        for h in [
            "127.0.0.1",
            "localhost",
            "192.168.1.10",
            "10.0.0.2",
            "[::1]",
            "mybox",
        ] {
            assert!(is_local_host(h), "{h}");
        }
        for h in ["proxy.example.com", "203.0.113.5", "8.8.8.8"] {
            assert!(!is_local_host(h), "{h}");
        }
        // Not a gate host, or no loopback door: the name, always.
        assert_eq!(connect_target("127.0.0.1", "example.com"), "example.com");
        if !crate::loopback::active() {
            assert_eq!(
                connect_target("127.0.0.1", "daily-cloudcode-pa.googleapis.com"),
                "daily-cloudcode-pa.googleapis.com"
            );
        }
    }

    #[test]
    fn the_proxy_url_is_loopback() {
        assert!(proxy_url().starts_with("http://127.0.0.1:"));
    }

    /// P26: a port another program listens on is left at once - no fifteen
    /// seconds of retries for a holder that will not leave - and the proxy
    /// takes the next one, which becomes the port everything names.
    /// Windows only: on Linux the proxy never moves (`another_port_helps`).
    #[cfg(windows)]
    #[test]
    fn a_held_port_moves_the_proxy_to_the_next_one_at_once() {
        let holder = TcpListener::bind("127.0.0.1:0").unwrap();
        let held = holder.local_addr().unwrap().port();
        let free = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let started = Instant::now();
        let got = bind_from(held, &[free]).expect("moved to the free port");
        assert_eq!(got.local_addr().unwrap().port(), free);
        assert_eq!(port(), free);
        assert!(proxy_url().ends_with(&format!(":{free}")));
        assert!(started.elapsed() < BIND_RETRY_WAIT, "retried a held port");
    }

    /// With nowhere to go the failure is reported, naming who holds the port.
    #[test]
    fn a_held_port_with_nowhere_to_go_says_who_holds_it() {
        let holder = TcpListener::bind("127.0.0.1:0").unwrap();
        let held = holder.local_addr().unwrap().port();
        let b = bind_from(held, &[]).err().expect("nothing to move to");
        assert_eq!(b.what, "proxy");
        if cfg!(windows) {
            assert_eq!(b.cause, "held");
        }
        assert!(b.addr.ends_with(&format!(":{held}")));
    }

    // ---- waiting for a route instead of an instant 502.

    #[test]
    fn route_wait_returns_at_once_when_a_route_is_there() {
        let waited = wait_until(Duration::from_secs(5), Duration::from_millis(50), || true);
        assert!(waited.is_some_and(|w| w < Duration::from_millis(50)), "{waited:?}");
    }

    /// The tunnel comes back mid-wait: the connection goes on as soon as it
    /// does, not at the end of the budget.
    #[test]
    fn route_wait_ends_when_a_route_appears() {
        let started = Instant::now();
        let waited = wait_until(Duration::from_secs(5), Duration::from_millis(20), || {
            started.elapsed() >= Duration::from_millis(200)
        });
        let w = waited.expect("the route appeared inside the budget");
        assert!(w >= Duration::from_millis(200) && w < Duration::from_millis(1000), "{w:?}");
    }

    #[test]
    fn route_wait_gives_up_at_its_budget() {
        let started = Instant::now();
        assert!(wait_until(Duration::from_millis(150), Duration::from_millis(40), || false).is_none());
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(150) && took < Duration::from_millis(600), "{took:?}");
    }

    #[test]
    fn the_vpn_is_tried_on_an_unread_exit_only_without_third_parties() {
        assert!(vpn_exit_usable(Some(true), false));
        assert!(vpn_exit_usable(Some(true), true));
        assert!(!vpn_exit_usable(Some(false), false), "a Russian exit is refused anyway");
        assert!(vpn_exit_usable(None, false), "the VPN is the only route left");
        assert!(!vpn_exit_usable(None, true), "the pool is there to fall back on");
    }
}
