//! Compatibility boundary for the removed author-operated proxy route.
//! Always unavailable, including when an old settings file contains credentials.
use std::net::TcpStream;

pub fn available() -> bool { false }
pub fn bench_current_server() -> bool { false }
pub fn probe_health() {}
pub fn tunnel(client: TcpStream, _host: &str, _port: u16) -> Result<(), TcpStream> { Err(client) }
