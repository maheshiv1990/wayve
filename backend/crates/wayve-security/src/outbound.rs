//! The one guard for requests the server makes to an address a user supplied
//! (CASA 5.1.5, server-side request forgery).
//!
//! A webhook URL, a Jira or GitLab base URL, an SSO issuer, a SIEM endpoint, an
//! MCP or AI base URL and an IMAP/SMTP host are all typed in by a user and then
//! fetched from inside our network. Without a guard they can point the backend
//! at things only the backend can reach: the cloud metadata service, Redis,
//! Postgres, other containers.
//!
//! Three pieces, used together:
//!
//! - [`parse_public_url`] / [`check_url`] check the URL itself: https only, no
//!   credentials in it, not a local name, and not an internal IP written
//!   literally. `check_url` also resolves the host, for a clear error when the
//!   address is saved.
//! - [`client_builder`] / [`client`] give an HTTP client that never follows a
//!   redirect and resolves names through [`GuardedResolver`], which refuses a
//!   host with any internal address. The connection is made to the addresses
//!   the resolver vetted, so a DNS answer that changes between check and
//!   connect (rebinding) cannot get past it.
//! - [`resolve_host`] does the same for raw TCP (IMAP, SMTP): connect to the
//!   addresses it returns, never to the host name again.
//!
//! Call the URL check when the address is saved **and** before every request;
//! always send with a guarded client.
//!
//! `OUTBOUND_ALLOW_PRIVATE_HOSTS=1` (or the older `MCP_ALLOW_PRIVATE_HOSTS=1`)
//! turns the address checks off so tests and a dev stack can reach a loopback
//! mock. It is ignored when `RWAYVE_ENV=production`.

use once_cell::sync::Lazy;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Client, ClientBuilder, Url};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

/// Why an outbound address was refused. The messages are safe to show a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OutboundError {
    #[error("the URL is not valid")]
    InvalidUrl,
    #[error("the URL must use https")]
    NotHttps,
    #[error("the URL must not contain a username or password")]
    HasCredentials,
    #[error("the address must be a public host")]
    NotPublic,
    #[error("the host could not be resolved")]
    Unresolvable,
}

fn env_flag(name: &str) -> bool {
    matches!(std::env::var(name).as_deref(), Ok("1") | Ok("true"))
}

fn is_production() -> bool {
    let env = std::env::var("RWAYVE_ENV")
        .or_else(|_| std::env::var("ENV"))
        .unwrap_or_default();
    env.trim().eq_ignore_ascii_case("production")
}

/// Whether the address checks are switched off for tests and local development.
/// Never true in production, whatever the variables say.
pub fn allow_private_hosts() -> bool {
    let asked = env_flag("OUTBOUND_ALLOW_PRIVATE_HOSTS") || env_flag("MCP_ALLOW_PRIVATE_HOSTS");
    if asked && is_production() {
        warn!(target: "auth", "OUTBOUND_ALLOW_PRIVATE_HOSTS is ignored in production");
        return false;
    }
    asked
}

fn is_blocked_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        // 169.254.0.0/16, which holds the cloud metadata endpoint.
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        // 0.0.0.0/8 "this network"
        || o[0] == 0
        // 100.64.0.0/10 carrier-grade NAT
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 192.88.99.0/24 6to4 relay anycast
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        // 198.18.0.0/15 benchmarking
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        // 240.0.0.0/4 reserved
        || o[0] >= 240
}

fn embedded_v4(high: u16, low: u16) -> Ipv4Addr {
    Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8)
}

fn is_blocked_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let s = ip.segments();
    // IPv4-mapped (::ffff:a.b.c.d) and the old IPv4-compatible (::a.b.c.d)
    // forms reach the IPv4 address they carry.
    if s[..5] == [0, 0, 0, 0, 0] && (s[5] == 0xffff || s[5] == 0) {
        return is_blocked_v4(embedded_v4(s[6], s[7]));
    }
    // NAT64 64:ff9b::/96 carries an IPv4 address; 64:ff9b:1::/48 is local use.
    if s[0] == 0x64 && s[1] == 0xff9b {
        if s[2] == 1 {
            return true;
        }
        if s[2..6] == [0, 0, 0, 0] {
            return is_blocked_v4(embedded_v4(s[6], s[7]));
        }
    }
    // 6to4 2002::/16 carries an IPv4 address in the next 32 bits.
    if s[0] == 0x2002 {
        return is_blocked_v4(embedded_v4(s[1], s[2]));
    }
    // Teredo 2001::/32 tunnels to an IPv4 host; 2001:db8::/32 is documentation.
    if s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0db8) {
        return true;
    }
    // 100::/64 discard-only
    if s[..4] == [0x0100, 0, 0, 0] {
        return true;
    }
    // fc00::/7 unique-local, fe80::/10 link-local, fec0::/10 site-local
    (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0
}

/// True when `ip` is not a public, routable address and must be refused.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

/// Names that never leave the machine or the local network.
fn is_local_name(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
}

/// Check a host name or literal IP without resolving it.
fn check_host_static(host: &str) -> Result<(), OutboundError> {
    let host = host.trim().to_ascii_lowercase();
    // A URL host carries IPv6 in brackets.
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return if is_blocked_ip(ip) {
            Err(OutboundError::NotPublic)
        } else {
            Ok(())
        };
    }
    if is_local_name(&host) {
        return Err(OutboundError::NotPublic);
    }
    Ok(())
}

/// Parse a user-supplied URL and refuse anything that is not `https` to a
/// public-looking host. Resolves nothing, so it is cheap enough to call before
/// every request; the guarded client checks what the name resolves to.
pub fn parse_public_url(url: &str) -> Result<Url, OutboundError> {
    let parsed = Url::parse(url.trim()).map_err(|_| OutboundError::InvalidUrl)?;
    let host = parsed.host_str().ok_or(OutboundError::InvalidUrl)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OutboundError::HasCredentials);
    }
    if allow_private_hosts() {
        return match parsed.scheme() {
            "http" | "https" => Ok(parsed),
            _ => Err(OutboundError::NotHttps),
        };
    }
    if parsed.scheme() != "https" {
        return Err(OutboundError::NotHttps);
    }
    check_host_static(host)?;
    Ok(parsed)
}

/// [`parse_public_url`], then resolve the host and refuse it when any address
/// it resolves to is internal. For the moment an address is saved.
pub async fn check_url(url: &str) -> Result<Url, OutboundError> {
    let parsed = parse_public_url(url)?;
    if allow_private_hosts() {
        return Ok(parsed);
    }
    let host = parsed.host_str().ok_or(OutboundError::InvalidUrl)?;
    let port = parsed.port_or_known_default().unwrap_or(443);
    resolve_host(host, port).await?;
    Ok(parsed)
}

/// Resolve `host` and return its addresses, refusing the host when it is a
/// local name or any address is internal. Connect to the returned addresses,
/// not to the name, so the answer cannot change in between.
pub async fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, OutboundError> {
    let host = host.trim();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.is_empty() {
        return Err(OutboundError::InvalidUrl);
    }
    let open = allow_private_hosts();
    if !open {
        check_host_static(host)?;
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare, port))
        .await
        .map_err(|_| OutboundError::Unresolvable)?
        .collect();
    if addrs.is_empty() {
        return Err(OutboundError::Unresolvable);
    }
    if !open && addrs.iter().any(|addr| is_blocked_ip(addr.ip())) {
        warn!(target: "auth", "outbound host refused: resolves to an internal address");
        return Err(OutboundError::NotPublic);
    }
    Ok(addrs)
}

/// DNS resolver for guarded clients: a name with any internal address does not
/// resolve at all. reqwest connects to what this returns.
#[derive(Debug, Clone, Copy, Default)]
pub struct GuardedResolver;

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addrs = resolve_host(name.as_str(), 0).await?;
            let addrs: Addrs = Box::new(addrs.into_iter());
            Ok::<Addrs, Box<dyn std::error::Error + Send + Sync>>(addrs)
        })
    }
}

/// A client builder for user-supplied addresses: redirects off (a 302 could
/// point anywhere), no proxy (it would do the resolving instead of us), names
/// resolved through [`GuardedResolver`]. Add timeouts and build.
///
/// A literal IP in the URL is not resolved, so the URL must still go through
/// [`parse_public_url`] first.
pub fn client_builder() -> ClientBuilder {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(GuardedResolver))
}

static CLIENT: Lazy<Client> = Lazy::new(|| {
    client_builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        // No fallback: an unguarded client here would silently drop the guard.
        .unwrap_or_else(|e| panic!("guarded HTTP client build failed: {e}"))
});

/// The shared guarded client (10 s connect, 30 s total).
pub fn client() -> &'static Client {
    &CLIENT
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or_else(|e| panic!("bad test ip {s}: {e}"))
    }

    #[test]
    fn internal_ipv4_ranges_are_blocked() {
        for addr in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "0.1.2.3",
            "100.64.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.255",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(is_blocked_ip(ip(addr)), "{addr} should be blocked");
        }
    }

    #[test]
    fn internal_ipv6_ranges_are_blocked() {
        for addr in [
            "::1",
            "::",
            "ff02::1",
            "fd00::1",
            "fe80::1",
            "fec0::1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "2002:a9fe:a9fe::1",
            "2002:7f00:1::1",
            "2001::1",
            "2001:db8::1",
            "100::1",
        ] {
            assert!(is_blocked_ip(ip(addr)), "{addr} should be blocked");
        }
    }

    #[test]
    fn public_addresses_are_allowed() {
        for addr in [
            "8.8.8.8",
            "1.1.1.1",
            "198.17.255.255",
            "198.20.0.1",
            "2606:4700:4700::1111",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(!is_blocked_ip(ip(addr)), "{addr} should be allowed");
        }
    }

    // The env-dependent cases run with the bypass unset, which is how every
    // test process starts; tests that set it are `#[serial]` and unset it.

    #[test]
    fn url_must_be_https_to_a_public_host() {
        if allow_private_hosts() {
            return;
        }
        assert!(parse_public_url("https://example.com/hook").is_ok());
        for (url, want) in [
            ("http://example.com/hook", OutboundError::NotHttps),
            ("ftp://example.com", OutboundError::NotHttps),
            ("not a url", OutboundError::InvalidUrl),
            (
                "https://user:pw@example.com/",
                OutboundError::HasCredentials,
            ),
            ("https://localhost/x", OutboundError::NotPublic),
            ("https://LOCALHOST./x", OutboundError::NotPublic),
            ("https://api.localhost/x", OutboundError::NotPublic),
            ("https://redis.internal/x", OutboundError::NotPublic),
            ("https://printer.local/x", OutboundError::NotPublic),
            ("https://127.0.0.1/x", OutboundError::NotPublic),
            ("https://169.254.169.254/latest", OutboundError::NotPublic),
            ("https://[::1]/x", OutboundError::NotPublic),
            ("https://[::ffff:10.0.0.1]/x", OutboundError::NotPublic),
            // Other spellings of 127.0.0.1 are normalised by the URL parser.
            ("https://2130706433/x", OutboundError::NotPublic),
            ("https://0x7f.0.0.1/x", OutboundError::NotPublic),
            ("https://017700000001/x", OutboundError::NotPublic),
        ] {
            assert_eq!(parse_public_url(url).err(), Some(want), "{url}");
        }
    }

    #[test]
    fn a_public_looking_name_is_not_trusted_by_its_prefix() {
        if allow_private_hosts() {
            return;
        }
        // The old checks were `starts_with("http://localhost")`.
        assert_eq!(
            parse_public_url("http://localhost.attacker.tld/x").err(),
            Some(OutboundError::NotHttps)
        );
        assert_eq!(
            parse_public_url("https://example.com@127.0.0.1/x").err(),
            Some(OutboundError::HasCredentials)
        );
    }

    /// Needs the network, so it is not part of the normal run:
    /// `cargo test -p wayve-security outbound -- --ignored`.
    #[tokio::test]
    #[ignore = "needs network and public DNS"]
    async fn the_guarded_client_reaches_public_hosts_only() {
        if allow_private_hosts() {
            return;
        }
        let ok = client().get("https://example.com/").send().await;
        assert!(ok.is_ok(), "{ok:?}");
        // A public name whose DNS answer is 127.0.0.1: the URL looks fine, so
        // only the resolver can stop it.
        assert!(parse_public_url("https://localtest.me/").is_ok());
        let refused = client().get("https://localtest.me/").send().await;
        assert!(refused.is_err(), "{refused:?}");
        assert_eq!(
            check_url("https://localtest.me/").await.err(),
            Some(OutboundError::NotPublic)
        );
    }

    #[tokio::test]
    async fn resolving_refuses_local_names_and_literal_internal_ips() {
        if allow_private_hosts() {
            return;
        }
        for host in ["localhost", "127.0.0.1", "[::1]", "169.254.169.254", ""] {
            assert!(resolve_host(host, 443).await.is_err(), "{host}");
        }
        assert_eq!(
            check_url("https://10.0.0.1/x").await.err(),
            Some(OutboundError::NotPublic)
        );
    }
}
