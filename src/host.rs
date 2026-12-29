//! Host URL normalization and overlay SSRF guard.
//!
//! Mirrors TypeScript `@bsv/message-box-client/src/host.ts`:
//! - [`normalize_message_box_host`] validates and canonicalizes an explicit or
//!   configured MessageBox host URL (`https:` anywhere, `http:` on loopback only,
//!   no credentials, query, or fragment, no trailing slashes).
//! - [`normalize_overlay_message_box_host`] enforces strict `https:` and rejects
//!   loopback, private/link-local/CGNAT IPs, and internal/reserved hostnames for
//!   untrusted overlay advertisements (SSRF protection).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

use crate::error::MessageBoxError;

/// Maximum accepted host URL length (bytes), matching TS `MAX_MESSAGE_BOX_HOST_LENGTH`.
pub const MAX_MESSAGE_BOX_HOST_LENGTH: usize = 2048;

const RESERVED_OVERLAY_SUFFIXES: &[&str] = &[
    ".localhost",
    ".local",
    ".localdomain",
    ".lan",
    ".home",
    ".internal",
    ".arpa",
    ".test",
    ".invalid",
    ".example",
    ".example.com",
    ".example.net",
    ".example.org",
];

const RESERVED_OVERLAY_EXACT: &[&str] = &["localhost", "example.com", "example.net", "example.org"];

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            lower == "localhost" || lower.ends_with(".localhost")
        }
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        None => false,
    }
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64; // 100.64.0.0/10
    let is_benchmark = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19); // 198.18.0.0/15
    let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0; // 192.0.0.0/24
    let is_reserved_e = octets[0] >= 240; // 240.0.0.0/4 + broadcast
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || octets[0] == 0
        || is_cgnat
        || is_benchmark
        || is_ietf_protocol
        || is_reserved_e
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    // Unconditionally block ALL IPv4-mapped (::ffff:0:0/96) and deprecated
    // IPv4-compatible (::/96) addresses to prevent dual-stack SSRF bypasses.
    let is_ipv4_mapped = ip.to_ipv4_mapped().is_some();
    let is_ipv4_compatible = segs[0..6] == [0, 0, 0, 0, 0, 0];
    // NAT64 well-known prefix (64:ff9b::/96) and local-use prefix (64:ff9b:1::/48)
    let is_nat64_well_known = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0];
    let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
    // 6to4 (2002::/16) and Teredo (2001:0000::/32)
    let is_6to4 = segs[0] == 0x2002;
    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
    // Discard-only (0100::/64) and benchmarking (2001:0002::/48)
    let is_discard = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
    let is_benchmark = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000;
    let is_unique_local = (segs[0] & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80; // fe80::/10
    let is_site_local = (segs[0] & 0xffc0) == 0xfec0; // fec0::/10 (deprecated)
    let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8; // 2001:db8::/32
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_ipv4_mapped
        || is_ipv4_compatible
        || is_nat64_well_known
        || is_nat64_local
        || is_6to4
        || is_teredo
        || is_discard
        || is_benchmark
        || is_unique_local
        || is_link_local
        || is_site_local
        || is_doc
}

fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

/// Return the canonical host string for `url`, stripping trailing DNS root dots
/// from domain hostnames while preserving IPv4 and bracketed IPv6 literals.
/// Returns `None` if the URL has no host or only trailing dots (e.g. `https://.`).
pub(crate) fn canonical_url_host(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Domain(domain) => {
            let trimmed = domain.trim_end_matches('.');
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_ascii_lowercase())
            }
        }
        Host::Ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(format!("[{ip}]")),
    }
}

fn format_canonical_url(url: &Url) -> String {
    let mut out = format!("{}://", url.scheme());
    if let Some(host) = canonical_url_host(url) {
        out.push_str(&host);
    }
    if let Some(port) = url.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    let path = url.path().trim_end_matches('/');
    if !path.is_empty() {
        out.push_str(path);
    }
    out
}

/// Validate and normalize a MessageBox host URL.
///
/// Rules (matching `@bsv/message-box-client/src/host.ts`):
/// - Non-empty, at most 2048 bytes, no ASCII/Unicode control characters.
/// - `https:` scheme, or `http:` strictly on loopback hosts (`localhost`,
///   `*.localhost`, `127.0.0.0/8`, `::1`).
/// - Must not contain userinfo (`user:pass@`), query string (`?...`), or fragment (`#...`).
/// - Trailing slashes and trailing DNS root dots are stripped and default ports
///   (`:443` / `:80`) omitted.
pub fn normalize_message_box_host(host: &str) -> Result<String, MessageBoxError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(MessageBoxError::Validation(
            "MessageBox host URL must not be empty".to_string(),
        ));
    }
    if trimmed.len() > MAX_MESSAGE_BOX_HOST_LENGTH {
        return Err(MessageBoxError::Validation(format!(
            "MessageBox host URL exceeds maximum length of {MAX_MESSAGE_BOX_HOST_LENGTH} bytes"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(MessageBoxError::Validation(
            "MessageBox host URL must not contain control characters".to_string(),
        ));
    }

    let url = Url::parse(trimmed).map_err(|e| {
        MessageBoxError::Validation(format!("invalid MessageBox host URL `{trimmed}`: {e}"))
    })?;

    if !url.username().is_empty() || url.password().is_some() {
        return Err(MessageBoxError::Validation(
            "MessageBox host URL must not contain credentials".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(MessageBoxError::Validation(
            "MessageBox host URL must not contain query parameters or fragments".to_string(),
        ));
    }
    if canonical_url_host(&url).is_none() {
        return Err(MessageBoxError::Validation(
            "MessageBox host URL must include a hostname".to_string(),
        ));
    }

    match url.scheme() {
        "https" => {}
        "http" if is_loopback_host(&url) => {}
        "http" => {
            return Err(MessageBoxError::Validation(format!(
                "MessageBox host URL `{trimmed}` must use https (http is only allowed for loopback hosts)"
            )));
        }
        scheme => {
            return Err(MessageBoxError::Validation(format!(
                "unsupported MessageBox host URL scheme `{scheme}`"
            )));
        }
    }

    Ok(format_canonical_url(&url))
}

/// Validate and normalize an untrusted overlay-advertised MessageBox host URL.
///
/// Enforces every rule of [`normalize_message_box_host`] plus SSRF protections:
/// - `https:` scheme only (`http:` is always rejected, even on loopback).
/// - Rejects private, loopback, link-local, CGNAT, multicast, and reserved IP literals.
/// - Rejects single-label hostnames, `localhost`, `.local`, `.internal`, `.lan`,
///   `.home`, `.arpa`, `.test`, `.invalid`, and `example.{com,net,org}`.
pub fn normalize_overlay_message_box_host(host: &str) -> Result<String, MessageBoxError> {
    let normalized = normalize_message_box_host(host)?;
    let url = Url::parse(&normalized).map_err(|e| {
        MessageBoxError::Validation(format!("invalid overlay host URL `{normalized}`: {e}"))
    })?;

    if url.scheme() != "https" {
        return Err(MessageBoxError::Validation(format!(
            "overlay-advertised host `{normalized}` must use https"
        )));
    }

    match url.host() {
        Some(Host::Ipv4(ip)) if is_disallowed_ip(IpAddr::V4(ip)) => {
            return Err(MessageBoxError::Validation(format!(
                "overlay-advertised host `{normalized}` targets a non-public IPv4 address"
            )));
        }
        Some(Host::Ipv6(ip)) if is_disallowed_ip(IpAddr::V6(ip)) => {
            return Err(MessageBoxError::Validation(format!(
                "overlay-advertised host `{normalized}` targets a non-public IPv6 address"
            )));
        }
        Some(Host::Domain(domain)) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if !lower.contains('.')
                || RESERVED_OVERLAY_EXACT.contains(&lower.as_str())
                || RESERVED_OVERLAY_SUFFIXES
                    .iter()
                    .any(|suffix| lower.ends_with(suffix))
            {
                return Err(MessageBoxError::Validation(format!(
                    "overlay-advertised host `{normalized}` uses a disallowed hostname"
                )));
            }
            // Catch dotted-quad or numeric IP strings that somehow parsed as Domain.
            if let Ok(ip) = lower.parse::<IpAddr>() {
                if is_disallowed_ip(ip) {
                    return Err(MessageBoxError::Validation(format!(
                        "overlay-advertised host `{normalized}` targets a non-public IP address"
                    )));
                }
            }
        }
        Some(Host::Ipv4(_)) | Some(Host::Ipv6(_)) => {}
        None => {
            return Err(MessageBoxError::Validation(
                "overlay-advertised host URL must include a hostname".to_string(),
            ));
        }
    }

    Ok(normalized)
}

/// Build an endpoint URL `{normalized_host}/{path}` with validated host normalization.
pub fn message_box_endpoint(host: &str, path: &str) -> Result<String, MessageBoxError> {
    let base = normalize_message_box_host(host)?;
    let clean_path = path.trim_start_matches('/');
    if clean_path.is_empty() {
        Ok(base)
    } else {
        Ok(format!("{base}/{clean_path}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_valid_hosts_and_loopback_http() {
        assert_eq!(
            normalize_message_box_host("  https://MessageBox.BSVBlockchain.org:443/  ").unwrap(),
            "https://messagebox.bsvblockchain.org"
        );
        assert_eq!(
            normalize_message_box_host("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            normalize_message_box_host("http://localhost:3000/api/").unwrap(),
            "http://localhost:3000/api"
        );
        assert_eq!(
            normalize_message_box_host("http://[::1]:8080/").unwrap(),
            "http://[::1]:8080"
        );
    }

    #[test]
    fn rejects_invalid_hosts() {
        for bad in [
            "",
            "   ",
            "http://messagebox.bsvblockchain.org",
            "ftp://messagebox.bsvblockchain.org",
            "https://user:pass@messagebox.bsvblockchain.org",
            "https://messagebox.bsvblockchain.org?foo=bar",
            "https://messagebox.bsvblockchain.org#frag",
            "https://messagebox.bsvblockchain.org/\r\nX-Injected: 1",
        ] {
            assert!(
                normalize_message_box_host(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
        let oversized = format!("https://example.com/{}", "a".repeat(2050));
        assert!(normalize_message_box_host(&oversized).is_err());
    }

    #[test]
    fn overlay_host_rejects_ssrf_targets_and_allows_public_https() {
        assert_eq!(
            normalize_overlay_message_box_host("https://messagebox.bsvblockchain.org/").unwrap(),
            "https://messagebox.bsvblockchain.org"
        );
        assert_eq!(
            normalize_overlay_message_box_host("https://1.1.1.1:8443/").unwrap(),
            "https://1.1.1.1:8443"
        );

        for ssrf in [
            "http://127.0.0.1:8080",
            "https://127.0.0.1",
            "https://localhost",
            "https://foo.localhost",
            "https://169.254.169.254",
            "https://10.0.0.1",
            "https://172.16.0.5",
            "https://192.168.1.1",
            "https://100.64.0.1",
            "https://[::1]",
            "https://[fc00::1]",
            "https://[fe80::1]",
            "https://[::ffff:127.0.0.1]",
            "https://[::ffff:1.1.1.1]",
            "https://[::127.0.0.1]",
            "https://[::1.1.1.1]",
            "https://[64:ff9b::169.254.169.254]",
            "https://[64:ff9b:1::1]",
            "https://[2002:7f00:0001::1]",
            "https://[2001:0000::1]",
            "https://[0100::1]",
            "https://[2001:2::1]",
            "https://localhost.",
            "https://foo.localhost.",
            "https://metadata.internal",
            "https://printer.local",
            "https://intranet",
            "https://example.com",
        ] {
            assert!(
                normalize_overlay_message_box_host(ssrf).is_err(),
                "expected overlay host `{ssrf}` to be rejected"
            );
        }
    }

    /// P1-2: trailing dots on DNS hostnames canonicalize identically to the
    /// non-trailing-dot form, and dot-only hosts are rejected.
    #[test]
    fn trailing_dot_hosts_canonicalize_and_dot_only_rejected() {
        assert_eq!(
            normalize_message_box_host("https://MessageBox.BSVBlockchain.org.:443/").unwrap(),
            "https://messagebox.bsvblockchain.org"
        );
        assert_eq!(
            normalize_message_box_host("https://relay.example../path/").unwrap(),
            "https://relay.example/path"
        );
        assert_eq!(
            normalize_overlay_message_box_host("https://messagebox.bsvblockchain.org./").unwrap(),
            "https://messagebox.bsvblockchain.org"
        );
        assert!(normalize_message_box_host("https://./").is_err());
        assert!(normalize_message_box_host("https://.../").is_err());
    }
}
