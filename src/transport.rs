//! The one door every relay HTTP request goes through.
//!
//! Every send, list, ack, permission and quote call reaches the relay through
//! [`RelayHttp`]. It holds the BRC-103 transport behind the [`HttpTransport`]
//! trait, so a response is turned into a client result in exactly one place,
//! the relay identity pin is checked there before any body is used, and sends
//! and lists wait out the relay's rate limit there ([`RateGate`]).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bsv::auth::clients::auth_fetch::AuthFetch;
use bsv::wallet::interfaces::WalletInterface;

use crate::error::MessageBoxError;

/// The longest wait the client takes from a relay's rate-limit answer.
pub(crate) const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);
/// The wait when a rate-limit answer names none, and the shortest one the
/// client takes, so a resend never follows a refusal at once.
pub(crate) const DEFAULT_RETRY_AFTER: Duration = Duration::from_secs(1);
/// How long one send or list waits, in all, on the relay's rate limit before
/// it returns [`MessageBoxError::RateLimited`].
pub(crate) const DEFAULT_RATE_LIMIT_WAIT: Duration = MAX_RETRY_AFTER;

/// Maximum error response body size parsed as JSON (64 KiB).
/// Larger non-2xx bodies skip JSON deserialization to avoid CPU/heap DoS.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// One relay HTTP response.
#[derive(Debug, Clone)]
pub(crate) struct RelayResponse {
    pub status: u16,
    /// Response headers. Over BRC-104 only the signed `x-bsv-*` headers (and
    /// `content-type`) reach the client.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    /// The identity key the server proved in the BRC-103 handshake. `AuthFetch`
    /// fills it on every authenticated response.
    pub server_identity_key: Option<String>,
}

impl RelayResponse {
    pub(crate) fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The error a non-2xx response stands for.
    ///
    /// - A rate-limit refusal (HTTP 429, or a body with `reason:
    ///   "rate_limited"`) is [`MessageBoxError::RateLimited`]. The relay's body
    ///   has no `code`; the wait comes from the body's `retry_after` (seconds),
    ///   else the `Retry-After` header, else the signed `x-bsv-retry-after`
    ///   header (the only one BRC-104 delivers), kept between
    ///   [`DEFAULT_RETRY_AFTER`] and [`MAX_RETRY_AFTER`], and
    ///   [`DEFAULT_RETRY_AFTER`] when none is given.
    /// - A JSON body naming a `code` (or, from the identity gate, an `error`)
    ///   is [`MessageBoxError::Relay`].
    /// - Anything else is [`MessageBoxError::Http`].
    pub(crate) fn error(&self, url: &str) -> MessageBoxError {
        let body: Option<serde_json::Map<String, serde_json::Value>> =
            if self.body.len() <= MAX_ERROR_BODY_BYTES {
                serde_json::from_slice(&self.body).ok()
            } else {
                tracing::warn!(
                    status = self.status,
                    body_bytes = self.body.len(),
                    max_bytes = MAX_ERROR_BODY_BYTES,
                    "skipping JSON parse of oversized relay error body"
                );
                None
            };
        let field = |name: &str| {
            body.as_ref()
                .and_then(|b| b.get(name))
                .and_then(|v| v.as_str())
        };

        if self.status == 429 || field("reason") == Some("rate_limited") {
            let header_seconds = self
                .header_seconds("retry-after")
                .or_else(|| self.header_seconds("x-bsv-retry-after"));
            return rate_limited(body.as_ref(), header_seconds);
        }

        if let Some(code) = field("code").or_else(|| field("error")) {
            return MessageBoxError::relay(
                self.status,
                code,
                field("description").unwrap_or_default(),
            );
        }

        MessageBoxError::Http(self.status, url.to_string())
    }

    fn header_seconds(&self, name: &str) -> Option<u64> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v.trim().parse().ok())
    }

    fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The relay's rate-limit refusal as an error. The wait is the body's
/// `retry_after` (seconds), else `header_seconds`, kept between
/// [`DEFAULT_RETRY_AFTER`] and [`MAX_RETRY_AFTER`]; [`DEFAULT_RETRY_AFTER`]
/// when neither names one. The same body arrives over HTTP (a 429) and over
/// the WebSocket (`messageFailed`).
pub(crate) fn rate_limited(
    body: Option<&serde_json::Map<String, serde_json::Value>>,
    header_seconds: Option<u64>,
) -> MessageBoxError {
    let seconds = body
        .and_then(|b| b.get("retry_after"))
        .and_then(|v| v.as_u64())
        .or(header_seconds);
    MessageBoxError::rate_limited(
        seconds
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_RETRY_AFTER)
            .clamp(DEFAULT_RETRY_AFTER, MAX_RETRY_AFTER),
        body.and_then(|b| b.get("tier"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
    )
}

/// An authenticated HTTP transport: `AuthFetch` in production, a scripted
/// stand-in in tests.
#[async_trait]
pub(crate) trait HttpTransport: Send + Sync {
    async fn fetch(
        &self,
        url: &str,
        method: &str,
        body: Option<Vec<u8>>,
        headers: Option<HashMap<String, String>>,
    ) -> Result<RelayResponse, MessageBoxError>;
}

/// Classify a `bsv-sdk` `AuthError` from `AuthFetch` into a `MessageBoxError`.
///
/// Published `bsv-sdk 0.8.0` rejects unsigned HTTP 429 responses (such as
/// per-IP edge rate limits) as `AuthError::TransportError("HTTP 429 ...")`
/// rather than returning a response struct. Anchoring on the `TransportError`
/// variant and its `"HTTP 429 "` prefix maps it to [`MessageBoxError::RateLimited`]
/// so [`RateGate`] engages immediately without misclassifying arbitrary URLs or
/// non-transport errors.
pub(crate) fn classify_auth_error(err: bsv::auth::AuthError) -> MessageBoxError {
    if let bsv::auth::AuthError::TransportError(ref msg) = err {
        if is_unsigned_429_transport_error(msg) {
            let retry_after = extract_retry_after_seconds(msg)
                .map(Duration::from_secs)
                .unwrap_or(DEFAULT_RETRY_AFTER)
                .clamp(DEFAULT_RETRY_AFTER, MAX_RETRY_AFTER);
            return MessageBoxError::rate_limited(retry_after, None);
        }
    }
    MessageBoxError::Auth(err.to_string())
}

fn is_unsigned_429_transport_error(msg: &str) -> bool {
    let trimmed = msg.trim_start();
    trimmed.starts_with("HTTP 429 ") || trimmed.starts_with("HTTP 429:") || trimmed == "HTTP 429"
}

fn extract_retry_after_seconds(err: &str) -> Option<u64> {
    let lower = err.to_ascii_lowercase();
    for marker in [
        "retry-after:",
        "retry-after=",
        "retry_after:",
        "retry_after=",
    ] {
        if let Some((_, rest)) = lower.split_once(marker) {
            let digits: String = rest
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(secs) = digits.parse::<u64>() {
                return Some(secs);
            }
        }
    }
    None
}

#[async_trait]
impl<W> HttpTransport for AuthFetch<W>
where
    W: WalletInterface + Clone + Send + Sync + 'static,
{
    async fn fetch(
        &self,
        url: &str,
        method: &str,
        body: Option<Vec<u8>>,
        headers: Option<HashMap<String, String>>,
    ) -> Result<RelayResponse, MessageBoxError> {
        let response = AuthFetch::fetch(self, url, method, body, headers)
            .await
            .map_err(classify_auth_error)?;
        Ok(RelayResponse {
            status: response.status,
            headers: response.headers,
            body: response.body,
            server_identity_key: response.server_identity_key,
        })
    }
}

/// Normalise an identity key for comparison: trimmed, lowercase hex.
pub(crate) fn normalize_identity_key(key: &str) -> String {
    key.trim().to_ascii_lowercase()
}

/// Whether `key` is a canonical 66-character compressed secp256k1 public key
/// (`02` or `03` prefix followed by 64 ASCII hex digits).
pub(crate) fn is_valid_compressed_pubkey_hex(key: &str) -> bool {
    let trimmed = key.trim();
    trimmed.len() == 66
        && (trimmed.starts_with("02") || trimmed.starts_with("03"))
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A relay host URL in the form two spellings of one host share: scheme and
/// host lowercase, trailing DNS dots stripped, the scheme's default port
/// dropped, no trailing slash.
fn normalize_host(host: &str) -> String {
    let host = host.trim();
    match url::Url::parse(host) {
        Ok(url) => {
            let canonical_host = crate::host::canonical_url_host(&url).unwrap_or_default();
            let mut normal = format!("{}://{canonical_host}", url.scheme());
            if let Some(port) = url.port() {
                normal.push_str(&format!(":{port}"));
            }
            normal.push_str(url.path().trim_end_matches('/'));
            normal
        }
        Err(_) => host.trim_end_matches('/').to_ascii_lowercase(),
    }
}

/// Whether `a` and `b` name one relay host, after [`normalize_host`].
pub(crate) fn same_host(a: &str, b: &str) -> bool {
    normalize_host(a) == normalize_host(b)
}

/// Whether `url` is the relay host `host` or a path on it, after
/// [`normalize_host`].
pub(crate) fn is_on_host(url: &str, host: &str) -> bool {
    let url = normalize_host(url);
    let host = normalize_host(host);
    url.strip_prefix(&host)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Check a server's proven identity against the pin. With no pin every server
/// passes; with a pin, a different key or no key at all is refused.
pub(crate) fn check_relay_identity(
    expected: Option<&str>,
    observed: Option<&str>,
) -> Result<(), MessageBoxError> {
    let Some(expected) = expected else {
        return Ok(());
    };
    match observed.map(normalize_identity_key) {
        Some(observed) if observed == expected => Ok(()),
        observed => Err(MessageBoxError::relay_identity_mismatch(expected, observed)),
    }
}

/// Maximum number of host entries retained in [`RateGate`].
const MAX_RATE_GATE_HOSTS: usize = 512;

/// The relay's rate-limit holds, one per relay host, shared by every clone of
/// a client's [`RelayHttp`].
///
/// The relay charges HTTP sends, WebSocket sends and lists to one budget per
/// identity, and answers an exhausted budget with `retry_after`. A hold
/// records that answer, so the client's next send or list to that relay
/// waits it out instead of spending a request on a refusal it already knows.
#[derive(Clone, Default)]
pub(crate) struct RateGate {
    holds: Arc<std::sync::Mutex<HashMap<String, Hold>>>,
}

#[derive(Clone)]
struct Hold {
    until: tokio::time::Instant,
    tier: Option<String>,
}

impl RateGate {
    fn holds(&self) -> std::sync::MutexGuard<'_, HashMap<String, Hold>> {
        // A poisoned map still holds valid instants; keep using it.
        self.holds.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// One key for every spelling of a host, as [`same_host`] compares them.
    fn key(host: &str) -> String {
        normalize_host(host)
    }

    /// Hold `host` for `retry_after` from now. A hold that ends later stays.
    pub(crate) fn hold(&self, host: &str, retry_after: Duration, tier: Option<String>) {
        let now = tokio::time::Instant::now();
        let until = now + retry_after;
        let mut holds = self.holds();
        // Evict expired entries opportunistically to prevent unbounded growth.
        holds.retain(|_, h| h.until > now);
        let key = Self::key(host);
        if !holds.contains_key(&key) && holds.len() >= MAX_RATE_GATE_HOSTS {
            if let Some(evict_key) = holds
                .iter()
                .min_by_key(|(_, h)| h.until)
                .map(|(k, _)| k.clone())
            {
                holds.remove(&evict_key);
            }
        }
        if holds.get(&key).is_none_or(|h| h.until < until) {
            holds.insert(key, Hold { until, tier });
        }
        crate::client::shrink_map_if_oversized(&mut holds);
    }

    /// Wait until `host` is not held. When the hold ends after `deadline`,
    /// return [`MessageBoxError::RateLimited`] with the time left, at once.
    pub(crate) async fn wait(
        &self,
        host: &str,
        deadline: tokio::time::Instant,
    ) -> Result<(), MessageBoxError> {
        let key = Self::key(host);
        loop {
            let hold = {
                let mut holds = self.holds();
                let Some(hold) = holds.get(&key).cloned() else {
                    return Ok(());
                };
                let now = tokio::time::Instant::now();
                if hold.until <= now {
                    holds.remove(&key);
                    crate::client::shrink_map_if_oversized(&mut holds);
                    return Ok(());
                }
                hold
            };
            let now = tokio::time::Instant::now();
            if hold.until <= now {
                let mut holds = self.holds();
                holds.remove(&key);
                crate::client::shrink_map_if_oversized(&mut holds);
                return Ok(());
            }
            if hold.until > deadline {
                return Err(MessageBoxError::rate_limited(hold.until - now, hold.tier));
            }
            // Look again after the sleep: a later refusal may have extended it.
            tokio::time::sleep_until(hold.until).await;
        }
    }
}

/// Extract the canonical origin (`scheme://host[:port]`) for a URL,
/// stripping trailing DNS root dots from domain hostnames.
pub(crate) fn url_origin(url: &str) -> String {
    let trimmed = url.trim();
    match url::Url::parse(trimmed) {
        Ok(parsed) => {
            let canonical_host = crate::host::canonical_url_host(&parsed).unwrap_or_default();
            let mut out = format!("{}://{canonical_host}", parsed.scheme());
            if let Some(port) = parsed.port() {
                out.push(':');
                out.push_str(&port.to_string());
            }
            out
        }
        Err(_) => normalize_host(trimmed),
    }
}

/// Maximum number of automatic per-origin TOFU identity pins stored by [`RelayHttp`].
///
/// Once saturated, new unpinned origins are refused fail-closed rather than
/// silently evicting an existing TOFU pin (which would enable pin-eviction MITM
/// downgrade attacks via attacker-controlled overlay host advertisements).
const MAX_TOFU_ORIGIN_PINS: usize = 1_024;

/// Per-origin relay identity pin store.
///
/// - Explicit caller-supplied pins (`max_entries: None`) are never evicted.
/// - Automatic TOFU pins (`max_entries: Some(cap)`) fail closed on capacity
///   saturation so an attacker cannot flood distinct origins to evict and
///   downgrade an existing relay's pin.
pub(crate) struct PinStore {
    entries: std::sync::RwLock<HashMap<String, String>>,
    max_entries: Option<usize>,
}

impl PinStore {
    /// Create a non-evictable pin store for caller-configured explicit pins.
    pub(crate) fn unbounded() -> Self {
        Self {
            entries: std::sync::RwLock::new(HashMap::new()),
            max_entries: None,
        }
    }

    /// Create a bounded fail-closed pin store for automatic TOFU pins.
    pub(crate) fn bounded_fail_closed(max_entries: usize) -> Self {
        Self {
            entries: std::sync::RwLock::new(HashMap::new()),
            max_entries: Some(max_entries),
        }
    }

    pub(crate) fn get(&self, origin: &str) -> Option<String> {
        let map = self.entries.read().unwrap_or_else(|p| p.into_inner());
        map.get(origin).cloned()
    }

    pub(crate) fn insert(&self, origin: String, key: String) {
        let mut map = self.entries.write().unwrap_or_else(|p| p.into_inner());
        map.insert(origin, key);
    }

    /// Atomically verify an existing pin or record `observed_key` on first contact.
    ///
    /// If the store is bounded and at capacity for a new unpinned origin, fails
    /// closed rather than silently evicting another origin's pin.
    pub(crate) fn verify_or_insert(
        &self,
        origin: String,
        observed_key: String,
    ) -> Result<(), MessageBoxError> {
        if let Some(pinned) = self.get(&origin) {
            return check_relay_identity(Some(&pinned), Some(&observed_key));
        }
        let mut map = self.entries.write().unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = map.get(&origin) {
            return check_relay_identity(Some(existing), Some(&observed_key));
        }
        if let Some(max) = self.max_entries {
            if map.len() >= max {
                return Err(MessageBoxError::Validation(format!(
                    "TOFU relay identity pin store reached capacity ({max}); refusing unpinned origin {origin} to prevent silent pin eviction"
                )));
            }
        }
        map.insert(origin, observed_key);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn remove(&self, origin: &str) {
        let mut map = self.entries.write().unwrap_or_else(|p| p.into_inner());
        map.remove(origin);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.read().unwrap_or_else(|p| p.into_inner()).len()
    }
}

/// The client's relay HTTP handle. Cheap to clone; background tasks hold one.
#[derive(Clone)]
pub(crate) struct RelayHttp {
    transport: Arc<dyn HttpTransport>,
    /// The relay identity pin, normalised. `None` relies on explicit per-origin
    /// pins and automatic per-origin TOFU pinning.
    expected_server_key: Option<String>,
    /// Explicit per-origin expected relay identity keys (canonical origin → lowercase hex).
    server_identity_keys_by_host: Arc<PinStore>,
    /// Automatic per-origin Trust-On-First-Use (TOFU) identity pins shared across
    /// HTTP and WebSocket connections.
    tofu_identity_keys_by_host: Arc<PinStore>,
    /// With a global pin, the client's own host: a request to any other URL is
    /// refused before it is sent.
    pinned_host: Option<String>,
    /// Rate-limit holds, shared by every clone.
    rate_gate: RateGate,
    /// How long one send or list waits, in all, on the rate limit.
    rate_limit_wait: Duration,
}

impl RelayHttp {
    #[cfg(test)]
    pub(crate) fn new(
        transport: Arc<dyn HttpTransport>,
        expected_server_key: Option<String>,
    ) -> Self {
        Self::with_shared_pins(
            transport,
            expected_server_key,
            Arc::new(PinStore::unbounded()),
            Arc::new(PinStore::bounded_fail_closed(MAX_TOFU_ORIGIN_PINS)),
        )
    }

    pub(crate) fn new_pin_stores() -> (Arc<PinStore>, Arc<PinStore>) {
        (
            Arc::new(PinStore::unbounded()),
            Arc::new(PinStore::bounded_fail_closed(MAX_TOFU_ORIGIN_PINS)),
        )
    }

    pub(crate) fn with_shared_pins(
        transport: Arc<dyn HttpTransport>,
        expected_server_key: Option<String>,
        server_identity_keys_by_host: Arc<PinStore>,
        tofu_identity_keys_by_host: Arc<PinStore>,
    ) -> Self {
        Self {
            transport,
            expected_server_key,
            server_identity_keys_by_host,
            tofu_identity_keys_by_host,
            pinned_host: None,
            rate_gate: RateGate::default(),
            rate_limit_wait: DEFAULT_RATE_LIMIT_WAIT,
        }
    }

    pub(crate) fn explicit_pins(&self) -> Arc<PinStore> {
        self.server_identity_keys_by_host.clone()
    }

    pub(crate) fn tofu_pins(&self) -> Arc<PinStore> {
        self.tofu_identity_keys_by_host.clone()
    }

    /// The same handle pinned to the relay at `host` that proves
    /// `server_key` (normalised): requests to any other URL are refused, and
    /// answers from any other server are errors.
    pub(crate) fn with_pin(self, server_key: String, host: String) -> Self {
        Self {
            expected_server_key: Some(server_key),
            pinned_host: Some(host),
            ..self
        }
    }

    /// Pin an expected server identity key for a specific host/origin without
    /// disabling multi-host routing.
    pub(crate) fn with_server_identity_key_for_host(self, host: &str, server_key: String) -> Self {
        let origin = url_origin(host);
        let key = normalize_identity_key(&server_key);
        self.server_identity_keys_by_host.insert(origin, key);
        self
    }

    /// Look up the effective expected relay identity key for `url`, checking:
    /// 1. Global pin (`expected_server_key`)
    /// 2. Explicit per-origin pin (`server_identity_keys_by_host`)
    /// 3. Automatic per-origin TOFU pin (`tofu_identity_keys_by_host`)
    #[cfg(test)]
    pub(crate) fn expected_key_for_url(&self, url: &str) -> Option<String> {
        if let Some(global) = &self.expected_server_key {
            return Some(global.clone());
        }
        let origin = url_origin(url);
        self.server_identity_keys_by_host
            .get(&origin)
            .or_else(|| self.tofu_identity_keys_by_host.get(&origin))
    }

    /// Verify a server's proven identity key for `url` against explicit pins
    /// or per-origin TOFU, pinning on first valid contact.
    ///
    /// Fails closed if a server provides no identity key or a non-canonical key.
    pub(crate) fn verify_and_pin_server_identity(
        &self,
        url: &str,
        observed: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        let observed_norm = observed.map(normalize_identity_key);
        let origin = url_origin(url);

        // 1. Global pin takes highest precedence.
        if let Some(global) = self.expected_server_key.as_deref() {
            return check_relay_identity(Some(global), observed_norm.as_deref());
        }

        // 2. Explicit per-origin pin takes second precedence.
        if let Some(expected) = self.server_identity_keys_by_host.get(&origin) {
            return check_relay_identity(Some(&expected), observed_norm.as_deref());
        }

        // 3. Automatic per-origin TOFU pinning: require a canonical 66-char
        //    compressed secp256k1 key on every authenticated response/handshake.
        let Some(observed_key) = observed_norm else {
            return Err(MessageBoxError::relay_identity_mismatch(
                "<canonical 66-char compressed pubkey>",
                None,
            ));
        };
        if !is_valid_compressed_pubkey_hex(&observed_key) {
            return Err(MessageBoxError::relay_identity_mismatch(
                "<canonical 66-char compressed pubkey>",
                Some(observed_key),
            ));
        }

        self.tofu_identity_keys_by_host
            .verify_or_insert(origin, observed_key)
    }

    /// The same handle with a different rate-limit wait.
    pub(crate) fn with_rate_limit_wait(self, rate_limit_wait: Duration) -> Self {
        Self {
            rate_limit_wait,
            ..self
        }
    }

    /// The same handle over a different transport: the pinned client's
    /// guarded `AuthFetch`, or a scripted relay in tests. Rate-limit holds and
    /// the wait carry over.
    pub(crate) fn with_transport(self, transport: Arc<dyn HttpTransport>) -> Self {
        Self { transport, ..self }
    }

    /// When a send or list starting now must stop waiting on the rate limit.
    pub(crate) fn rate_limit_deadline(&self) -> tokio::time::Instant {
        tokio::time::Instant::now() + self.rate_limit_wait
    }

    /// Wait out a rate-limit hold on `host` (see [`RateGate::wait`]).
    pub(crate) async fn wait_for_rate_limit(
        &self,
        host: &str,
        deadline: tokio::time::Instant,
    ) -> Result<(), MessageBoxError> {
        self.rate_gate.wait(host, deadline).await
    }

    /// Record a rate-limit refusal from `host`; any other error is ignored.
    pub(crate) fn hold_for_rate_limit(&self, host: &str, error: &MessageBoxError) {
        if let MessageBoxError::RateLimited(err) = error {
            self.rate_gate.hold(host, err.retry_after, err.tier.clone());
        }
    }

    /// POST one send or list to `url` on `host`. These share the relay's
    /// per-identity rate budget (acks do not).
    ///
    /// Waits out any rate-limit hold on `host` first. On a refusal, holds
    /// `host` for the relay's `retry_after`, waits, and sends the same bytes
    /// again, so a resent message keeps its id. When a wait would end past
    /// `deadline`, returns [`MessageBoxError::RateLimited`] instead.
    /// The relay checks the budget before any side effect, so a refused
    /// request changed nothing.
    pub(crate) async fn fetch_budgeted(
        &self,
        host: &str,
        url: &str,
        body: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> Result<RelayResponse, MessageBoxError> {
        if self.rate_limit_wait.is_zero() {
            self.wait_for_rate_limit(host, deadline).await?;
            let answer = self.fetch_ok(url, "POST", Some(body)).await;
            if let Err(ref refused @ MessageBoxError::RateLimited(_)) = answer {
                self.hold_for_rate_limit(host, refused);
            }
            return answer;
        }
        loop {
            self.wait_for_rate_limit(host, deadline).await?;
            match self.fetch_ok(url, "POST", Some(body.clone())).await {
                Err(refused @ MessageBoxError::RateLimited(_)) => {
                    self.hold_for_rate_limit(host, &refused);
                }
                answer => return answer,
            }
        }
    }

    /// Send one request and return the response whatever its status.
    /// A request with a body is sent as `application/json`.
    ///
    /// With a global pin, a request to a URL off the pinned host is refused with
    /// [`MessageBoxError::RelayHostRefused`] before it is sent, and a response
    /// from a server that proves another key, or none, is an error before its
    /// status or body is looked at. On unpinned origins, the first canonical
    /// BRC-103 server key is TOFU-pinned per origin and enforced on all
    /// subsequent HTTP and WebSocket requests.
    pub(crate) async fn fetch_raw(
        &self,
        url: &str,
        method: &str,
        body: Option<Vec<u8>>,
    ) -> Result<RelayResponse, MessageBoxError> {
        if let Some(host) = &self.pinned_host {
            if !is_on_host(url, host) {
                return Err(MessageBoxError::relay_host_refused(host.clone(), url));
            }
        }
        let headers = body
            .as_ref()
            .map(|_| HashMap::from([("content-type".to_string(), "application/json".to_string())]));
        let response = self.transport.fetch(url, method, body, headers).await?;
        let observed = response
            .server_identity_key
            .as_deref()
            .or_else(|| response.header_ci("x-bsv-auth-identity-key"));
        self.verify_and_pin_server_identity(url, observed)?;
        Ok(response)
    }

    /// Send one request; a non-2xx status becomes an error
    /// ([`RelayResponse::error`]).
    pub(crate) async fn fetch_ok(
        &self,
        url: &str,
        method: &str,
        body: Option<Vec<u8>>,
    ) -> Result<RelayResponse, MessageBoxError> {
        let response = self.fetch_raw(url, method, body).await?;
        if !response.is_success() {
            return Err(response.error(url));
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> RelayResponse {
        RelayResponse {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.to_vec(),
            server_identity_key: None,
        }
    }

    fn rate_limit_body(retry_after: Option<u64>) -> Vec<u8> {
        let mut body = json!({
            "status": "error",
            "reason": "rate_limited",
            "description": "verified identity rate limit exceeded",
            "tier": "uncertified",
        });
        if let Some(seconds) = retry_after {
            body["retry_after"] = json!(seconds);
        }
        serde_json::to_vec(&body).unwrap()
    }

    fn retry_after(response: RelayResponse) -> Duration {
        match response.error("u") {
            MessageBoxError::RateLimited(err) => err.retry_after,
            other => panic!("not rate limited: {other:?}"),
        }
    }

    /// The relay's 429 has no `code`; it is still a rate limit, and the wait
    /// comes from the body, else the signed header, bounded and defaulted.
    #[test]
    fn rate_limit_answers_carry_the_relay_wait() {
        let signed = [("x-bsv-retry-after", "9")];
        assert_eq!(
            retry_after(response(429, &signed, &rate_limit_body(Some(7)))),
            Duration::from_secs(7)
        );
        assert_eq!(
            retry_after(response(429, &signed, &rate_limit_body(None))),
            Duration::from_secs(9)
        );
        assert_eq!(
            retry_after(response(429, &[], &rate_limit_body(Some(3600)))),
            MAX_RETRY_AFTER
        );
        assert_eq!(retry_after(response(429, &[], b"")), DEFAULT_RETRY_AFTER);
        assert_eq!(
            retry_after(response(429, &[], &rate_limit_body(Some(0)))),
            DEFAULT_RETRY_AFTER,
            "a zero wait would resend at once"
        );
        match response(429, &[], &rate_limit_body(Some(7))).error("u") {
            MessageBoxError::RateLimited(err) => {
                assert_eq!(err.tier.as_deref(), Some("uncertified"))
            }
            other => panic!("{other:?}"),
        }
    }

    /// A shorter refusal never cuts a longer hold short.
    #[tokio::test(start_paused = true)]
    async fn a_shorter_refusal_keeps_the_longer_hold() {
        let gate = RateGate::default();
        gate.hold("https://relay.example", Duration::from_secs(30), None);
        gate.hold("https://relay.example", Duration::from_secs(5), None);
        let started = tokio::time::Instant::now();
        gate.wait("https://relay.example", started + MAX_RETRY_AFTER)
            .await
            .expect("within the deadline");
        assert!(started.elapsed() >= Duration::from_secs(30));
    }

    /// A hold on a host holds it under every spelling, and holds no other
    /// port.
    #[tokio::test(start_paused = true)]
    async fn a_hold_covers_every_spelling_of_its_host() {
        let gate = RateGate::default();
        gate.hold("https://relay.example:443", Duration::from_secs(30), None);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        for spelling in ["https://Relay.Example/", "HTTPS://relay.example"] {
            assert!(
                matches!(
                    gate.wait(spelling, deadline).await,
                    Err(MessageBoxError::RateLimited(_))
                ),
                "{spelling}"
            );
        }
        gate.wait("https://relay.example:8443", deadline)
            .await
            .expect("another port is another relay");
    }

    /// A pinned check fails closed when the server proved no key at all.
    #[test]
    fn a_pin_refuses_a_response_with_no_proven_key() {
        assert!(matches!(
            check_relay_identity(Some("03aa"), None),
            Err(MessageBoxError::RelayIdentityMismatch(ref err)) if err.observed.is_none()
        ));
        assert!(check_relay_identity(None, None).is_ok());
    }

    /// Automatic per-origin TOFU pins the first valid canonical key per origin,
    /// rejects silent key changes, and refuses missing/non-canonical keys.
    #[test]
    fn tofu_pins_per_origin_and_rejects_key_substitution() {
        let transport = scripted::ScriptedTransport::new();
        let http = RelayHttp::new(transport, None);
        let key_a = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let key_b = "03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        // Missing or malformed server identity key is refused fail-closed.
        assert!(matches!(
            http.verify_and_pin_server_identity("https://relay-a.example/sendMessage", None),
            Err(MessageBoxError::RelayIdentityMismatch(_))
        ));
        assert!(matches!(
            http.verify_and_pin_server_identity(
                "https://relay-a.example/sendMessage",
                Some("not-a-pubkey")
            ),
            Err(MessageBoxError::RelayIdentityMismatch(_))
        ));

        // First valid canonical key pins origin A.
        http.verify_and_pin_server_identity("https://relay-a.example/sendMessage", Some(key_a))
            .expect("first contact pins");
        assert_eq!(
            http.expected_key_for_url("https://relay-a.example/listMessages")
                .as_deref(),
            Some(key_a)
        );
        // Same key succeeds.
        http.verify_and_pin_server_identity("https://relay-a.example/listMessages", Some(key_a))
            .expect("same key succeeds");
        // Different key on same origin is refused.
        assert!(matches!(
            http.verify_and_pin_server_identity("https://relay-a.example/listMessages", Some(key_b)),
            Err(MessageBoxError::RelayIdentityMismatch(ref err))
                if err.expected == key_a && err.observed.as_deref() == Some(key_b)
        ));
        // Distinct origin B pins independently.
        http.verify_and_pin_server_identity("https://relay-b.example/sendMessage", Some(key_b))
            .expect("origin B pins independently");
    }

    #[tokio::test(start_paused = true)]
    async fn rate_gate_evicts_expired_and_caps_entries() {
        let gate = RateGate::default();
        for i in 0..(MAX_RATE_GATE_HOSTS + 20) {
            gate.hold(
                &format!("https://host-{i}.example"),
                Duration::from_secs(10),
                None,
            );
        }
        assert!(gate.holds().len() <= MAX_RATE_GATE_HOSTS);
        tokio::time::advance(Duration::from_secs(15)).await;
        gate.hold("https://fresh.example", Duration::from_secs(10), None);
        assert_eq!(gate.holds().len(), 1);
    }

    /// A body naming a code (or the identity gate's `error`) keeps it; a body
    /// with neither is a bare HTTP error.
    #[test]
    fn relay_refusals_keep_their_code() {
        let blocked = json!({"status":"error","code":"ERR_DELIVERY_BLOCKED","description":"Blocked recipients: 02ab"});
        match response(403, &[], &serde_json::to_vec(&blocked).unwrap()).error("u") {
            MessageBoxError::Relay(err) => {
                assert_eq!(
                    (err.status, err.code.as_str()),
                    (403, "ERR_DELIVERY_BLOCKED")
                );
                assert_eq!(err.description, "Blocked recipients: 02ab");
            }
            other => panic!("{other:?}"),
        }
        match response(403, &[], br#"{"error":"not_certified"}"#).error("u") {
            MessageBoxError::Relay(err) => assert_eq!(err.code, "not_certified"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            response(502, &[], b"<html>bad gateway</html>").error("u"),
            MessageBoxError::Http(502, _)
        ));
    }

    /// P1-2: trailing dots on hostnames canonicalize to the same origin/host across
    /// `normalize_host`, `url_origin`, `RateGate`, explicit pins, and TOFU pins.
    #[tokio::test(start_paused = true)]
    async fn trailing_dot_hostnames_canonicalize_identically_for_pins_and_rate_gate() {
        assert_eq!(
            normalize_host("https://Relay.Example.:443/sendMessage"),
            normalize_host("https://relay.example/sendMessage")
        );
        assert_eq!(
            url_origin("https://Relay.Example.:443/sendMessage"),
            url_origin("https://relay.example/listMessages")
        );

        let gate = RateGate::default();
        gate.hold("https://relay.example", Duration::from_secs(30), None);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        assert!(matches!(
            gate.wait("https://relay.example./", deadline).await,
            Err(MessageBoxError::RateLimited(_))
        ));
        assert!(matches!(
            gate.wait("https://Relay.Example.:443/", deadline).await,
            Err(MessageBoxError::RateLimited(_))
        ));

        let transport = scripted::ScriptedTransport::new();
        let key_a = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let key_b = "03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let http = RelayHttp::new(transport, None)
            .with_server_identity_key_for_host("https://relay.example", key_a.to_string());
        assert_eq!(
            http.expected_key_for_url("https://relay.example./sendMessage")
                .as_deref(),
            Some(key_a)
        );
        assert!(matches!(
            http.verify_and_pin_server_identity("https://relay.example./sendMessage", Some(key_b)),
            Err(MessageBoxError::RelayIdentityMismatch(_))
        ));
    }

    /// P0-1: explicit pin stores are unbounded (never evict pins), while TOFU pin
    /// stores fail closed at capacity rather than evicting existing pins.
    #[test]
    fn explicit_pins_never_evict_and_tofu_fails_closed_at_capacity() {
        let key_a = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let key_b = "03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let tofu = PinStore::bounded_fail_closed(2);
        tofu.verify_or_insert("https://a.example".to_string(), key_a.to_string())
            .expect("pin 1");
        tofu.verify_or_insert("https://b.example".to_string(), key_b.to_string())
            .expect("pin 2");
        assert_eq!(tofu.len(), 2);

        // Existing origins continue to verify and reject mismatches.
        tofu.verify_or_insert("https://a.example".to_string(), key_a.to_string())
            .expect("existing pin 1 ok");
        assert!(matches!(
            tofu.verify_or_insert("https://a.example".to_string(), key_b.to_string()),
            Err(MessageBoxError::RelayIdentityMismatch(_))
        ));

        // A 3rd distinct origin at capacity MUST fail closed rather than evicting.
        let overflow = tofu.verify_or_insert("https://c.example".to_string(), key_a.to_string());
        assert!(
            matches!(overflow, Err(MessageBoxError::Validation(_))),
            "TOFU at capacity must fail closed: {overflow:?}"
        );
        assert_eq!(tofu.get("https://a.example").as_deref(), Some(key_a));
        assert_eq!(tofu.get("https://b.example").as_deref(), Some(key_b));
        assert!(tofu.get("https://c.example").is_none());

        // Explicit pin store is unbounded and never evicts.
        let explicit = PinStore::unbounded();
        for i in 0..(MAX_TOFU_ORIGIN_PINS + 5) {
            explicit.insert(format!("https://explicit-{i}.example"), key_a.to_string());
        }
        assert_eq!(explicit.len(), MAX_TOFU_ORIGIN_PINS + 5);
        assert_eq!(
            explicit.get("https://explicit-0.example").as_deref(),
            Some(key_a)
        );
    }

    #[test]
    fn relay_response_error_bounds_json_parse_on_oversized_body() {
        // Construct a valid JSON object exceeding MAX_ERROR_BODY_BYTES (64 KiB)
        // with a `"code"` field. Because it exceeds the cap, RelayResponse::error
        // must skip JSON parsing and return a plain Http error (or RateLimited for 429).
        let filler = "x".repeat(MAX_ERROR_BODY_BYTES + 128);
        let big_json = format!(r#"{{"code":"ERR_HUGE","description":"{filler}"}}"#);
        assert!(big_json.len() > MAX_ERROR_BODY_BYTES);

        let resp_500 = RelayResponse {
            status: 500,
            headers: HashMap::new(),
            body: big_json.as_bytes().to_vec(),
            server_identity_key: None,
        };
        assert!(
            matches!(
                resp_500.error("https://relay.example/sendMessage"),
                MessageBoxError::Http(500, _)
            ),
            "oversized non-2xx body must not be parsed into RelayError"
        );

        let mut headers = HashMap::new();
        headers.insert("Retry-After".to_string(), "7".to_string());
        let resp_429 = RelayResponse {
            status: 429,
            headers,
            body: big_json.into_bytes(),
            server_identity_key: None,
        };
        match resp_429.error("https://relay.example/sendMessage") {
            MessageBoxError::RateLimited(r) => assert_eq!(r.retry_after, Duration::from_secs(7)),
            other => panic!("expected RateLimited for 429 with oversized body, got {other:?}"),
        }
    }

    #[test]
    fn classify_auth_error_anchors_unsigned_429_and_rejects_false_positives() {
        let unsigned_429 = bsv::auth::AuthError::TransportError(
            "HTTP 429 Too Many Requests from https://relay.example/sendMessage without valid BSV authentication".to_string(),
        );
        assert!(matches!(
            classify_auth_error(unsigned_429),
            MessageBoxError::RateLimited(_)
        ));

        // URL or body mentioning "http 429" or "status 429" mid-message must NOT
        // be misclassified as RateLimited.
        let false_pos_url = bsv::auth::AuthError::TransportError(
            "HTTP 500 Internal Server Error from https://example.com/status%20429/http%20429"
                .to_string(),
        );
        assert!(matches!(
            classify_auth_error(false_pos_url),
            MessageBoxError::Auth(_)
        ));

        let non_transport = bsv::auth::AuthError::InvalidSignature(
            "HTTP 429 fake prefix in non-transport error".to_string(),
        );
        assert!(matches!(
            classify_auth_error(non_transport),
            MessageBoxError::Auth(_)
        ));
    }
}

/// A scripted transport for unit tests: it answers each request with the next
/// queued response and records what was sent.
#[cfg(test)]
pub(crate) mod scripted {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[derive(Debug, Clone)]
    pub(crate) struct SentRequest {
        pub url: String,
        pub method: String,
        pub body: Option<serde_json::Value>,
    }

    /// The identity key the scripted relay proves.
    pub(crate) const RELAY_KEY: &str =
        "03aa00000000000000000000000000000000000000000000000000000000000001";

    #[derive(Default)]
    pub(crate) struct ScriptedTransport {
        responses: Mutex<VecDeque<RelayResponse>>,
        sent: Mutex<Vec<SentRequest>>,
    }

    impl ScriptedTransport {
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        /// Queue the next response, proven by [`RELAY_KEY`].
        pub(crate) fn push(&self, status: u16, headers: &[(&str, &str)], body: serde_json::Value) {
            self.push_from(RELAY_KEY, status, headers, body);
        }

        /// Queue the next response, proven by `server_key`.
        pub(crate) fn push_from(
            &self,
            server_key: &str,
            status: u16,
            headers: &[(&str, &str)],
            body: serde_json::Value,
        ) {
            self.responses.lock().unwrap().push_back(RelayResponse {
                status,
                headers: headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                body: serde_json::to_vec(&body).unwrap(),
                server_identity_key: Some(server_key.to_string()),
            });
        }

        pub(crate) fn sent(&self) -> Vec<SentRequest> {
            self.sent.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl HttpTransport for ScriptedTransport {
        async fn fetch(
            &self,
            url: &str,
            method: &str,
            body: Option<Vec<u8>>,
            _headers: Option<HashMap<String, String>>,
        ) -> Result<RelayResponse, MessageBoxError> {
            self.sent.lock().unwrap().push(SentRequest {
                url: url.to_string(),
                method: method.to_string(),
                body: body.and_then(|b| serde_json::from_slice(&b).ok()),
            });
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| MessageBoxError::Auth(format!("no scripted response for {url}")))
        }
    }
}
