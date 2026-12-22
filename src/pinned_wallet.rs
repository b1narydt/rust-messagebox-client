//! The wallet the relay auth channel signs with.
//!
//! `AuthFetch` and the WebSocket client act with the wallet before the client
//! sees an answer: they sign each request for the server that proved its key
//! in the handshake, answer a certificate request by proving certificates to
//! that server, and `AuthFetch` pays a `402` answer by creating a transaction.
//! A relay identity pin checked only on the answer is too late for all three.
//!
//! [`PinnedWallet`] is what those channels get instead of the caller's wallet.
//! With a pin it refuses `create_action`, so the auth channel never pays;
//! refuses `prove_certificate` for any verifier but the pinned relay; refuses
//! `create_signature` for any other counterparty key, so a request is never
//! signed, and so never sent, to a server that proved another key; and
//! refuses both key-linkage reveals, which the auth channel never needs.
//! Every other call goes to the caller's wallet unchanged. Without a pin it
//! changes nothing. [`PinnedWallet::guard_provider`] guards a configured
//! [`CertificateProvider`] the same way.
//!
//! The auth channels report a refusal only as text inside their own error.
//! Each refusal for a server carries this wallet's marker, which holds a random
//! token made when the wallet is, and that server's key in its text.
//! [`PinnedWallet::classify`] reads the failure back as the pin mismatch behind
//! it, from that one error alone. A server cannot forge the marker into an
//! error it causes, because it never sees the token.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use bsv::auth::clients::auth_fetch::AuthFetch;
use bsv::wallet::error::WalletError;
use bsv::wallet::interfaces::*;
use bsv::wallet::types::CounterpartyType;

use crate::error::MessageBoxError;
use crate::transport::{normalize_identity_key, HttpTransport, PinStore, RelayResponse};
use crate::websocket::CertificateProvider;

/// How [`PinnedWallet`] resolves the expected relay identity key.
#[derive(Clone)]
enum PinPolicy {
    /// No pin — delegates every call unchanged.
    None,
    /// Fixed single-relay pin (e.g. `with_expected_relay_key` or WebSocket dial).
    Static(String),
    /// Dynamic per-origin pin backed by shared explicit + TOFU [`PinStore`]s.
    ///
    /// On Request #1 (before TOFU is populated) this yields `None`, allowing the
    /// initial handshake to proceed on the same `AuthPeer` that Request #2+ will
    /// reuse once the TOFU pin is recorded.
    DynamicOrigin {
        origin: String,
        explicit_pins: Arc<PinStore>,
        tofu_pins: Arc<PinStore>,
    },
}

/// The caller's wallet, as handed to the relay auth channel.
#[derive(Clone)]
pub(crate) struct PinnedWallet<W> {
    inner: W,
    policy: PinPolicy,
    /// What the text of every refusal for a server other than the pin
    /// carries, followed by that server's key (hex). It holds a random token,
    /// so text from the network cannot contain it.
    marker: Arc<str>,
}

impl<W> PinnedWallet<W> {
    pub(crate) fn new(inner: W, pin: Option<String>) -> Self {
        let policy = match pin {
            Some(p) => PinPolicy::Static(p),
            None => PinPolicy::None,
        };
        Self::with_policy(inner, policy)
    }

    pub(crate) fn for_origin(
        inner: W,
        origin: String,
        explicit_pins: Arc<PinStore>,
        tofu_pins: Arc<PinStore>,
    ) -> Self {
        Self::with_policy(
            inner,
            PinPolicy::DynamicOrigin {
                origin,
                explicit_pins,
                tofu_pins,
            },
        )
    }

    fn with_policy(inner: W, policy: PinPolicy) -> Self {
        let token = hex::encode(rand::random::<[u8; 16]>());
        let marker = format!("the relay pin [{token}] refuses server ").into();
        Self {
            inner,
            policy,
            marker,
        }
    }

    /// Resolve the active pin, if any.
    fn current_pin(&self) -> Option<String> {
        match &self.policy {
            PinPolicy::None => None,
            PinPolicy::Static(pin) => Some(pin.clone()),
            PinPolicy::DynamicOrigin {
                origin,
                explicit_pins,
                tofu_pins,
            } => explicit_pins.get(origin).or_else(|| tofu_pins.get(origin)),
        }
    }

    /// Human-readable description of the active pinning policy whenever this
    /// wallet guards a relay auth channel (`Static` or `DynamicOrigin`, even
    /// before Request #1 populates TOFU). Returns `None` only for `PinPolicy::None`.
    fn enforced_pin_label(&self) -> Option<String> {
        match &self.policy {
            PinPolicy::None => None,
            PinPolicy::Static(pin) => Some(pin.clone()),
            PinPolicy::DynamicOrigin { origin, .. } => Some(
                self.current_pin()
                    .unwrap_or_else(|| format!("origin {origin} (pre-TOFU)")),
            ),
        }
    }

    /// Check whether the current pin allows proving a certificate to, or
    /// signing for, `peer` (hex). Returns `Err(expected_pin)` when refused.
    fn check_peer(&self, peer: &str) -> Result<(), String> {
        match self.current_pin() {
            None => Ok(()),
            Some(pin) if normalize_identity_key(peer) == pin => Ok(()),
            Some(pin) => Err(pin),
        }
    }

    /// The text of a refusal of `what` for the server `peer`.
    fn refusal_text(&self, what: &str, peer: &str, expected: &str) -> String {
        format!(
            "{what} refused: {}{peer}; the client is pinned to relay {expected}",
            self.marker,
        )
    }

    /// The error for a call the pin refuses.
    fn refused_by_pin(&self, what: &str, expected: &str) -> WalletError {
        WalletError::Internal(format!(
            "{what} refused: the client is pinned to relay {expected}",
        ))
    }

    /// `error` as [`MessageBoxError::RelayIdentityMismatch`] when it is an
    /// auth channel failure whose own text carries this wallet's refusal: the
    /// server it names had proved a key other than the pin. Any other error
    /// unchanged.
    ///
    /// Parses `self.marker` even if a dynamic pin was cleared/evicted between
    /// `check_peer` and `classify`, so the internal random marker token never
    /// leaks into user-facing errors.
    pub(crate) fn classify(&self, error: MessageBoxError) -> MessageBoxError {
        if matches!(self.policy, PinPolicy::None) {
            return error;
        }
        let (MessageBoxError::Auth(text) | MessageBoxError::WebSocket(text)) = &error else {
            return error;
        };
        let Some((_, rest)) = text.split_once(&*self.marker) else {
            return error;
        };
        let peer: String = rest.chars().take_while(char::is_ascii_hexdigit).collect();
        if peer.is_empty() {
            return error;
        }
        let expected = self.current_pin().unwrap_or_else(|| {
            rest.split_once("; the client is pinned to relay ")
                .map(|(_, tail)| {
                    tail.chars()
                        .take_while(char::is_ascii_hexdigit)
                        .collect::<String>()
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "<evicted-pin>".to_string())
        });
        MessageBoxError::relay_identity_mismatch(expected, Some(normalize_identity_key(&peer)))
    }

    /// `provider`, refusing without calling it any verifier but the pinned
    /// relay. Without a pin, `provider` unchanged.
    pub(crate) fn guard_provider(&self, provider: CertificateProvider) -> CertificateProvider
    where
        W: Clone + Send + Sync + 'static,
    {
        if matches!(self.policy, PinPolicy::None) {
            return provider;
        }
        let guard = self.clone();
        Arc::new(move |verifier, requested| {
            if let Err(expected) = guard.check_peer(&verifier) {
                let message = guard.refusal_text("certificate request", &verifier, &expected);
                return Box::pin(async move { Err(message) });
            }
            provider(verifier, requested)
        })
    }
}

#[async_trait]
impl<W> WalletInterface for PinnedWallet<W>
where
    W: WalletInterface + Clone + Send + Sync + 'static,
{
    async fn create_action(
        &self,
        args: CreateActionArgs,
        orig: Option<&str>,
    ) -> Result<CreateActionResult, WalletError> {
        if let Some(pin) = self.enforced_pin_label() {
            return Err(WalletError::Internal(format!(
                "the client is pinned to relay {pin}: the relay auth channel never pays"
            )));
        }
        self.inner.create_action(args, orig).await
    }
    async fn prove_certificate(
        &self,
        args: ProveCertificateArgs,
        orig: Option<&str>,
    ) -> Result<ProveCertificateResult, WalletError> {
        let verifier = args.verifier.to_der_hex();
        if let Err(expected) = self.check_peer(&verifier) {
            return Err(WalletError::Internal(self.refusal_text(
                "certificate proof",
                &verifier,
                &expected,
            )));
        }
        self.inner.prove_certificate(args, orig).await
    }
    /// The auth channel signs each message for the server that proved its
    /// key, as `Other(that key)`.
    async fn create_signature(
        &self,
        args: CreateSignatureArgs,
        orig: Option<&str>,
    ) -> Result<CreateSignatureResult, WalletError> {
        if let (CounterpartyType::Other, Some(peer)) = (
            &args.counterparty.counterparty_type,
            &args.counterparty.public_key,
        ) {
            let peer = peer.to_der_hex();
            if let Err(expected) = self.check_peer(&peer) {
                return Err(WalletError::Internal(self.refusal_text(
                    "signature",
                    &peer,
                    &expected,
                )));
            }
        }
        self.inner.create_signature(args, orig).await
    }
    async fn reveal_counterparty_key_linkage(
        &self,
        args: RevealCounterpartyKeyLinkageArgs,
        orig: Option<&str>,
    ) -> Result<RevealCounterpartyKeyLinkageResult, WalletError> {
        if let Some(pin) = self.enforced_pin_label() {
            return Err(self.refused_by_pin("key linkage", &pin));
        }
        self.inner.reveal_counterparty_key_linkage(args, orig).await
    }
    async fn reveal_specific_key_linkage(
        &self,
        args: RevealSpecificKeyLinkageArgs,
        orig: Option<&str>,
    ) -> Result<RevealSpecificKeyLinkageResult, WalletError> {
        if let Some(pin) = self.enforced_pin_label() {
            return Err(self.refused_by_pin("key linkage", &pin));
        }
        self.inner.reveal_specific_key_linkage(args, orig).await
    }

    // Everything below delegates unchanged.

    async fn sign_action(
        &self,
        args: SignActionArgs,
        orig: Option<&str>,
    ) -> Result<SignActionResult, WalletError> {
        self.inner.sign_action(args, orig).await
    }
    async fn abort_action(
        &self,
        args: AbortActionArgs,
        orig: Option<&str>,
    ) -> Result<AbortActionResult, WalletError> {
        self.inner.abort_action(args, orig).await
    }
    async fn list_actions(
        &self,
        args: ListActionsArgs,
        orig: Option<&str>,
    ) -> Result<ListActionsResult, WalletError> {
        self.inner.list_actions(args, orig).await
    }
    async fn internalize_action(
        &self,
        args: InternalizeActionArgs,
        orig: Option<&str>,
    ) -> Result<InternalizeActionResult, WalletError> {
        self.inner.internalize_action(args, orig).await
    }
    async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        orig: Option<&str>,
    ) -> Result<ListOutputsResult, WalletError> {
        self.inner.list_outputs(args, orig).await
    }
    async fn relinquish_output(
        &self,
        args: RelinquishOutputArgs,
        orig: Option<&str>,
    ) -> Result<RelinquishOutputResult, WalletError> {
        self.inner.relinquish_output(args, orig).await
    }
    async fn get_public_key(
        &self,
        args: GetPublicKeyArgs,
        orig: Option<&str>,
    ) -> Result<GetPublicKeyResult, WalletError> {
        self.inner.get_public_key(args, orig).await
    }
    async fn encrypt(
        &self,
        args: EncryptArgs,
        orig: Option<&str>,
    ) -> Result<EncryptResult, WalletError> {
        self.inner.encrypt(args, orig).await
    }
    async fn decrypt(
        &self,
        args: DecryptArgs,
        orig: Option<&str>,
    ) -> Result<DecryptResult, WalletError> {
        self.inner.decrypt(args, orig).await
    }
    async fn create_hmac(
        &self,
        args: CreateHmacArgs,
        orig: Option<&str>,
    ) -> Result<CreateHmacResult, WalletError> {
        self.inner.create_hmac(args, orig).await
    }
    async fn verify_hmac(
        &self,
        args: VerifyHmacArgs,
        orig: Option<&str>,
    ) -> Result<VerifyHmacResult, WalletError> {
        self.inner.verify_hmac(args, orig).await
    }
    async fn verify_signature(
        &self,
        args: VerifySignatureArgs,
        orig: Option<&str>,
    ) -> Result<VerifySignatureResult, WalletError> {
        self.inner.verify_signature(args, orig).await
    }
    async fn acquire_certificate(
        &self,
        args: AcquireCertificateArgs,
        orig: Option<&str>,
    ) -> Result<Certificate, WalletError> {
        self.inner.acquire_certificate(args, orig).await
    }
    async fn list_certificates(
        &self,
        args: ListCertificatesArgs,
        orig: Option<&str>,
    ) -> Result<ListCertificatesResult, WalletError> {
        self.inner.list_certificates(args, orig).await
    }
    async fn relinquish_certificate(
        &self,
        args: RelinquishCertificateArgs,
        orig: Option<&str>,
    ) -> Result<RelinquishCertificateResult, WalletError> {
        self.inner.relinquish_certificate(args, orig).await
    }
    async fn discover_by_identity_key(
        &self,
        args: DiscoverByIdentityKeyArgs,
        orig: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, WalletError> {
        self.inner.discover_by_identity_key(args, orig).await
    }
    async fn discover_by_attributes(
        &self,
        args: DiscoverByAttributesArgs,
        orig: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, WalletError> {
        self.inner.discover_by_attributes(args, orig).await
    }
    async fn is_authenticated(
        &self,
        orig: Option<&str>,
    ) -> Result<AuthenticatedResult, WalletError> {
        self.inner.is_authenticated(orig).await
    }
    async fn wait_for_authentication(
        &self,
        orig: Option<&str>,
    ) -> Result<AuthenticatedResult, WalletError> {
        self.inner.wait_for_authentication(orig).await
    }
    async fn get_height(&self, orig: Option<&str>) -> Result<GetHeightResult, WalletError> {
        self.inner.get_height(orig).await
    }
    async fn get_header_for_height(
        &self,
        args: GetHeaderArgs,
        orig: Option<&str>,
    ) -> Result<GetHeaderResult, WalletError> {
        self.inner.get_header_for_height(args, orig).await
    }
    async fn get_network(&self, orig: Option<&str>) -> Result<GetNetworkResult, WalletError> {
        self.inner.get_network(orig).await
    }
    async fn get_version(&self, orig: Option<&str>) -> Result<GetVersionResult, WalletError> {
        self.inner.get_version(orig).await
    }
}

/// `AuthFetch` on a [`PinnedWallet`]. Lazily initializes the underlying
/// `AuthFetch` on first use. A request that fails because the wallet refused a
/// proof or a signature for a server that proved another key fails with
/// [`MessageBoxError::RelayIdentityMismatch`], and clears the cached
/// `AuthFetch` so the next request handshakes fresh.
///
/// `AuthFetch` keeps the server it handshook with for each base URL and drops
/// it only on a stale session. Kept, a refused server would be refused on every
/// later request there, even once the pinned relay answers at that URL; clearing
/// it ensures the next attempt handshakes again without eagerly allocating a
/// replacement if the caller stops retrying.
pub(crate) struct PinnedFetch<W>
where
    W: WalletInterface + Clone + Send + Sync + 'static,
{
    fetch: std::sync::RwLock<Option<Arc<AuthFetch<PinnedWallet<W>>>>>,
    wallet: PinnedWallet<W>,
}

impl<W> PinnedFetch<W>
where
    W: WalletInterface + Clone + Send + Sync + 'static,
{
    pub(crate) fn new(wallet: PinnedWallet<W>) -> Self {
        Self {
            fetch: std::sync::RwLock::new(None),
            wallet,
        }
    }

    pub(crate) fn get_or_init_fetch(&self) -> Arc<AuthFetch<PinnedWallet<W>>> {
        if let Some(existing) = self
            .fetch
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .cloned()
        {
            return existing;
        }
        let mut slot = self.fetch.write().unwrap_or_else(|p| p.into_inner());
        slot.get_or_insert_with(|| Arc::new(AuthFetch::new(self.wallet.clone())))
            .clone()
    }
}

#[async_trait]
impl<W> HttpTransport for PinnedFetch<W>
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
        let fetch = self.get_or_init_fetch();
        let error = match HttpTransport::fetch(fetch.as_ref(), url, method, body, headers).await {
            Ok(answer) => return Ok(answer),
            Err(e) => self.wallet.classify(e),
        };
        if matches!(error, MessageBoxError::RelayIdentityMismatch(_)) {
            let mut current = self.fetch.write().unwrap_or_else(|p| p.into_inner());
            // Another request may have cleared/replaced it already.
            if current.as_ref().is_some_and(|c| Arc::ptr_eq(c, &fetch)) {
                *current = None;
            }
        }
        Err(error)
    }
}

/// Maximum number of per-origin [`PinnedFetch`] instances cached by
/// [`OriginPinnedFetch`].
const MAX_ORIGIN_FETCHERS: usize = 64;

struct OriginFetcherEntry<W>
where
    W: WalletInterface + Clone + Send + Sync + 'static,
{
    fetch: Arc<PinnedFetch<W>>,
    last_used: AtomicU64,
}

type OriginFetchMap<W> = HashMap<String, OriginFetcherEntry<W>>;

/// Multi-host `AuthFetch` transport that routes every origin through a SINGLE
/// unified [`PinnedFetch`] backed by a dynamic [`PinnedWallet::for_origin`]
/// sharing `explicit_pins` and `tofu_pins` from Request #1 onward.
///
/// Request #1 (pre-TOFU) and Request #2+ (post-TOFU) share the exact same
/// `PinnedFetch`, `AuthFetch`, `AuthPeer`, BRC-103 session, and HTTP client —
/// eliminating both the orphaned `default_fetch` `AuthPeer` and duplicate
/// handshake/client allocation, while enforcing identity pinning **before**
/// `AuthFetch` signs a request, proves certificates, or attempts a 402 payment.
pub(crate) struct OriginPinnedFetch<W>
where
    W: WalletInterface + Clone + Send + Sync + 'static,
{
    wallet: W,
    primary_origin: Option<String>,
    explicit_pins: Arc<PinStore>,
    tofu_pins: Arc<PinStore>,
    fetchers: std::sync::RwLock<OriginFetchMap<W>>,
    clock: AtomicU64,
}

impl<W> OriginPinnedFetch<W>
where
    W: WalletInterface + Clone + Send + Sync + 'static,
{
    pub(crate) fn new(
        wallet: W,
        primary_origin: Option<String>,
        explicit_pins: Arc<PinStore>,
        tofu_pins: Arc<PinStore>,
    ) -> Self {
        Self {
            wallet,
            primary_origin,
            explicit_pins,
            tofu_pins,
            fetchers: std::sync::RwLock::new(HashMap::new()),
            clock: AtomicU64::new(1),
        }
    }

    fn tick(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn fetcher_for_origin(&self, origin: &str) -> Arc<PinnedFetch<W>> {
        if let Some(entry) = self
            .fetchers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(origin)
        {
            entry.last_used.store(self.tick(), Ordering::Relaxed);
            return entry.fetch.clone();
        }
        let mut cache = self.fetchers.write().unwrap_or_else(|p| p.into_inner());
        let now = self.tick();
        if let Some(existing) = cache.get(origin) {
            existing.last_used.store(now, Ordering::Relaxed);
            return existing.fetch.clone();
        }
        if cache.len() >= MAX_ORIGIN_FETCHERS {
            let evict_key = cache
                .iter()
                .filter(|(k, _)| self.primary_origin.as_deref() != Some(k.as_str()))
                .min_by_key(|(_, v)| v.last_used.load(Ordering::Relaxed))
                .or_else(|| {
                    cache
                        .iter()
                        .min_by_key(|(_, v)| v.last_used.load(Ordering::Relaxed))
                })
                .map(|(k, _)| k.clone());
            if let Some(evict_key) = evict_key {
                cache.remove(&evict_key);
            }
        }
        let origin_owned = origin.to_string();
        let wallet = PinnedWallet::for_origin(
            self.wallet.clone(),
            origin_owned.clone(),
            self.explicit_pins.clone(),
            self.tofu_pins.clone(),
        );
        let fetch = Arc::new(PinnedFetch::new(wallet));
        cache.insert(
            origin_owned,
            OriginFetcherEntry {
                fetch: fetch.clone(),
                last_used: AtomicU64::new(now),
            },
        );
        fetch
    }

    #[cfg(test)]
    pub(crate) fn fetcher_count(&self) -> usize {
        self.fetchers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }
}

#[async_trait]
impl<W> HttpTransport for OriginPinnedFetch<W>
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
        let origin = crate::transport::url_origin(url);
        let fetch = self.fetcher_for_origin(&origin);
        fetch.fetch(url, method, body, headers).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv::primitives::private_key::PrivateKey;
    use bsv::primitives::public_key::PublicKey;
    use bsv::wallet::proto_wallet::ProtoWallet;
    use bsv::wallet::types::{BooleanDefaultFalse, Counterparty, Protocol};

    // `ProtoWallet` answers `create_action` and `prove_certificate` with
    // `NotImplemented`, so that error shows a call reached the inner wallet
    // and `Internal` shows the wrapper refused it.

    fn key(byte: u8) -> PublicKey {
        PrivateKey::from_bytes(&[byte; 32])
            .expect("key")
            .to_public_key()
    }

    fn pinned_to(relay: &PublicKey) -> PinnedWallet<Arc<ProtoWallet>> {
        let inner = Arc::new(ProtoWallet::new(
            PrivateKey::from_bytes(&[1; 32]).expect("key"),
        ));
        PinnedWallet::new(inner, Some(relay.to_der_hex()))
    }

    fn proof_for(verifier: &PublicKey) -> ProveCertificateArgs {
        ProveCertificateArgs {
            certificate: PartialCertificate {
                cert_type: None,
                serial_number: None,
                subject: None,
                certifier: None,
                revocation_outpoint: None,
                fields: None,
                signature: None,
            },
            fields_to_reveal: vec!["membership".to_string()],
            verifier: verifier.clone(),
            privileged: BooleanDefaultFalse(None),
            privileged_reason: None,
        }
    }

    /// What the BRC-103 peer signs a message with: the server's key as
    /// `Other`.
    fn signature_for(server: &PublicKey) -> CreateSignatureArgs {
        CreateSignatureArgs {
            protocol_id: Protocol {
                security_level: 2,
                protocol: "auth message signature".to_string(),
            },
            key_id: "nonce peer-nonce".to_string(),
            counterparty: Counterparty {
                counterparty_type: CounterpartyType::Other,
                public_key: Some(server.clone()),
            },
            data: Some(b"request".to_vec()),
            hash_to_directly_sign: None,
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        }
    }

    /// `refused` is the wallet's refusal, and the auth channel's failure
    /// carrying it reads back as the pin mismatch with `server`'s key.
    fn assert_reads_as_mismatch<T: std::fmt::Debug>(
        wallet: &PinnedWallet<Arc<ProtoWallet>>,
        refused: Result<T, WalletError>,
        server: &PublicKey,
    ) {
        let refused = match refused {
            Err(e @ WalletError::Internal(_)) => e,
            other => panic!("expected the refusal, got {other:?}"),
        };
        match wallet.classify(MessageBoxError::Auth(format!(
            "handshake failed: {refused}"
        ))) {
            MessageBoxError::RelayIdentityMismatch(err) => {
                assert_eq!(err.observed, Some(server.to_der_hex()));
            }
            other => panic!("expected the pin mismatch, got {other:?}"),
        }
    }

    /// Each failure is read by itself: another channel's refusal, before or
    /// at the same time, never turns an unrelated failure into a mismatch.
    #[tokio::test]
    async fn only_a_failure_carrying_a_refusal_reads_as_the_pin_mismatch() {
        let wallet = pinned_to(&key(2));
        let refused = wallet.create_signature(signature_for(&key(3)), None).await;
        assert!(refused.is_err(), "{refused:?}");

        let unrelated = wallet.classify(MessageBoxError::Auth("connection reset".to_string()));
        assert!(
            matches!(&unrelated, MessageBoxError::Auth(text) if text == "connection reset"),
            "{unrelated:?}"
        );
    }

    /// A server that puts refusal-like text in an error it causes (a handshake
    /// body is copied into the error) is not read as the pin mismatch: it does
    /// not know this wallet's token. Neither is a marker with no key after it.
    #[test]
    fn a_server_cannot_forge_a_refusal() {
        let wallet = pinned_to(&key(2));
        let forged = format!(
            "handshake failed: 500 the relay pin refuses server {}",
            key(3).to_der_hex()
        );
        let read = wallet.classify(MessageBoxError::Auth(forged.clone()));
        assert!(
            matches!(&read, MessageBoxError::Auth(text) if *text == forged),
            "{read:?}"
        );

        // Another wallet's marker is not this wallet's.
        let other = pinned_to(&key(2));
        let theirs = other.refusal_text("signature", &key(3).to_der_hex(), &key(2).to_der_hex());
        let read = wallet.classify(MessageBoxError::Auth(theirs));
        assert!(matches!(read, MessageBoxError::Auth(_)), "{read:?}");

        let no_key = format!("handshake failed: {}zz", wallet.marker);
        let read = wallet.classify(MessageBoxError::Auth(no_key));
        assert!(matches!(read, MessageBoxError::Auth(_)), "{read:?}");
    }

    #[tokio::test]
    async fn a_pinned_wallet_signs_only_for_the_pinned_relay() {
        let relay = key(2);
        let other = key(3);
        let wallet = pinned_to(&relay);

        let refused = wallet.create_signature(signature_for(&other), None).await;
        assert_reads_as_mismatch(&wallet, refused, &other);

        let signed = wallet.create_signature(signature_for(&relay), None).await;
        assert!(signed.is_ok(), "{signed:?}");
    }

    #[tokio::test]
    async fn a_pinned_wallet_reveals_no_key_linkage() {
        let relay = key(2);
        let wallet = pinned_to(&relay);
        let counterparty = wallet
            .reveal_counterparty_key_linkage(
                RevealCounterpartyKeyLinkageArgs {
                    counterparty: relay.clone(),
                    verifier: relay.clone(),
                    privileged: None,
                    privileged_reason: None,
                },
                None,
            )
            .await;
        assert!(counterparty.is_err(), "{counterparty:?}");
        let specific = wallet
            .reveal_specific_key_linkage(
                RevealSpecificKeyLinkageArgs {
                    counterparty: signature_for(&relay).counterparty,
                    verifier: relay.clone(),
                    protocol_id: signature_for(&relay).protocol_id,
                    key_id: "1".to_string(),
                    privileged: None,
                    privileged_reason: None,
                },
                None,
            )
            .await;
        assert!(specific.is_err(), "{specific:?}");
    }

    #[tokio::test]
    async fn a_pinned_wallet_never_pays() {
        let wallet = pinned_to(&key(2));
        let args = CreateActionArgs {
            description: "pay the relay".to_string(),
            input_beef: None,
            inputs: None,
            outputs: None,
            lock_time: None,
            version: None,
            labels: None,
            options: None,
            reference: None,
        };
        let refused = wallet.create_action(args, None).await;
        assert!(
            matches!(refused, Err(WalletError::Internal(_))),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn a_pinned_wallet_proves_only_to_the_pinned_relay() {
        let relay = key(2);
        let other = key(3);
        let wallet = pinned_to(&relay);

        let refused = wallet.prove_certificate(proof_for(&other), None).await;
        assert_reads_as_mismatch(&wallet, refused, &other);

        let delegated = wallet.prove_certificate(proof_for(&relay), None).await;
        assert!(
            matches!(delegated, Err(WalletError::NotImplemented(_))),
            "{delegated:?}"
        );
    }

    /// F-03: OriginPinnedFetch must route Request #1 (pre-TOFU) and Request #2
    /// (post-TOFU) through the EXACT SAME PinnedFetch + AuthFetch instance,
    /// while dynamically enforcing the TOFU pin on Request #2.
    #[tokio::test]
    async fn origin_pinned_fetch_reuses_single_unified_auth_fetch_across_tofu() {
        let inner = Arc::new(ProtoWallet::new(
            PrivateKey::from_bytes(&[1; 32]).expect("key"),
        ));
        let origin = "https://relay-tofu.example";
        let (explicit_pins, tofu_pins) = crate::transport::RelayHttp::new_pin_stores();
        let transport = OriginPinnedFetch::new(
            inner,
            Some(origin.to_string()),
            explicit_pins,
            tofu_pins.clone(),
        );

        // Request #1 (before TOFU pin exists): allocates a single PinnedFetch + AuthFetch.
        let req1_fetcher = transport.fetcher_for_origin(origin);
        let req1_auth = req1_fetcher.get_or_init_fetch();
        assert_eq!(transport.fetcher_count(), 1);

        // Before TOFU pin is recorded, dynamic wallet permits signing for relay key(2).
        let relay = key(2);
        let impostor = key(3);
        assert!(req1_fetcher
            .wallet
            .create_signature(signature_for(&relay), None)
            .await
            .is_ok());

        // Simulate RelayHttp::fetch_raw recording the TOFU pin on Request #1 completion.
        tofu_pins
            .verify_or_insert(origin.to_string(), relay.to_der_hex())
            .expect("record TOFU pin");

        // Request #2 (after TOFU pin exists): MUST reuse the EXACT SAME PinnedFetch & AuthFetch!
        let req2_fetcher = transport.fetcher_for_origin(origin);
        let req2_auth = req2_fetcher.get_or_init_fetch();
        assert_eq!(transport.fetcher_count(), 1);
        assert!(
            Arc::ptr_eq(&req1_fetcher, &req2_fetcher),
            "Request #2 allocated a duplicate PinnedFetch"
        );
        assert!(
            Arc::ptr_eq(&req1_auth, &req2_auth),
            "Request #2 allocated a duplicate AuthFetch"
        );

        // Dynamic wallet on that SAME fetcher now refuses impostor pre-signature!
        let refused = req2_fetcher
            .wallet
            .create_signature(signature_for(&impostor), None)
            .await;
        assert_reads_as_mismatch(&req2_fetcher.wallet, refused, &impostor);
        // And still allows the TOFU-pinned relay key.
        assert!(req2_fetcher
            .wallet
            .create_signature(signature_for(&relay), None)
            .await
            .is_ok());
    }

    /// F-03 / F-09: LRU eviction never evicts the primary origin when >64 distinct
    /// peer origins are contacted.
    #[test]
    fn origin_pinned_fetch_lru_eviction_preserves_primary_origin() {
        let inner = Arc::new(ProtoWallet::new(
            PrivateKey::from_bytes(&[1; 32]).expect("key"),
        ));
        let primary = "https://primary.example";
        let (explicit_pins, tofu_pins) = crate::transport::RelayHttp::new_pin_stores();
        let transport =
            OriginPinnedFetch::new(inner, Some(primary.to_string()), explicit_pins, tofu_pins);

        let primary_fetcher = transport.fetcher_for_origin(primary);
        for i in 0..(MAX_ORIGIN_FETCHERS + 20) {
            let _ = transport.fetcher_for_origin(&format!("https://peer-{i}.example"));
        }
        assert_eq!(transport.fetcher_count(), MAX_ORIGIN_FETCHERS);
        let primary_after = transport.fetcher_for_origin(primary);
        assert!(
            Arc::ptr_eq(&primary_fetcher, &primary_after),
            "primary origin fetcher was evicted by peer churn"
        );
    }

    /// P0-1: `PinnedWallet::for_origin` MUST refuse `create_action`,
    /// `reveal_counterparty_key_linkage`, and `reveal_specific_key_linkage`
    /// even BEFORE a TOFU pin exists (Request #1), and `classify` MUST still
    /// strip the internal marker and surface `RelayIdentityMismatch` even if
    /// the TOFU pin is later removed.
    #[tokio::test]
    async fn dynamic_origin_refuses_payments_and_linkage_pre_tofu_and_strips_marker_on_eviction() {
        let inner = Arc::new(ProtoWallet::new(
            PrivateKey::from_bytes(&[1; 32]).expect("key"),
        ));
        let origin = "https://relay-pre-tofu.example";
        let (explicit_pins, tofu_pins) = crate::transport::RelayHttp::new_pin_stores();
        let wallet =
            PinnedWallet::for_origin(inner, origin.to_string(), explicit_pins, tofu_pins.clone());

        // Pre-TOFU (no pin yet): payments and key linkage MUST still be refused.
        let payment = wallet
            .create_action(
                CreateActionArgs {
                    description: "402 retry".to_string(),
                    input_beef: None,
                    inputs: None,
                    outputs: None,
                    lock_time: None,
                    version: None,
                    labels: None,
                    options: None,
                    reference: None,
                },
                None,
            )
            .await;
        assert!(
            matches!(payment, Err(WalletError::Internal(ref msg)) if msg.contains("never pays")),
            "pre-TOFU DynamicOrigin must refuse create_action before reaching inner wallet: {payment:?}"
        );

        let counterparty_linkage = wallet
            .reveal_counterparty_key_linkage(
                RevealCounterpartyKeyLinkageArgs {
                    counterparty: key(2),
                    verifier: key(3),
                    privileged_reason: None,
                    privileged: None,
                },
                None,
            )
            .await;
        assert!(
            matches!(counterparty_linkage, Err(WalletError::Internal(_))),
            "pre-TOFU DynamicOrigin must refuse reveal_counterparty_key_linkage: {counterparty_linkage:?}"
        );

        let specific_linkage = wallet
            .reveal_specific_key_linkage(
                RevealSpecificKeyLinkageArgs {
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Other,
                        public_key: Some(key(2)),
                    },
                    verifier: key(3),
                    protocol_id: Protocol {
                        security_level: 2,
                        protocol: "auth message signature".to_string(),
                    },
                    key_id: "1".to_string(),
                    privileged_reason: None,
                    privileged: None,
                },
                None,
            )
            .await;
        assert!(
            matches!(specific_linkage, Err(WalletError::Internal(_))),
            "pre-TOFU DynamicOrigin must refuse reveal_specific_key_linkage: {specific_linkage:?}"
        );

        // Record a TOFU pin, trigger a mismatch refusal, then remove the pin
        // before calling `classify`. The internal random marker MUST NOT leak.
        let relay = key(2);
        let impostor = key(3);
        tofu_pins
            .verify_or_insert(origin.to_string(), relay.to_der_hex())
            .expect("pin");
        let refusal = wallet
            .create_signature(signature_for(&impostor), None)
            .await
            .expect_err("impostor refused");
        let raw_msg = refusal.to_string();
        assert!(
            raw_msg.contains(wallet.marker.as_ref()),
            "refusal carries marker"
        );
        tofu_pins.remove(origin);
        assert!(wallet.current_pin().is_none());

        let classified = wallet.classify(MessageBoxError::Auth(raw_msg));
        match classified {
            MessageBoxError::RelayIdentityMismatch(err) => {
                assert_eq!(err.expected, relay.to_der_hex());
                assert_eq!(
                    err.observed.as_deref(),
                    Some(impostor.to_der_hex().as_str())
                );
                assert!(
                    !err.to_string().contains(wallet.marker.as_ref()),
                    "internal marker leaked: {err}"
                );
            }
            other => panic!("expected RelayIdentityMismatch after pin removal, got {other:?}"),
        }
    }
}
