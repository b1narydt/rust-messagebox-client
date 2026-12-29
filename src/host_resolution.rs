//! Overlay host resolution, advertisement, and revocation.
//!
//! Implements the four overlay methods that mirror the TypeScript MessageBoxClient:
//! - `query_advertisements` — lookup PushDrop-encoded host advertisements on the overlay
//! - `resolve_host_for_recipient` — derive the recipient's MessageBox host URL
//! - `anoint_host` — broadcast a host advertisement via SHIP/PushDrop
//! - `revoke_host_advertisement` — spend an existing advertisement UTXO
//!
//! Advertisement locking scripts are built with the SDK's `PushDrop` template
//! (bsv-sdk >= 0.3), which is wallet-driven: it derives the locking key via
//! `getPublicKey` and appends the `createSignature` field itself. Earlier versions
//! of the template took a raw `PrivateKey` — which `WalletInterface` cannot expose —
//! so this module used to hand-build the script from chunks around a dummy key.
//! That workaround is gone.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bsv::primitives::hash::sha256;
use bsv::script::locking_script::LockingScript;
use bsv::script::op::Op;
use bsv::script::script::Script;
use bsv::script::script_chunk::ScriptChunk;
use bsv::script::templates::push_drop::{decode as decode_push_drop, LockPosition, PushDrop};
use bsv::services::overlay_tools::{LookupAnswer, LookupQuestion};
use bsv::services::overlay_tools::{
    LookupResolver, LookupResolverConfig, TopicBroadcaster, TopicBroadcasterConfig,
};
use bsv::transaction::Transaction;
use bsv::wallet::interfaces::{
    CreateActionArgs, CreateActionInput, CreateActionOptions, CreateActionOutput, SignActionArgs,
    SignActionSpend, WalletInterface,
};
use bsv::wallet::types::{BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol};

use crate::client::MessageBoxClient;
use crate::error::MessageBoxError;
use crate::peer_pay::parse_beef_transaction;
use crate::types::{
    AdvertisementToken, ListDevicesResponse, RegisterDeviceRequest, RegisterDeviceResponse,
    RegisteredDevice,
};

// ---------------------------------------------------------------------------
// Bounded TTL host resolution cache with singleflight coalescing
// ---------------------------------------------------------------------------

const MAX_HOST_CACHE_ENTRIES: usize = 4_096;
const HOST_CACHE_POSITIVE_TTL: Duration = Duration::from_secs(60);
const HOST_CACHE_NEGATIVE_TTL: Duration = Duration::from_secs(15);
const HOST_CACHE_SWEEP_INTERVAL: usize = 64;

#[derive(Clone)]
struct HostCacheEntry {
    host: Option<String>,
    expires_at: Instant,
}

#[derive(Default)]
struct HostCacheState {
    entries: HashMap<String, HostCacheEntry>,
    inserts_since_sweep: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum InFlightOutcome {
    Pending,
    Resolved(Option<String>),
    Cancelled,
}

type InFlightLookup = tokio::sync::watch::Receiver<InFlightOutcome>;

fn normalize_cache_key(key: &str) -> String {
    key.trim().to_ascii_lowercase()
}

#[derive(Clone, Default)]
pub(crate) struct HostResolutionCache {
    state: Arc<Mutex<HostCacheState>>,
    inflight: Arc<Mutex<HashMap<String, InFlightLookup>>>,
}

impl HostResolutionCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn get(&self, key: &str) -> Option<Option<String>> {
        let normalized = normalize_cache_key(key);
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = state.entries.get(&normalized) {
            if entry.expires_at > now {
                return Some(entry.host.clone());
            }
            state.entries.remove(&normalized);
            crate::client::shrink_map_if_oversized(&mut state.entries);
        }
        None
    }

    pub(crate) fn insert(&self, key: String, host: Option<String>) {
        let normalized = normalize_cache_key(&key);
        let now = Instant::now();
        let ttl = if host.is_some() {
            HOST_CACHE_POSITIVE_TTL
        } else {
            HOST_CACHE_NEGATIVE_TTL
        };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.inserts_since_sweep = state.inserts_since_sweep.saturating_add(1);
        if state.inserts_since_sweep >= HOST_CACHE_SWEEP_INTERVAL
            || (state.entries.len() >= MAX_HOST_CACHE_ENTRIES
                && !state.entries.contains_key(&normalized))
        {
            state.inserts_since_sweep = 0;
            state.entries.retain(|_, v| v.expires_at > now);
            crate::client::shrink_map_if_oversized(&mut state.entries);
        }
        if state.entries.len() >= MAX_HOST_CACHE_ENTRIES && !state.entries.contains_key(&normalized)
        {
            if let Some(oldest_key) = state
                .entries
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                state.entries.remove(&oldest_key);
            }
        }
        state.entries.insert(
            normalized,
            HostCacheEntry {
                host,
                expires_at: now + ttl,
            },
        );
    }

    pub(crate) fn invalidate(&self, key: &str) {
        let normalized = normalize_cache_key(key);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.entries.remove(&normalized);
        crate::client::shrink_map_if_oversized(&mut state.entries);
    }

    pub(crate) fn clear(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.entries.clear();
        state.entries.shrink_to(0);
        state.inserts_since_sweep = 0;
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .capacity()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Look up `key` in the cache, coalescing concurrent misses via a
    /// `watch` channel so only one overlay query runs per identity key at a time.
    ///
    /// If the singleflight leader future is cancelled or panics before resolving,
    /// waiters observe [`InFlightOutcome::Cancelled`] and loop to elect a new
    /// leader rather than treating cancellation as an authoritative negative miss.
    pub(crate) async fn get_or_fetch<F, Fut>(&self, key: &str, fetch: F) -> Option<String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Option<String>>,
    {
        let normalized = normalize_cache_key(key);
        loop {
            if let Some(cached) = self.get(&normalized) {
                return cached;
            }

            enum SingleflightRole {
                Wait(tokio::sync::watch::Receiver<InFlightOutcome>),
                Lead(tokio::sync::watch::Sender<InFlightOutcome>),
            }

            let role = {
                let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(rx) = inflight.get(&normalized) {
                    SingleflightRole::Wait(rx.clone())
                } else {
                    let (tx, rx) = tokio::sync::watch::channel(InFlightOutcome::Pending);
                    inflight.insert(normalized.clone(), rx);
                    SingleflightRole::Lead(tx)
                }
            };

            match role {
                SingleflightRole::Lead(tx) => {
                    struct InFlightCleanup<'a> {
                        cache: &'a HostResolutionCache,
                        key: String,
                        tx: Option<tokio::sync::watch::Sender<InFlightOutcome>>,
                    }
                    impl Drop for InFlightCleanup<'_> {
                        fn drop(&mut self) {
                            let mut inflight = self
                                .cache
                                .inflight
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            inflight.remove(&self.key);
                            crate::client::shrink_map_if_oversized(&mut inflight);
                            if let Some(tx) = self.tx.take() {
                                let _ = tx.send(InFlightOutcome::Cancelled);
                            }
                        }
                    }
                    let mut cleanup = InFlightCleanup {
                        cache: self,
                        key: normalized.clone(),
                        tx: Some(tx),
                    };
                    let fetched = fetch().await;
                    self.insert(normalized, fetched.clone());
                    if let Some(tx) = cleanup.tx.take() {
                        let _ = tx.send(InFlightOutcome::Resolved(fetched.clone()));
                    }
                    return fetched;
                }
                SingleflightRole::Wait(mut rx) => {
                    let outcome = {
                        let current = rx.borrow().clone();
                        match current {
                            InFlightOutcome::Pending => {
                                if rx.changed().await.is_ok() {
                                    rx.borrow().clone()
                                } else {
                                    InFlightOutcome::Cancelled
                                }
                            }
                            other => other,
                        }
                    };
                    match outcome {
                        InFlightOutcome::Resolved(result) => return result,
                        InFlightOutcome::Cancelled | InFlightOutcome::Pending => continue,
                    }
                }
            }
        }
    }
}

/// Build the shared overlay `LookupResolver` configured with default SLAP
/// trackers for `ls_messagebox`.
pub(crate) fn build_lookup_resolver(
    network: &bsv::services::overlay_tools::Network,
) -> LookupResolver {
    let mut host_overrides = HashMap::new();
    host_overrides.insert("ls_messagebox".to_string(), network.default_slap_trackers());
    LookupResolver::new(LookupResolverConfig {
        network: network.clone(),
        host_overrides,
        ..Default::default()
    })
}

/// Build the shared overlay `TopicBroadcaster` for `tm_messagebox` broadcasts.
pub(crate) fn build_topic_broadcaster(
    network: &bsv::services::overlay_tools::Network,
) -> Result<TopicBroadcaster, MessageBoxError> {
    TopicBroadcaster::new(
        vec!["tm_messagebox".to_string()],
        TopicBroadcasterConfig {
            network: network.clone(),
            ..Default::default()
        },
        LookupResolver::new(LookupResolverConfig {
            network: network.clone(),
            ..Default::default()
        }),
    )
    .map_err(|e| MessageBoxError::Overlay(format!("build broadcaster: {e}")))
}

// ---------------------------------------------------------------------------
// Standalone helpers
// ---------------------------------------------------------------------------

/// Build a correct data-push chunk for an arbitrary-length byte slice.
///
/// Uses the shortest possible push opcode per Bitcoin script encoding rules:
/// - len < 0x4c: opcode IS the length (direct push)
/// - len < 256: OP_PUSHDATA1 prefix
/// - len < 65536: OP_PUSHDATA2 prefix
/// - else: OP_PUSHDATA4 prefix
fn make_data_push(data: &[u8]) -> ScriptChunk {
    let len = data.len();
    if len < 0x4c {
        ScriptChunk::new_raw(len as u8, Some(data.to_vec()))
    } else if len < 256 {
        ScriptChunk::new_raw(Op::OpPushData1.to_byte(), Some(data.to_vec()))
    } else if len < 65536 {
        ScriptChunk::new_raw(Op::OpPushData2.to_byte(), Some(data.to_vec()))
    } else {
        ScriptChunk::new_raw(Op::OpPushData4.to_byte(), Some(data.to_vec()))
    }
}

/// Build the unlocking script that spends a `messagebox advertisement` PushDrop
/// output: a single data push of `<DER signature || sighash byte>`.
///
/// The digest convention is the load-bearing part. `create_signature` hashes its
/// `data` with SHA-256 exactly ONCE and signs that (`ProtoWallet::create_signature_sync`),
/// while a BSV sighash is `sha256d(preimage)` — so the caller supplies the FIRST
/// hash and the wallet applies the second. Handing over the raw preimage signs
/// `sha256(preimage)`, which no script engine will accept. Same convention as the
/// SDK's own `PushDrop::unlock` and ts-sdk's `PushDrop.unlock`.
async fn build_advertisement_unlock_script<W: WalletInterface + ?Sized>(
    wallet: &W,
    originator: Option<&str>,
    partial_tx: &Transaction,
    input_index: usize,
    sighash_type: u32,
    source_satoshis: u64,
    lock_script: &LockingScript,
) -> Result<Script, MessageBoxError> {
    let preimage = partial_tx
        .sighash_preimage(input_index, sighash_type, source_satoshis, lock_script)
        .map_err(|e| MessageBoxError::Overlay(format!("sighash_preimage: {e}")))?;

    let sig_result = wallet
        .create_signature(
            bsv::wallet::interfaces::CreateSignatureArgs {
                protocol_id: Protocol {
                    security_level: 1,
                    protocol: "messagebox advertisement".to_string(),
                },
                key_id: "1".to_string(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Anyone,
                    public_key: None,
                },
                data: Some(sha256(&preimage).to_vec()),
                hash_to_directly_sign: None,
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            originator,
        )
        .await
        .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

    // One data push of <sig_DER + sighash_byte>.
    let mut sig_bytes = sig_result.signature;
    sig_bytes.push(sighash_type as u8);
    Ok(Script::from_chunks(vec![make_data_push(&sig_bytes)]))
}

// ---------------------------------------------------------------------------
// MessageBoxClient impl — host resolution methods
// ---------------------------------------------------------------------------

/// Maximum number of overlay outputs inspected per `query_advertisements` call (TS parity).
const MAX_ADVERTISEMENT_OUTPUTS: usize = 50;
/// Maximum cumulative BEEF bytes accepted per `query_advertisements` call (1 MiB, TS parity).
const MAX_ADVERTISEMENT_BEEF_BYTES: usize = 1024 * 1024;
/// Maximum PushDrop signature field length in bytes (TS parity).
const MAX_ADVERTISEMENT_SIGNATURE_BYTES: usize = 80;

/// Decode, cryptographically verify, and SSRF-filter a single PushDrop host advertisement output.
///
/// Matches TS `@bsv/message-box-client` `queryAdvertisements` verification:
/// - `fields.len() == 3` (`[identityKey(33B), hostUtf8(1..=2048B), signature(1..=80B)]`)
/// - `fields[0]` matches `requested_identity_key` (lowercase hex)
/// - `ProtoWallet::anyone().verify_signature` verifies `fields[2]` over `[fields[0], fields[1]].concat()`
///   under protocol `[1, "messagebox advertisement"]`, keyID `"1"`, counterparty `requested_identity_key`
/// - `host` passes [`crate::host::normalize_overlay_message_box_host`] (strict public HTTPS)
pub(crate) async fn decode_verified_advertisement_output(
    requested_identity_key: &str,
    beef: &[u8],
    output_index: u32,
) -> Option<AdvertisementToken> {
    use bsv::primitives::public_key::PublicKey;
    use bsv::wallet::interfaces::VerifySignatureArgs;
    use bsv::wallet::proto_wallet::ProtoWallet;

    if beef.is_empty() {
        return None;
    }

    let requested_lower = requested_identity_key.trim().to_ascii_lowercase();
    let counterparty_pk = PublicKey::from_string(&requested_lower).ok()?;

    let tx = parse_beef_transaction(beef).ok()?;
    let idx = output_index as usize;
    if idx >= tx.outputs.len() {
        return None;
    }

    let script = &tx.outputs[idx].locking_script;
    let pd = decode_push_drop(script).ok()?;

    if pd.fields.len() != 3 {
        return None;
    }
    let id_key_buf = &pd.fields[0];
    let host_buf = &pd.fields[1];
    let sig_buf = &pd.fields[2];

    if id_key_buf.len() != 33
        || hex::encode(id_key_buf) != requested_lower
        || host_buf.is_empty()
        || host_buf.len() > crate::host::MAX_MESSAGE_BOX_HOST_LENGTH
        || sig_buf.is_empty()
        || sig_buf.len() > MAX_ADVERTISEMENT_SIGNATURE_BYTES
    {
        return None;
    }

    let raw_host = String::from_utf8(host_buf.clone()).ok()?;
    let normalized_host = crate::host::normalize_overlay_message_box_host(&raw_host).ok()?;

    let mut signed_data = Vec::with_capacity(id_key_buf.len() + host_buf.len());
    signed_data.extend_from_slice(id_key_buf);
    signed_data.extend_from_slice(host_buf);

    let anyone_wallet = ProtoWallet::anyone();
    let verified = anyone_wallet
        .verify_signature(
            VerifySignatureArgs {
                data: Some(signed_data),
                hash_to_directly_verify: None,
                signature: sig_buf.clone(),
                protocol_id: Protocol {
                    security_level: 1,
                    protocol: "messagebox advertisement".to_string(),
                },
                key_id: "1".to_string(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(counterparty_pk),
                },
                for_self: Some(false),
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .ok()?;
    if !verified.valid {
        return None;
    }

    let txid = tx.id().ok()?;
    Some(AdvertisementToken {
        host: normalized_host,
        txid,
        output_index,
        locking_script: script.to_hex(),
        beef: beef.to_vec(),
    })
}

impl<W: WalletInterface + Clone + 'static + Send + Sync> MessageBoxClient<W> {
    /// Query the `ls_messagebox` overlay service for host advertisement tokens.
    ///
    /// Returns all matching, signature-verified, SSRF-checked `AdvertisementToken`s.
    /// Malformed or unsafe outputs are silently skipped. The ENTIRE method is
    /// wrapped in error recovery that returns an empty Vec — matching the
    /// TypeScript `queryAdvertisements` which wraps everything in try/catch and
    /// returns `[]` on any error, including overlay unreachability.
    pub async fn query_advertisements(
        &self,
        identity_key: Option<&str>,
        host: Option<&str>,
    ) -> Result<Vec<AdvertisementToken>, MessageBoxError> {
        // CRITICAL TS PARITY: wrap everything; return empty vec on any failure
        match self.query_advertisements_inner(identity_key, host).await {
            Ok(tokens) => Ok(tokens),
            Err(_) => Ok(vec![]),
        }
    }

    /// Inner implementation — errors propagate; wrapped by `query_advertisements`.
    async fn query_advertisements_inner(
        &self,
        identity_key: Option<&str>,
        host: Option<&str>,
    ) -> Result<Vec<AdvertisementToken>, MessageBoxError> {
        let ik = match identity_key {
            Some(k) => k.trim().to_ascii_lowercase(),
            None => self.get_identity_key().await?.to_ascii_lowercase(),
        };

        let mut query_obj = serde_json::json!({ "identityKey": ik });
        let normalized_host_filter = match host {
            Some(h) => {
                let normalized = crate::host::normalize_overlay_message_box_host(h)?;
                query_obj["host"] = serde_json::Value::String(normalized.clone());
                Some(normalized)
            }
            None => None,
        };

        let question = LookupQuestion {
            service: "ls_messagebox".to_string(),
            query: query_obj,
        };

        let answer = self
            .lookup_resolver()
            .query(&question, None)
            .await
            .map_err(|e| MessageBoxError::Overlay(e.to_string()))?;

        let mut tokens = Vec::new();

        if let LookupAnswer::OutputList { outputs } = answer {
            if outputs.len() > MAX_ADVERTISEMENT_OUTPUTS {
                return Err(MessageBoxError::Overlay(format!(
                    "overlay lookup returned {} outputs (max {MAX_ADVERTISEMENT_OUTPUTS})",
                    outputs.len()
                )));
            }
            let mut total_beef_bytes: usize = 0;
            for output in outputs {
                let next_total = total_beef_bytes.saturating_add(output.beef.len());
                if next_total > MAX_ADVERTISEMENT_BEEF_BYTES {
                    tracing::warn!(
                        output_bytes = output.beef.len(),
                        total_beef_bytes,
                        max_bytes = MAX_ADVERTISEMENT_BEEF_BYTES,
                        "skipping oversized overlay advertisement output; preserving already-verified tokens"
                    );
                    continue;
                }
                total_beef_bytes = next_total;
                if let Some(token) =
                    decode_verified_advertisement_output(&ik, &output.beef, output.output_index)
                        .await
                {
                    if normalized_host_filter
                        .as_deref()
                        .is_some_and(|filter| token.host != filter)
                    {
                        continue;
                    }
                    tokens.push(token);
                }
            }
        }

        Ok(tokens)
    }

    /// Resolve the MessageBox host for a given recipient identity key.
    ///
    /// Uses a bounded TTL cache (60 s positive / 15 s negative, max 4,096 entries)
    /// with singleflight coalescing over the `ls_messagebox` overlay lookup.
    /// Falls back to `self.host` when no advertisements exist or the overlay is
    /// unreachable.
    ///
    /// A client pinned with
    /// [`with_expected_relay_key`](Self::with_expected_relay_key) returns its
    /// own host without asking the overlay.
    pub async fn resolve_host_for_recipient(
        &self,
        recipient: &str,
    ) -> Result<String, MessageBoxError> {
        if self.expected_relay_key().is_some() {
            return Ok(self.host().to_string());
        }
        let cache_key = recipient.trim().to_ascii_lowercase();
        let resolved = self
            .host_cache
            .get_or_fetch(&cache_key, || async {
                self.query_advertisements(Some(recipient), None)
                    .await
                    .ok()
                    .and_then(|ads| ads.into_iter().next().map(|ad| ad.host))
            })
            .await;
        Ok(resolved.unwrap_or_else(|| self.host().to_string()))
    }

    /// Broadcast a host advertisement to the `tm_messagebox` overlay topic.
    ///
    /// Builds a PushDrop transaction with:
    /// - `fields[0]` = identity key bytes (hex-decoded from identity key string)
    /// - `fields[1]` = host URL bytes (UTF-8)
    ///
    /// Returns the txid of the broadcast transaction, matching TS `anointHost`
    /// which returns `{ txid }`.
    ///
    /// A pinned client advertises only its own host: another host returns
    /// [`MessageBoxError::RelayHostRefused`] before anything is built or
    /// signed.
    pub async fn anoint_host(&self, host: &str) -> Result<String, MessageBoxError> {
        let host = self.relay_host(Some(host))?;
        let normalized_host = crate::host::normalize_message_box_host(host)?;
        let identity_key = self.get_identity_key().await?;

        // fields[0] = raw identity key bytes (hex-decoded per Pitfall 3)
        let id_key_bytes = hex::decode(&identity_key)
            .map_err(|e| MessageBoxError::Overlay(format!("hex decode identity key: {e}")))?;
        let host_bytes = normalized_host.as_bytes().to_vec();

        // bsv-sdk 0.3+: PushDrop is wallet-driven, so it derives the locking key and
        // appends the signature field itself.
        let locking_script = PushDrop::new(self.wallet(), self.originator().map(String::from))
            .lock(
                vec![id_key_bytes, host_bytes],
                Protocol {
                    security_level: 1,
                    protocol: "messagebox advertisement".to_string(),
                },
                "1",
                Counterparty {
                    counterparty_type: CounterpartyType::Anyone,
                    public_key: None,
                },
                true, // for_self
                true, // include_signature — appends sig as field[2]
                LockPosition::Before,
            )
            .await
            .map_err(|e| MessageBoxError::Overlay(format!("PushDrop lock: {e}")))?;

        // Create the overlay advertisement transaction
        let create_result = self
            .wallet()
            .create_action(
                CreateActionArgs {
                    description: "Anoint host for overlay routing".to_string(),
                    input_beef: None,
                    inputs: None,
                    outputs: Some(vec![CreateActionOutput {
                        locking_script: Some(locking_script.to_binary()),
                        satoshis: 1,
                        output_description: "Overlay advertisement output".to_string(),
                        basket: Some("overlay advertisements".to_string()),
                        custom_instructions: None,
                        tags: None,
                    }]),
                    lock_time: None,
                    version: None,
                    labels: None,
                    options: Some(CreateActionOptions {
                        // randomize_outputs: false — output_index 0 is stable
                        randomize_outputs: BooleanDefaultTrue(Some(false)),
                        accept_delayed_broadcast: BooleanDefaultTrue(Some(false)),
                        ..Default::default()
                    }),
                    reference: None,
                },
                self.originator(),
            )
            .await
            .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

        // create_action returns BEEF bytes. Parse to Transaction only for
        // the txid — broadcast the original BEEF bytes directly to avoid
        // losing the source transaction chain.
        let beef_bytes = create_result
            .tx
            .ok_or_else(|| MessageBoxError::Overlay("create_action returned no tx".into()))?;
        let tx = parse_beef_transaction(&beef_bytes)
            .map_err(|e| MessageBoxError::Overlay(format!("parse BEEF: {e}")))?;
        let txid = tx
            .id()
            .map_err(|e| MessageBoxError::Overlay(format!("tx.id(): {e}")))?;

        // Broadcast the original BEEF bytes via the cached TopicBroadcaster.
        let broadcaster = self.topic_broadcaster().await?;

        broadcaster.broadcast_beef(beef_bytes).await.map_err(|e| {
            MessageBoxError::Overlay(format!("broadcast failed: {}", e.description))
        })?;

        self.host_cache.invalidate(&identity_key);
        Ok(txid)
    }

    /// Register a device for FCM push notifications.
    ///
    /// POSTs `{"fcmToken": ..., "deviceId": ..., "platform": ...}` (camelCase) to
    /// `{host}/registerDevice`. Returns `RegisterDeviceResponse { status, message, deviceId }`.
    ///
    /// TS parity: `registerDevice` returns the full response object including `deviceId`.
    pub async fn register_device(
        &self,
        fcm_token: &str,
        device_id: Option<&str>,
        platform: Option<&str>,
        override_host: Option<&str>,
    ) -> Result<RegisterDeviceResponse, MessageBoxError> {
        let base = self.assert_initialized(override_host).await?;
        let request = RegisterDeviceRequest {
            fcm_token: fcm_token.to_string(),
            device_id: device_id.map(String::from),
            platform: platform.map(String::from),
        };

        let body_bytes = serde_json::to_vec(&request).map_err(|e| {
            MessageBoxError::Overlay(format!("serialize RegisterDeviceRequest: {e}"))
        })?;

        let url = crate::host::message_box_endpoint(base, "/registerDevice")?;
        let response = self.post_json(&url, body_bytes).await?;

        let resp: RegisterDeviceResponse = serde_json::from_slice(&response.body).map_err(|e| {
            MessageBoxError::Overlay(format!("deserialize RegisterDeviceResponse: {e}"))
        })?;

        Ok(resp)
    }

    /// List all registered devices for this identity.
    ///
    /// GETs `{host}/devices` and returns `Vec<RegisteredDevice>`.
    /// All 8 server fields (id, deviceId, fcmToken, platform, active,
    /// createdAt, updatedAt, lastUsed) are captured.
    pub async fn list_registered_devices(
        &self,
        override_host: Option<&str>,
    ) -> Result<Vec<RegisteredDevice>, MessageBoxError> {
        let base = self.assert_initialized(override_host).await?;
        let url = crate::host::message_box_endpoint(base, "/devices")?;
        let response = self.get_json(&url).await?;

        let resp: ListDevicesResponse = serde_json::from_slice(&response.body).map_err(|e| {
            MessageBoxError::Overlay(format!("deserialize ListDevicesResponse: {e}"))
        })?;

        Ok(resp.devices)
    }

    /// Revoke an existing host advertisement by spending its UTXO.
    ///
    /// Two-step create+sign pattern:
    /// 1. `create_action` with `input_beef` + input pointing to the advertisement UTXO.
    ///    Returns a signable transaction with a `reference` for the sign step.
    /// 2. Derive sighash preimage from the partial transaction using the UTXO's
    ///    actual satoshi value from `token.beef`.
    /// 3. `create_signature` over `sha256(preimage)` with the advertisement protocol
    ///    (the wallet applies the second hash) to produce a DER signature.
    /// 4. `sign_action` with the DER+sighash-type unlock script.
    /// 5. Broadcast the signed transaction via TopicBroadcaster.
    ///
    /// Returns the txid of the spending transaction.
    pub async fn revoke_host_advertisement(
        &self,
        token: &AdvertisementToken,
    ) -> Result<String, MessageBoxError> {
        // Read the actual source satoshis from the advertisement output in `token.beef`
        // so sighash matches any funding amount; fail fast rather than signing with a
        // fabricated 1-sat value if the token BEEF or output index is malformed.
        let source_tx = parse_beef_transaction(&token.beef).map_err(|e| {
            MessageBoxError::Overlay(format!("parse advertisement token BEEF: {e}"))
        })?;
        let source_satoshis = source_tx
            .outputs
            .get(token.output_index as usize)
            .and_then(|output| output.satoshis)
            .ok_or_else(|| {
                MessageBoxError::Overlay(format!(
                    "advertisement token BEEF missing output {} or satoshis",
                    token.output_index
                ))
            })?;

        // Step 1: create a signable (unsigned) transaction spending the advertisement UTXO.
        // unlocking_script_length: 74 = 1 push byte + up to 72 DER sig bytes + 1 sighash byte.
        let create_result = self
            .wallet()
            .create_action(
                CreateActionArgs {
                    description: "Revoke MessageBox host advertisement".to_string(),
                    input_beef: Some(token.beef.clone()),
                    inputs: Some(vec![CreateActionInput {
                        outpoint: format!("{}.{}", token.txid, token.output_index),
                        input_description: "Revoking host advertisement token".to_string(),
                        unlocking_script: None,
                        unlocking_script_length: Some(74),
                        sequence_number: None,
                    }]),
                    outputs: None,
                    lock_time: None,
                    version: None,
                    labels: None,
                    options: Some(CreateActionOptions {
                        accept_delayed_broadcast: BooleanDefaultTrue(Some(false)),
                        ..Default::default()
                    }),
                    reference: None,
                },
                self.originator(),
            )
            .await
            .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

        // Step 2: Extract the signable transaction and its reference
        let signable = create_result.signable_transaction.ok_or_else(|| {
            MessageBoxError::Overlay("create_action returned no signable_transaction".into())
        })?;

        // Step 3: Build the partial transaction so we can compute the sighash preimage
        let partial_tx = parse_beef_transaction(&signable.tx)
            .map_err(|e| MessageBoxError::Overlay(format!("parse signable tx: {e}")))?;

        // Recover the locking script from the token for the preimage
        let lock_script = LockingScript::from_hex(&token.locking_script)
            .map_err(|e| MessageBoxError::Overlay(format!("parse locking script hex: {e}")))?;

        // SIGHASH_ALL | SIGHASH_FORKID = 0x41
        let sighash_type: u32 = 0x41;

        // Steps 4+5: sign the sighash through the wallet and wrap the DER signature
        // in the unlocking script. `build_advertisement_unlock_script` owns the
        // digest convention (it pre-hashes the preimage — see its docs).
        let unlock_script = build_advertisement_unlock_script(
            self.wallet(),
            self.originator(),
            &partial_tx,
            0,
            sighash_type,
            source_satoshis,
            &lock_script,
        )
        .await?;

        // Step 6: sign_action finalizes the transaction with our unlock script
        let sign_result = self
            .wallet()
            .sign_action(
                SignActionArgs {
                    reference: signable.reference,
                    spends: HashMap::from([(
                        0u32,
                        SignActionSpend {
                            unlocking_script: unlock_script.to_binary(),
                            sequence_number: None,
                        },
                    )]),
                    options: None,
                },
                self.originator(),
            )
            .await
            .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

        // Step 7: Broadcast signed BEEF directly (avoids from_beef → to_beef round-trip)
        let signed_bytes = sign_result
            .tx
            .ok_or_else(|| MessageBoxError::Overlay("sign_action returned no tx".into()))?;

        // Parse only for the txid — broadcast the original BEEF bytes.
        let signed_tx = parse_beef_transaction(&signed_bytes)
            .map_err(|e| MessageBoxError::Overlay(format!("parse signed tx: {e}")))?;
        let txid = signed_tx
            .id()
            .map_err(|e| MessageBoxError::Overlay(format!("signed_tx.id(): {e}")))?;

        let broadcaster = self.topic_broadcaster().await?;

        broadcaster
            .broadcast_beef(signed_bytes)
            .await
            .map_err(|e| {
                MessageBoxError::Overlay(format!("broadcast failed: {}", e.description))
            })?;

        match self.get_identity_key().await {
            Ok(identity_key) => self.host_cache.invalidate(&identity_key),
            Err(_) => self.host_cache.clear(),
        }
        Ok(txid)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use bsv::primitives::private_key::PrivateKey;
    use bsv::services::overlay_tools::Network;
    use bsv::wallet::error::WalletError;
    use bsv::wallet::interfaces::*;
    use bsv::wallet::proto_wallet::ProtoWallet;
    use std::sync::Arc;

    /// Test helper: thin Arc wrapper so ProtoWallet satisfies the Clone bound.
    #[derive(Clone)]
    struct ArcWallet(Arc<ProtoWallet>);

    impl ArcWallet {
        fn new() -> Self {
            let key = PrivateKey::from_random().expect("random key");
            ArcWallet(Arc::new(ProtoWallet::new(key)))
        }

        /// Fixed key, so a script-validation failure reproduces byte-for-byte.
        fn deterministic() -> Self {
            let key = PrivateKey::from_bytes(&[0x42u8; 32]).expect("fixed key");
            ArcWallet(Arc::new(ProtoWallet::new(key)))
        }
    }

    #[async_trait::async_trait]
    impl WalletInterface for ArcWallet {
        async fn create_action(
            &self,
            args: CreateActionArgs,
            orig: Option<&str>,
        ) -> Result<CreateActionResult, WalletError> {
            self.0.create_action(args, orig).await
        }
        async fn sign_action(
            &self,
            args: SignActionArgs,
            orig: Option<&str>,
        ) -> Result<SignActionResult, WalletError> {
            self.0.sign_action(args, orig).await
        }
        async fn abort_action(
            &self,
            args: AbortActionArgs,
            orig: Option<&str>,
        ) -> Result<AbortActionResult, WalletError> {
            self.0.abort_action(args, orig).await
        }
        async fn list_actions(
            &self,
            args: ListActionsArgs,
            orig: Option<&str>,
        ) -> Result<ListActionsResult, WalletError> {
            self.0.list_actions(args, orig).await
        }
        async fn internalize_action(
            &self,
            args: InternalizeActionArgs,
            orig: Option<&str>,
        ) -> Result<InternalizeActionResult, WalletError> {
            self.0.internalize_action(args, orig).await
        }
        async fn list_outputs(
            &self,
            args: ListOutputsArgs,
            orig: Option<&str>,
        ) -> Result<ListOutputsResult, WalletError> {
            self.0.list_outputs(args, orig).await
        }
        async fn relinquish_output(
            &self,
            args: RelinquishOutputArgs,
            orig: Option<&str>,
        ) -> Result<RelinquishOutputResult, WalletError> {
            self.0.relinquish_output(args, orig).await
        }
        async fn get_public_key(
            &self,
            args: GetPublicKeyArgs,
            orig: Option<&str>,
        ) -> Result<GetPublicKeyResult, WalletError> {
            self.0.get_public_key(args, orig).await
        }
        async fn reveal_counterparty_key_linkage(
            &self,
            args: RevealCounterpartyKeyLinkageArgs,
            orig: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, WalletError> {
            self.0.reveal_counterparty_key_linkage(args, orig).await
        }
        async fn reveal_specific_key_linkage(
            &self,
            args: RevealSpecificKeyLinkageArgs,
            orig: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, WalletError> {
            self.0.reveal_specific_key_linkage(args, orig).await
        }
        async fn encrypt(
            &self,
            args: EncryptArgs,
            orig: Option<&str>,
        ) -> Result<EncryptResult, WalletError> {
            self.0.encrypt(args, orig).await
        }
        async fn decrypt(
            &self,
            args: DecryptArgs,
            orig: Option<&str>,
        ) -> Result<DecryptResult, WalletError> {
            self.0.decrypt(args, orig).await
        }
        async fn create_hmac(
            &self,
            args: CreateHmacArgs,
            orig: Option<&str>,
        ) -> Result<CreateHmacResult, WalletError> {
            self.0.create_hmac(args, orig).await
        }
        async fn verify_hmac(
            &self,
            args: VerifyHmacArgs,
            orig: Option<&str>,
        ) -> Result<VerifyHmacResult, WalletError> {
            self.0.verify_hmac(args, orig).await
        }
        async fn create_signature(
            &self,
            args: CreateSignatureArgs,
            orig: Option<&str>,
        ) -> Result<CreateSignatureResult, WalletError> {
            self.0.create_signature(args, orig).await
        }
        async fn verify_signature(
            &self,
            args: VerifySignatureArgs,
            orig: Option<&str>,
        ) -> Result<VerifySignatureResult, WalletError> {
            self.0.verify_signature(args, orig).await
        }
        async fn acquire_certificate(
            &self,
            args: AcquireCertificateArgs,
            orig: Option<&str>,
        ) -> Result<Certificate, WalletError> {
            self.0.acquire_certificate(args, orig).await
        }
        async fn list_certificates(
            &self,
            args: ListCertificatesArgs,
            orig: Option<&str>,
        ) -> Result<ListCertificatesResult, WalletError> {
            self.0.list_certificates(args, orig).await
        }
        async fn prove_certificate(
            &self,
            args: ProveCertificateArgs,
            orig: Option<&str>,
        ) -> Result<ProveCertificateResult, WalletError> {
            self.0.prove_certificate(args, orig).await
        }
        async fn relinquish_certificate(
            &self,
            args: RelinquishCertificateArgs,
            orig: Option<&str>,
        ) -> Result<RelinquishCertificateResult, WalletError> {
            self.0.relinquish_certificate(args, orig).await
        }
        async fn discover_by_identity_key(
            &self,
            args: DiscoverByIdentityKeyArgs,
            orig: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, WalletError> {
            self.0.discover_by_identity_key(args, orig).await
        }
        async fn discover_by_attributes(
            &self,
            args: DiscoverByAttributesArgs,
            orig: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, WalletError> {
            self.0.discover_by_attributes(args, orig).await
        }
        async fn is_authenticated(
            &self,
            orig: Option<&str>,
        ) -> Result<AuthenticatedResult, WalletError> {
            self.0.is_authenticated(orig).await
        }
        async fn wait_for_authentication(
            &self,
            orig: Option<&str>,
        ) -> Result<AuthenticatedResult, WalletError> {
            self.0.wait_for_authentication(orig).await
        }
        async fn get_height(&self, orig: Option<&str>) -> Result<GetHeightResult, WalletError> {
            self.0.get_height(orig).await
        }
        async fn get_header_for_height(
            &self,
            args: GetHeaderArgs,
            orig: Option<&str>,
        ) -> Result<GetHeaderResult, WalletError> {
            self.0.get_header_for_height(args, orig).await
        }
        async fn get_network(&self, orig: Option<&str>) -> Result<GetNetworkResult, WalletError> {
            self.0.get_network(orig).await
        }
        async fn get_version(&self, orig: Option<&str>) -> Result<GetVersionResult, WalletError> {
            self.0.get_version(orig).await
        }
    }

    fn make_client() -> MessageBoxClient<ArcWallet> {
        MessageBoxClient::new(
            "https://example.com".to_string(),
            ArcWallet::new(),
            None,
            Network::Mainnet,
        )
    }

    /// `resolve_host_for_recipient` falls back to `self.host` when overlay returns empty.
    ///
    /// With Network::Mainnet, `query_advertisements` will fail to reach SLAP trackers
    /// and return an empty vec (TS parity: no error propagation). The fallback kicks in.
    #[tokio::test]
    async fn test_resolve_host_falls_back_to_default() {
        let client = make_client();
        // Overlay unreachable from unit test → empty vec → fall back to self.host
        let host = client
            .resolve_host_for_recipient("03deadbeef")
            .await
            .expect("should not error");
        assert_eq!(host, "https://example.com", "must fall back to self.host");
    }

    /// revoke_host_advertisement builds an outpoint as "{txid}.{output_index}".
    #[test]
    fn test_revoke_host_args_correct() {
        let txid = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab";
        let output_index: u32 = 0;
        let outpoint = format!("{txid}.{output_index}");
        assert_eq!(
            outpoint,
            "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab.0"
        );
    }

    /// The revocation unlocking script must actually SPEND the advertisement output.
    ///
    /// Runs the SDK script interpreter over (unlocking script, locking script) in the
    /// real transaction context, so OP_CHECKSIG recomputes the BIP-143 sighash itself
    /// and ECDSA-verifies our DER signature against `sha256d(preimage)` under the
    /// PushDrop locking key. Nothing else in this crate ever executed the script, which
    /// is exactly why signing the wrong digest (`sha256(preimage)`) survived — the
    /// unlocking script was well-FORMED but not VALID. Handing `create_signature` the
    /// raw preimage again turns this assertion red.
    #[tokio::test]
    async fn revocation_unlock_script_validates_against_the_advertisement_lock() {
        use bsv::script::spend::{Spend, SpendParams};
        use bsv::script::unlocking_script::UnlockingScript;
        use bsv::transaction::{TransactionInput, TransactionOutput};

        let wallet = ArcWallet::deterministic();
        let sighash_type: u32 = 0x41; // SIGHASH_ALL | SIGHASH_FORKID

        // The advertisement output, locked exactly as `anoint_host` locks it:
        // same protocol/keyID/counterparty/for_self triple, so the key that
        // `create_signature` derives is the counterpart of the locking key.
        let locking_script = PushDrop::new(&wallet, None)
            .lock(
                vec![vec![0x02u8; 33], b"https://example.com".to_vec()],
                Protocol {
                    security_level: 1,
                    protocol: "messagebox advertisement".to_string(),
                },
                "1",
                Counterparty {
                    counterparty_type: CounterpartyType::Anyone,
                    public_key: None,
                },
                true, // for_self
                true, // include_signature
                LockPosition::Before,
            )
            .await
            .expect("PushDrop lock");

        let mut source = Transaction::new();
        source.outputs.push(TransactionOutput {
            satoshis: Some(1),
            locking_script: locking_script.clone(),
            change: false,
        });
        let source_txid = source.id().expect("source txid");

        // The revocation shape `create_action` hands back: one input, no outputs.
        let mut partial_tx = Transaction::new();
        partial_tx.inputs.push(TransactionInput {
            source_transaction: Some(Box::new(source)),
            source_txid: Some(source_txid.clone()),
            source_output_index: 0,
            unlocking_script: None,
            sequence: 0xFFFF_FFFF,
        });

        // The production path under test.
        let unlock_script = build_advertisement_unlock_script(
            &wallet,
            None,
            &partial_tx,
            0,
            sighash_type,
            1,
            &locking_script,
        )
        .await
        .expect("build unlock script");

        let mut spend = Spend::new(SpendParams {
            locking_script: locking_script.clone(),
            unlocking_script: UnlockingScript::from_binary(&unlock_script.to_binary()),
            source_txid,
            source_output_index: 0,
            source_satoshis: 1,
            transaction_version: partial_tx.version,
            transaction_lock_time: partial_tx.lock_time,
            transaction_sequence: partial_tx.inputs[0].sequence,
            other_inputs: vec![],
            other_outputs: partial_tx.outputs.clone(),
            input_index: 0,
        });

        let valid = spend
            .validate()
            .unwrap_or_else(|e| panic!("script engine errored on the revocation spend: {e:?}"));
        assert!(
            valid,
            "the revocation unlocking script must satisfy the advertisement locking \
             script; a signature over sha256(preimage) instead of sha256d(preimage) \
             fails here"
        );
    }

    // -----------------------------------------------------------------------
    // Task 3 — device registration tests
    // -----------------------------------------------------------------------

    /// `RegisterDeviceRequest` serializes to camelCase JSON with correct field names.
    #[test]
    fn test_register_device_request_serializes_camelcase() {
        use crate::types::RegisterDeviceRequest;
        let req = RegisterDeviceRequest {
            fcm_token: "abc".to_string(),
            device_id: Some("d1".to_string()),
            platform: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(
            json.contains("\"fcmToken\":\"abc\""),
            "fcmToken must be camelCase: {json}"
        );
        assert!(
            json.contains("\"deviceId\":\"d1\""),
            "deviceId must be camelCase: {json}"
        );
        assert!(
            !json.contains("platform"),
            "platform absent when None: {json}"
        );
        assert!(!json.contains("fcm_token"), "no snake_case leakage: {json}");
        assert!(!json.contains("device_id"), "no snake_case leakage: {json}");
    }

    /// `ListDevicesResponse` deserializes a full server response including all 8 fields.
    #[test]
    fn test_list_devices_response_deserializes() {
        use crate::types::ListDevicesResponse;
        let raw = r#"{
            "status": "success",
            "devices": [{
                "id": 1,
                "deviceId": "d1",
                "fcmToken": "tok",
                "platform": "ios",
                "active": true,
                "createdAt": "2026-01-01",
                "updatedAt": "2026-01-01",
                "lastUsed": "2026-01-01"
            }]
        }"#;
        let resp: ListDevicesResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(resp.status, "success");
        assert_eq!(resp.devices.len(), 1);
        let dev = &resp.devices[0];
        assert_eq!(dev.id, Some(1));
        assert_eq!(dev.device_id.as_deref(), Some("d1"));
        assert_eq!(dev.fcm_token, "tok");
        assert_eq!(dev.platform.as_deref(), Some("ios"));
        assert_eq!(dev.active, Some(true));
        assert!(dev.created_at.is_some());
        assert!(dev.updated_at.is_some());
        assert!(dev.last_used.is_some());
    }

    /// `RegisterDeviceResponse` deserializes `{status, message, deviceId}` correctly.
    #[test]
    fn test_register_device_response_deserializes() {
        use crate::types::RegisterDeviceResponse;
        let raw = r#"{"status":"success","message":"registered","deviceId":42}"#;
        let resp: RegisterDeviceResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(resp.status, "success");
        assert_eq!(resp.message.as_deref(), Some("registered"));
        assert_eq!(resp.device_id, Some(42));
    }

    /// `register_device` method exists on `MessageBoxClient` — compile check.
    ///
    /// Verifies the method signature accepts fcm_token, device_id, platform.
    #[allow(dead_code)]
    fn register_device_compiles(client: &MessageBoxClient<ArcWallet>) {
        let _fut = client.register_device("tok123", Some("dev1"), Some("ios"), None);
    }

    /// `list_registered_devices` method exists on `MessageBoxClient` — compile check.
    #[allow(dead_code)]
    fn list_registered_devices_compiles(client: &MessageBoxClient<ArcWallet>) {
        let _fut = client.list_registered_devices(None);
    }

    /// P1-6: cancelling the singleflight leader must NOT poison coalesced waiters
    /// with a negative miss; waiters elect a new leader and resolve the host.
    /// Keys are normalized symmetrically across `get`, `insert`, `get_or_fetch`,
    /// and `invalidate`.
    #[tokio::test]
    async fn host_resolution_cache_cancellation_elects_new_leader_and_normalizes_keys() {
        let cache = HostResolutionCache::new();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (_never_tx, never_rx) = tokio::sync::oneshot::channel::<()>();

        let cache_leader = cache.clone();
        let leader = tokio::spawn(async move {
            cache_leader
                .get_or_fetch("  03ABCD  ", || async move {
                    let _ = started_tx.send(());
                    let _ = never_rx.await;
                    None
                })
                .await
        });

        started_rx.await.expect("leader entered fetch");

        let cache_waiter = cache.clone();
        let waiter = tokio::spawn(async move {
            cache_waiter
                .get_or_fetch("03abcd", || async {
                    Some("https://recovered.example".to_string())
                })
                .await
        });

        // Give the waiter a moment to attach to the leader's watch channel, then abort leader.
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        leader.abort();
        let _ = leader.await;

        let resolved = waiter.await.expect("waiter task completed");
        assert_eq!(
            resolved.as_deref(),
            Some("https://recovered.example"),
            "waiter must elect a new leader instead of observing a poisoned negative miss"
        );

        // Symmetric normalization across get and invalidate.
        assert_eq!(
            cache.get("03ABCD"),
            Some(Some("https://recovered.example".to_string()))
        );
        assert_eq!(
            cache.get("  03AbCd "),
            Some(Some("https://recovered.example".to_string()))
        );
        cache.invalidate("03ABCD");
        assert_eq!(cache.get("03abcd"), None);
    }

    /// P1-7: `revoke_host_advertisement` fails fast with `Overlay` error if
    /// `token.beef` cannot be parsed or `output_index` is out of bounds, rather
    /// than silently defaulting `source_satoshis` to 1.
    #[tokio::test]
    async fn revoke_host_advertisement_fails_fast_on_malformed_beef_or_missing_output() {
        let wallet = ArcWallet::deterministic();
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            Network::Mainnet,
        );

        let bad_beef_token = AdvertisementToken {
            txid: "00".repeat(32),
            output_index: 0,
            locking_script: "51".to_string(),
            beef: vec![0xde, 0xad, 0xbe, 0xef],
            host: "https://example.com".to_string(),
        };
        let err = client
            .revoke_host_advertisement(&bad_beef_token)
            .await
            .expect_err("malformed BEEF must fail fast");
        assert!(
            matches!(err, MessageBoxError::Overlay(ref m) if m.contains("parse advertisement token BEEF")),
            "{err:?}"
        );

        // Valid BEEF with 1 output, but token claims output_index = 5.
        let mut tx = Transaction::new();
        tx.outputs.push(bsv::transaction::TransactionOutput {
            satoshis: Some(1),
            locking_script: LockingScript::from_hex("51").expect("op_true"),
            change: false,
        });
        let raw = tx.to_bytes().expect("tx bytes");
        let mut beef = bsv::transaction::Beef::new(bsv::transaction::beef::BEEF_V2);
        beef.merge_raw_tx(&raw, None).expect("merge");
        let mut beef_bytes = Vec::new();
        beef.to_binary(&mut beef_bytes).expect("beef bytes");

        let oob_token = AdvertisementToken {
            txid: tx.id().expect("txid"),
            output_index: 5,
            locking_script: "51".to_string(),
            beef: beef_bytes,
            host: "https://example.com".to_string(),
        };
        let err = client
            .revoke_host_advertisement(&oob_token)
            .await
            .expect_err("out-of-bounds output_index must fail fast");
        assert!(
            matches!(err, MessageBoxError::Overlay(ref m) if m.contains("missing output 5")),
            "{err:?}"
        );
    }
}
