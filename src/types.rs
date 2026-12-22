use std::collections::HashMap;

use bsv::remittance::types::PeerMessage;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Phase 6 — parity types: sendList, multi-quote, payment metadata
// ---------------------------------------------------------------------------

/// Parameters for sending a message to multiple recipients in one call.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SendListParams {
    pub recipients: Vec<String>,
    pub message_box: String,
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_encryption: Option<bool>,
}

/// A single successfully-delivered recipient entry in a sendList result.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SentRecipient {
    pub recipient: String,
    pub message_id: String,
}

/// A failed recipient entry in a sendList result.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FailedRecipient {
    pub recipient: String,
    pub error: String,
}

/// Aggregate fee totals returned in a sendList or multi-quote response.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SendListTotals {
    pub delivery_fees: i64,
    pub recipient_fees: i64,
    pub total_for_payable_recipients: i64,
}

/// Result of a sendList operation.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SendListResult {
    pub status: String,
    pub description: String,
    pub sent: Vec<SentRecipient>,
    pub blocked: Vec<String>,
    pub failed: Vec<FailedRecipient>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totals: Option<SendListTotals>,
}

/// Quote for a single recipient in a multi-recipient quote request.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RecipientQuote {
    pub recipient: String,
    pub message_box: String,
    pub delivery_fee: i64,
    pub recipient_fee: i64,
    pub status: String,
}

/// Aggregated delivery quotes for multiple recipients.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MessageBoxMultiQuote {
    pub quotes_by_recipient: Vec<RecipientQuote>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totals: Option<SendListTotals>,
    pub blocked_recipients: Vec<String>,
    pub delivery_agent_identity_key_by_host: HashMap<String, String>,
}

/// Remittance output describing how a payment was routed to a recipient.
///
/// Carries the derivation keys needed to prove the counterparty can redeem.
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRemittanceInfo {
    pub derivation_prefix: String,
    pub derivation_suffix: String,
    pub sender_identity_key: String,
}

impl std::fmt::Debug for PaymentRemittanceInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentRemittanceInfo")
            .field("derivation_prefix", &"[REDACTED]")
            .field("derivation_suffix", &"[REDACTED]")
            .field("sender_identity_key", &self.sender_identity_key)
            .finish()
    }
}

/// Basket insertion remittance — used when the output targets a basket.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct InsertionRemittanceInfo {
    pub basket: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_instructions: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
}

/// A single output within a Payment struct.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PaymentOutput {
    pub output_index: u32,
    pub protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_remittance: Option<PaymentRemittanceInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub insertion_remittance: Option<InsertionRemittanceInfo>,
}

/// A payment token for attaching BSV remittance to a sendList call.
///
/// Distinct from `PaymentToken` (PeerPay p2p) — this type represents an
/// on-chain payment submitted alongside a multi-recipient send.
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Payment {
    pub tx: Vec<u8>,
    pub outputs: Vec<PaymentOutput>,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seek_permission: Option<bool>,
}

impl std::fmt::Debug for Payment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Payment")
            .field("tx", &format_args!("<{} bytes>", self.tx.len()))
            .field("outputs", &self.outputs)
            .field("description", &self.description)
            .field("labels", &self.labels)
            .field("seek_permission", &self.seek_permission)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Phase 5 — overlay advertisement and device registration types
// ---------------------------------------------------------------------------

/// An advertisement token recovered from an overlay lookup.
///
/// Represents a single UTXO that encodes a MessageBox host advertisement via
/// PushDrop: `fields[0]` = identity key bytes, `fields[1]` = host URL bytes.
#[derive(Clone)]
pub struct AdvertisementToken {
    /// The host URL encoded in the advertisement.
    pub host: String,
    /// Transaction ID of the advertising UTXO.
    pub txid: String,
    /// Output index within the advertising transaction.
    pub output_index: u32,
    /// Hex-encoded locking script of the advertising output.
    pub locking_script: String,
    /// Raw BEEF bytes for the advertising transaction (needed for revocation).
    pub beef: Vec<u8>,
}

impl std::fmt::Debug for AdvertisementToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdvertisementToken")
            .field("host", &self.host)
            .field("txid", &self.txid)
            .field("output_index", &self.output_index)
            .field("locking_script", &self.locking_script)
            .field("beef", &format_args!("<{} bytes>", self.beef.len()))
            .finish()
    }
}

/// Request body for registering an FCM device token.
///
/// Serializes to camelCase JSON for POST to `{host}/registerDevice`.
/// Optional fields are omitted when None per TS wire format.
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct RegisterDeviceRequest {
    pub fcm_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
}

impl std::fmt::Debug for RegisterDeviceRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterDeviceRequest")
            .field("fcm_token", &"[REDACTED]")
            .field("device_id", &self.device_id)
            .field("platform", &self.platform)
            .finish()
    }
}

/// A registered device record as returned by the server's `/devices` endpoint.
///
/// All fields are `Option` because the server may omit any of them.
/// Includes ALL known server fields to prevent deserialization failures
/// against go-messagebox-server.
#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredDevice {
    pub id: Option<i64>,
    pub device_id: Option<String>,
    pub platform: Option<String>,
    pub fcm_token: String,
    pub active: Option<bool>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub last_used: Option<String>,
}

impl std::fmt::Debug for RegisteredDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredDevice")
            .field("id", &self.id)
            .field("device_id", &self.device_id)
            .field("platform", &self.platform)
            .field("fcm_token", &"[REDACTED]")
            .field("active", &self.active)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("last_used", &self.last_used)
            .finish()
    }
}

/// Response from the `/registerDevice` endpoint.
///
/// TS returns `{ status, message, deviceId }`.
#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RegisterDeviceResponse {
    pub status: String,
    pub message: Option<String>,
    pub device_id: Option<i64>,
}

/// Response from the `/devices` (list registered devices) endpoint.
#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ListDevicesResponse {
    pub status: String,
    pub devices: Vec<RegisteredDevice>,
}

// ---------------------------------------------------------------------------
// Phase 2 — permission / quote types
// ---------------------------------------------------------------------------

/// Parameters for setting a permission rule on a message box.
///
/// Serializes to camelCase for POST body to `/permissions/set`.
/// `sender` is omitted when `None` — the server treats absence as "any sender".
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SetPermissionParams {
    pub message_box: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    /// -1 = block, 0 = always allow, >0 = satoshi fee required
    pub recipient_fee: i64,
}

/// A permission record as returned by `/permissions/get` (camelCase) or
/// `/permissions/list` (snake_case).
///
/// Uses per-field `#[serde(alias)]` instead of `rename_all` so the same
/// struct deserializes from BOTH server endpoint formats.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MessageBoxPermission {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    #[serde(alias = "messageBox")]
    pub message_box: String,
    #[serde(alias = "recipientFee")]
    pub recipient_fee: i64,
    #[serde(default, alias = "createdAt")]
    pub created_at: String,
    #[serde(default, alias = "updatedAt")]
    pub updated_at: String,
}

impl MessageBoxPermission {
    /// Compute the permission status from the `recipient_fee` value.
    ///
    /// Mirrors the TypeScript SDK's `getStatusFromFee()`:
    /// -1 → "blocked", 0 → "always_allow", >0 → "payment_required"
    #[must_use]
    pub fn status(&self) -> &str {
        match self.recipient_fee {
            f if f < 0 => "blocked",
            0 => "always_allow",
            _ => "payment_required",
        }
    }
}

/// Quote for delivering a message to a recipient.
///
/// NOT deserialized directly from JSON — constructed manually after parsing
/// the wrapped `{"quote": {"recipientFee": N, "deliveryFee": N}}` response
/// body and extracting the `x-bsv-auth-identity-key` response header.
#[derive(Clone, Debug)]
pub struct MessageBoxQuote {
    pub delivery_fee: i64,
    pub recipient_fee: i64,
    /// Populated from the `x-bsv-auth-identity-key` response header, not the body.
    pub delivery_agent_identity_key: String,
}

/// Parameters for sending a message to a recipient's inbox.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageParams {
    pub recipient: String,
    pub message_box: String,
    pub body: String,
    pub message_id: String,
}

/// Legacy payment structure kept only for source compatibility.
#[allow(deprecated)]
#[deprecated(
    note = "Use Payment and PaymentOutput instead (canonical BRC-29 / TS MessageBox wire format)"
)]
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MessagePayment {
    /// Raw transaction bytes.
    pub tx: Vec<u8>,
    /// Outputs from the payment transaction.
    pub outputs: Vec<MessagePaymentOutput>,
}

/// Legacy output entry in a `MessagePayment`, kept only for source compatibility.
#[deprecated(
    note = "Use PaymentOutput and PaymentRemittanceInfo instead (canonical BRC-29 / TS MessageBox wire format)"
)]
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MessagePaymentOutput {
    pub output_index: u32,
    pub derivation_prefix: Vec<u8>,
    pub derivation_suffix: Vec<u8>,
    pub sender_identity_key: String,
}

/// Wire format wrapper — serializes as `{"message": <params>, "payment": <Payment>}` for `/sendMessage`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SendMessageRequest {
    pub message: SendMessageParams,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment: Option<Payment>,
}

/// Body payload for a batched multi-recipient `/sendMessage` request:
/// either a single shared string (when `skipEncryption` is true) or a
/// per-recipient map of encrypted bodies (`{ "<pubkey>": "<ciphertext>" }`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(untagged)]
pub enum SendBatchBody {
    Shared(String),
    PerRecipient(HashMap<String, String>),
}

/// Parameters for a batched multi-recipient `/sendMessage` request.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SendBatchMessageParams {
    pub recipients: Vec<String>,
    pub message_box: String,
    pub message_id: Vec<String>,
    pub body: SendBatchBody,
}

/// Wire format wrapper for batched multi-recipient `/sendMessage`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SendBatchMessageRequest {
    pub message: SendBatchMessageParams,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment: Option<Payment>,
}

/// Options for [`crate::MessageBoxClient::send_message_with_options`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendMessageOptions {
    pub skip_encryption: bool,
    pub check_permissions: bool,
    pub message_id: Option<String>,
    /// Caller-enforced satoshi ceiling for an automatically created permission payment.
    pub maximum_payment: Option<u64>,
}

/// Parameters for listing messages from a specific inbox.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ListMessagesParams {
    pub message_box: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
}

/// Default maximum number of `/listMessages` pages fetched when `max_pages` is omitted.
///
/// Prevents compromised or misbehaving relays from trapping the client in an
/// infinite `hasMore: true` pagination loop.
pub const DEFAULT_LIST_MAX_PAGES: usize = 100;

/// Default total item limit for incoming payment and payment-request inbox scans.
pub const INCOMING_PAYMENT_LIST_LIMIT: u64 = 1000;

/// Default per-page size for incoming payment and payment-request inbox scans.
pub const INCOMING_PAYMENT_PAGE_SIZE: u64 = 100;

/// Default page ceiling for incoming payment and payment-request inbox scans.
pub const INCOMING_PAYMENT_MAX_PAGES: usize = 10;

/// Pagination and lookup options for `list_messages*_with_options`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListMessagesOptions {
    /// Starting message offset.
    pub offset: Option<u64>,
    /// Compatibility alias for `offset`; both values must match when supplied together.
    pub skip: Option<u64>,
    /// Maximum total messages accumulated across pages (`None` accumulates up to `max_pages`).
    pub limit: Option<u64>,
    /// Per-request server page size (`None` lets the server choose its configured default).
    pub page_size: Option<u64>,
    /// Page-count ceiling (defaults to [`DEFAULT_LIST_MAX_PAGES`] to prevent infinite relay loops).
    pub max_pages: Option<usize>,
    /// Optional exact message identifier for an indexed single-message lookup.
    pub message_id: Option<String>,
}

impl Default for ListMessagesOptions {
    fn default() -> Self {
        Self {
            offset: None,
            skip: None,
            limit: None,
            page_size: None,
            max_pages: Some(DEFAULT_LIST_MAX_PAGES),
            message_id: None,
        }
    }
}

impl ListMessagesOptions {
    /// Bounded pagination defaults for PeerPay and payment-request inbox scans.
    #[must_use]
    pub fn for_incoming_payments() -> Self {
        Self {
            offset: None,
            skip: None,
            limit: Some(INCOMING_PAYMENT_LIST_LIMIT),
            page_size: Some(INCOMING_PAYMENT_PAGE_SIZE),
            max_pages: Some(INCOMING_PAYMENT_MAX_PAGES),
            message_id: None,
        }
    }
}

/// Parameters for acknowledging (marking as read) a set of messages.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AcknowledgeMessageParams {
    pub message_ids: Vec<String>,
}

/// A message as returned by the server's list endpoint.
///
/// Uses explicit `serde(rename)` on camelCase fields because the server mixes
/// naming conventions: `messageId`, `sender` are camelCase but `created_at` /
/// `updated_at` are snake_case. Do NOT use `deny_unknown_fields` — the server
/// may add new fields at any time.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ServerPeerMessage {
    #[serde(rename = "messageId")]
    pub message_id: String,
    pub body: String,
    pub sender: String,
    #[serde(default, alias = "createdAt")]
    pub created_at: String,
    #[serde(default, alias = "updatedAt")]
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acknowledged: Option<bool>,
    /// `true` iff `body` was produced by a genuine authenticated (AEAD) decrypt
    /// of an encrypted envelope against `sender`'s key — set by
    /// [`crate::client::MessageBoxClient::list_messages_lite`] via the typed
    /// decrypt path. ADDITIVE + `#[serde(default)]`: never sent on the wire by the
    /// server (it is `false` after deserialization), so this does not break wire
    /// compatibility or any existing consumer (e.g. peerpay). Consumers requiring
    /// sender provenance (the MPC transport) reject bodies with this `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub authenticated_decrypt: bool,
}

/// Payment handling result for a message returned by a detailed list operation.
///
/// Wallet error strings are deliberately not retained: they can contain backend
/// details that should not become part of a long-lived message receipt. Callers
/// can distinguish a wallet error from a validation failure and retry using the
/// byte-exact [`PaymentAwarePeerMessage::raw_payment_envelope`] (or lite
/// equivalent). An outer body above this crate's conservative 4 MiB nested-
/// envelope processing cap is the sole exception: it is reported as
/// `Unprocessable` with no retained raw copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListMessagePaymentOutcome {
    /// The stored body did not contain a non-null payment.
    NoPayment,
    /// Every payment output was accepted by the wallet in one atomic call.
    Internalized,
    /// A payment was present but acceptance was disabled (including lite lists).
    Skipped,
    /// The wallet returned successfully but reported `accepted: false`.
    Declined,
    /// The wallet call failed.
    Failed,
    /// The payment wire data was malformed, unsupported, or outside safe limits.
    Unprocessable,
}

impl ListMessagePaymentOutcome {
    /// Whether the legacy body may safely expose only the decrypted inner message.
    #[must_use]
    pub fn payment_is_safe(&self) -> bool {
        matches!(self, Self::NoPayment | Self::Internalized)
    }
}

/// Detailed result for [`crate::MessageBoxClient::list_messages_detailed`].
///
/// `message.body` is the normal decrypted (or fail-open plaintext) inner body.
/// Whenever `payment_outcome` is not `NoPayment` or `Internalized`,
/// `raw_payment_envelope` contains the exact server body so a caller can retain
/// and retry every payment field, including fields unknown to this crate. It is
/// `None` for an oversized outer body, which is replaced by a bounded marker to
/// avoid retaining attacker-controlled data above the 4 MiB processing cap.
/// Full, lite, and background-poll host responses are capped at 32 MiB before
/// outer JSON deserialization, although bsv-sdk `AuthFetch` has already buffered
/// the authenticated frame and copied its body into a `Vec<u8>` before this crate
/// can apply that cap.
#[derive(Clone, Debug)]
pub struct PaymentAwarePeerMessage {
    pub message: PeerMessage,
    pub payment_outcome: ListMessagePaymentOutcome,
    pub raw_payment_envelope: Option<String>,
}

impl PartialEq for PaymentAwarePeerMessage {
    fn eq(&self, other: &Self) -> bool {
        self.message.message_id == other.message.message_id
            && self.message.sender == other.message.sender
            && self.message.recipient == other.message.recipient
            && self.message.message_box == other.message.message_box
            && self.message.body == other.message.body
            && self.payment_outcome == other.payment_outcome
            && self.raw_payment_envelope == other.raw_payment_envelope
    }
}

impl Eq for PaymentAwarePeerMessage {}

/// Detailed result for [`crate::MessageBoxClient::list_messages_lite_detailed`].
///
/// Lite listing never internalizes payments, so a present payment is reported as
/// [`ListMessagePaymentOutcome::Skipped`] and its exact envelope is retained.
/// The response/body allocation boundaries are the same as
/// [`PaymentAwarePeerMessage`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentAwareServerPeerMessage {
    pub message: ServerPeerMessage,
    pub payment_outcome: ListMessagePaymentOutcome,
    pub raw_payment_envelope: Option<String>,
}

/// A live-delivered peer message paired with its authenticated-decrypt provenance.
///
/// Client-owned sibling of `bsv::remittance::types::PeerMessage` (which is an
/// upstream SDK type we cannot extend). Delivered by
/// [`crate::client::MessageBoxClient::listen_for_live_messages_typed`] so that
/// provenance-requiring consumers (the MPC transport) can fail-closed on bodies
/// that did not AEAD-decrypt against `sender`. The legacy
/// [`crate::client::MessageBoxClient::listen_for_live_messages`] continues to
/// deliver a bare `PeerMessage` (this flag dropped) for existing consumers.
#[derive(Clone, Debug)]
pub struct AuthenticatedPeerMessage {
    pub message_id: String,
    pub sender: String,
    pub recipient: String,
    pub message_box: String,
    pub body: String,
    /// `true` iff `body` came from a genuine authenticated (AEAD) decrypt of an
    /// encrypted envelope against `sender`'s key.
    pub authenticated_decrypt: bool,
}

/// Response from the `/listMessages` endpoint.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ListMessagesResponse {
    pub status: String,
    pub messages: Vec<ServerPeerMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_more: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
}

/// Response from the `/sendMessage` endpoint.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageResponse {
    pub status: String,
    /// The server-assigned message ID (may be absent on v2 responses using `results`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    /// Optional bounded informational message returned by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Per-recipient delivery results returned by MessageBox server v2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub results: Option<Vec<SentRecipient>>,
}

// ---------------------------------------------------------------------------
// Phase 4 — WebSocket live messaging wire types
// ---------------------------------------------------------------------------

/// Payload for the sendMessage WebSocket event.
///
/// Serialized as JSON and passed to socket.emit("sendMessage", ...).
/// Wire format: {"roomId": "recipient-inbox", "message": {"messageId": "...", ...}}
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct WsSendMessageData {
    pub room_id: String,
    pub message: WsSendMessagePayload,
}

/// The message object inside a sendMessage event.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct WsSendMessagePayload {
    pub message_id: String,
    pub recipient: String,
    pub body: String,
}

/// Live WebSocket connection state reported via `on_live_status`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum LiveConnectionState {
    Connecting,
    Live,
    Reconnecting,
    Closed,
}

/// Snapshot of the live WebSocket state and currently joined rooms.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LiveStatus {
    pub state: LiveConnectionState,
    pub rooms: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Forwarding options for the underlying `authsocket::AuthSocketClient`.
///
/// Mirrors TypeScript `MessageBoxSocketOptions`: `auto_connect: Some(false)`
/// and `retries: Some(_)` are explicitly rejected by [`Self::validate`] because
/// disabling auto-connect stalls `initialize_connection` and Socket.IO retries
/// conflict with AuthSocket's protocol-level acknowledgements.
///
/// Unlike Socket.IO's browser/Node client, `authsocket` exclusively uses native
/// WebSocket transport (there is no HTTP long-polling fallback), so no
/// transport-override option is required.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SocketOptions {
    /// Timeout waiting for initial BRC-103 WebSocket authentication.
    pub authentication_success_timeout: Option<std::time::Duration>,
    /// Rejects `Some(false)` to match TypeScript `MessageBoxForwardedManagerOptions`.
    pub auto_connect: Option<bool>,
    /// Rejects `Some(_)` to match TypeScript `MessageBoxForwardedManagerOptions`.
    pub retries: Option<u32>,
}

impl SocketOptions {
    /// Validate that forbidden options are not set.
    pub fn validate(&self) -> Result<(), crate::error::MessageBoxError> {
        if self.auto_connect == Some(false) {
            return Err(crate::error::MessageBoxError::Validation(
                "socket_options.auto_connect cannot be false: live socket authentication requires automatic connection".to_string(),
            ));
        }
        if self.retries.is_some() {
            return Err(crate::error::MessageBoxError::Validation(
                "socket_options.retries is not supported with AuthSocket protocol acknowledgements"
                    .to_string(),
            ));
        }
        if let Some(timeout) = self.authentication_success_timeout {
            if timeout.is_zero() {
                return Err(crate::error::MessageBoxError::Validation(
                    "socket_options.authentication_success_timeout must be greater than zero"
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Build `authsocket::AuthSocketClientOptions` after validating options.
    pub fn to_authsocket_options(
        &self,
    ) -> Result<authsocket::AuthSocketClientOptions, crate::error::MessageBoxError> {
        self.validate()?;
        let mut opts = authsocket::AuthSocketClientOptions::default();
        if let Some(timeout) = self.authentication_success_timeout {
            opts.set_authentication_success_timeout(timeout);
        }
        Ok(opts)
    }
}

// ---------------------------------------------------------------------------
// Phase 7 — Payment Request types (PeerPay Request System)
// ---------------------------------------------------------------------------

/// Message box names for the payment request system.
pub const PAYMENT_REQUESTS_MESSAGEBOX: &str = "payment_requests";
pub const PAYMENT_REQUEST_RESPONSES_MESSAGEBOX: &str = "payment_request_responses";

/// Default limits for filtering incoming payment requests.
pub const DEFAULT_PAYMENT_REQUEST_MIN_AMOUNT: u64 = 1000;
pub const DEFAULT_PAYMENT_REQUEST_MAX_AMOUNT: u64 = 10_000_000;

/// A payment request message sent to a recipient's `payment_requests` inbox.
///
/// Discriminated union: if `cancelled` is `Some(true)`, this is a cancellation
/// message and `amount`/`description`/`expires_at` will be absent.
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequestMessage {
    pub request_id: String,
    pub sender_identity_key: String,
    pub request_proof: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancelled: Option<bool>,
}

impl std::fmt::Debug for PaymentRequestMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentRequestMessage")
            .field("request_id", &self.request_id)
            .field("sender_identity_key", &self.sender_identity_key)
            .field("request_proof", &"[REDACTED]")
            .field("amount", &self.amount)
            .field("description", &self.description)
            .field("expires_at", &self.expires_at)
            .field("cancelled", &self.cancelled)
            .finish()
    }
}

/// Response to a payment request, sent to the requester's
/// `payment_request_responses` inbox.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequestResponse {
    /// Authenticated envelope message ID. Present on list/live receive results, absent on send bodies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    /// Authenticated envelope sender. Present on list/live receive results, absent on send bodies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    pub request_id: String,
    pub status: String, // "paid" | "declined"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_paid: Option<u64>,
}

/// A validated incoming payment request (after filtering and HMAC verification).
#[derive(Clone, Debug)]
pub struct IncomingPaymentRequest {
    pub message_id: String,
    pub sender: String,
    pub request_id: String,
    pub amount: u64,
    pub description: String,
    pub expires_at: u64,
}

/// Optional limits for filtering incoming payment requests.
#[derive(Clone, Debug)]
pub struct PaymentRequestLimits {
    pub min_amount: u64,
    pub max_amount: u64,
}

impl Default for PaymentRequestLimits {
    fn default() -> Self {
        Self {
            min_amount: DEFAULT_PAYMENT_REQUEST_MIN_AMOUNT,
            max_amount: DEFAULT_PAYMENT_REQUEST_MAX_AMOUNT,
        }
    }
}

/// Result returned from `request_payment`.
#[derive(Clone)]
pub struct PaymentRequestResult {
    pub request_id: String,
    pub request_proof: String,
}

impl std::fmt::Debug for PaymentRequestResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentRequestResult")
            .field("request_id", &self.request_id)
            .field("request_proof", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Phase 3 — PeerPay payment types
// ---------------------------------------------------------------------------

/// Maximum accepted raw byte size of a PeerPay payment token transaction
/// (64 MiB, matching TS `PeerPayClient.ts`).
///
/// Distinct from the 32 MiB cap enforced on embedded delivery / notification
/// payments (`MAX_PAYMENT_TX_BYTES` in `peer_pay.rs`, matching TS
/// `MessageBoxClient.ts` `MAX_PAYMENT_BEEF_BYTES`).
pub const MAX_PAYMENT_TRANSACTION_BYTES: usize = 64 * 1024 * 1024;
const MAX_PAYMENT_NOTE_CHARACTERS: usize = 500;
const MAX_PAYMENT_NOTE_BYTES: usize = 2000;
const MAX_PAYMENT_PAYMAIL_BYTES: usize = 254;
const MAX_PAYMAIL_ALIAS_BYTES: usize = 64;
const MAX_PAYMAIL_DOMAIN_BYTES: usize = 253;
const MAX_PAYMAIL_LABEL_BYTES: usize = 63;

fn has_control_characters(value: &str) -> bool {
    value
        .chars()
        .any(|c| matches!(c, '\u{0000}'..='\u{001f}' | '\u{007f}'..='\u{009f}'))
}

fn is_valid_paymail_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PAYMAIL_LABEL_BYTES {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// Validate a paymail address using the same grammar as `@bsv/message-box-client`.
#[must_use]
pub fn is_valid_paymail_address(value: &str) -> bool {
    if value.len() > MAX_PAYMENT_PAYMAIL_BYTES {
        return false;
    }
    let Some((alias, domain)) = value.split_once('@') else {
        return false;
    };
    if domain.contains('@') {
        return false;
    }
    if alias.is_empty() || alias.len() > MAX_PAYMAIL_ALIAS_BYTES {
        return false;
    }
    let alias_ok = alias
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'));
    if !alias_ok {
        return false;
    }
    if domain.is_empty() || domain.len() > MAX_PAYMAIL_DOMAIN_BYTES {
        return false;
    }
    domain.split('.').all(is_valid_paymail_label)
}

/// Validate an optional PeerPay note, dropping invalid values to `None` (never erroring).
#[must_use]
pub fn sanitize_optional_note(value: &str) -> Option<String> {
    if value.trim().is_empty()
        || value.chars().count() > MAX_PAYMENT_NOTE_CHARACTERS
        || value.len() > MAX_PAYMENT_NOTE_BYTES
        || has_control_characters(value)
    {
        return None;
    }
    Some(value.to_string())
}

/// Validate an optional PeerPay paymail, dropping invalid values to `None` (never erroring).
#[must_use]
pub fn sanitize_optional_paymail(value: &str) -> Option<String> {
    if is_valid_paymail_address(value) {
        Some(value.to_string())
    } else {
        None
    }
}

struct OptionalSanitizedStringVisitor {
    sanitizer: fn(&str) -> Option<String>,
}

impl<'de> serde::de::Visitor<'de> for OptionalSanitizedStringVisitor {
    type Value = Option<String>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an optional string or ignored JSON value")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok((self.sanitizer)(v))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok((self.sanitizer)(&v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        while map
            .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
            .is_some()
        {}
        Ok(None)
    }
}

fn deserialize_optional_note<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserializer.deserialize_any(OptionalSanitizedStringVisitor {
        sanitizer: sanitize_optional_note,
    })
}

fn deserialize_optional_paymail<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserializer.deserialize_any(OptionalSanitizedStringVisitor {
        sanitizer: sanitize_optional_paymail,
    })
}

/// Parse a canonical non-negative decimal integer string with no leading zeros
/// (except `"0"`), no signs, and no whitespace — zero heap allocation.
fn parse_canonical_dense_index(key: &str) -> Option<usize> {
    let bytes = key.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    key.parse::<usize>().ok()
}

/// Streaming byte wrapper that strictly accepts JSON unsigned integers in `0..=255`.
struct StrictJsonByte(u8);

impl<'de> Deserialize<'de> for StrictJsonByte {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ByteVisitor;

        impl serde::de::Visitor<'_> for ByteVisitor {
            type Value = StrictJsonByte;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an integer byte in 0..=255")
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                u8::try_from(v)
                    .map(StrictJsonByte)
                    .map_err(|_| E::custom("transaction byte value out of 0..=255 range"))
            }
        }

        deserializer.deserialize_u64(ByteVisitor)
    }
}

fn deserialize_peer_pay_transaction<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use base64::Engine;
    use serde::de::Error as DeError;

    struct PeerPayTxVisitor;

    impl<'de> serde::de::Visitor<'de> for PeerPayTxVisitor {
        type Value = Vec<u8>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str(
                "a byte array, canonical Base64 string, or dense byte-index object (<= 64 MiB)",
            )
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let hint = seq
                .size_hint()
                .unwrap_or(0)
                .min(MAX_PAYMENT_TRANSACTION_BYTES)
                .min(64 * 1024);
            let mut out = Vec::with_capacity(hint);
            while let Some(StrictJsonByte(b)) = seq.next_element()? {
                if out.len() >= MAX_PAYMENT_TRANSACTION_BYTES {
                    return Err(DeError::custom(
                        "payment transaction byte array must be non-empty and within 64 MiB",
                    ));
                }
                out.push(b);
            }
            if out.is_empty() {
                return Err(DeError::custom(
                    "payment transaction byte array must be non-empty and within 64 MiB",
                ));
            }
            Ok(out)
        }

        fn visit_str<E>(self, encoded: &str) -> Result<Self::Value, E>
        where
            E: DeError,
        {
            if encoded.is_empty() || !encoded.len().is_multiple_of(4) {
                return Err(DeError::custom(
                    "payment transaction Base64 string must be non-empty canonical padded Base64",
                ));
            }
            // Conservative upper bound before allocating decoded buffer.
            let max_encoded_len = MAX_PAYMENT_TRANSACTION_BYTES.div_ceil(3) * 4;
            if encoded.len() > max_encoded_len {
                return Err(DeError::custom(
                    "payment transaction Base64 string exceeds 64 MiB limit",
                ));
            }
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|e| DeError::custom(format!("invalid Base64 payment transaction: {e}")))?;
            if decoded.is_empty() || decoded.len() > MAX_PAYMENT_TRANSACTION_BYTES {
                return Err(DeError::custom(
                    "decoded payment transaction must be non-empty and within 64 MiB",
                ));
            }
            Ok(decoded)
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            const INVALID_KEYS: &str =
                "transaction object keys must form dense canonical 0..N indices";

            let hint = map
                .size_hint()
                .unwrap_or(0)
                .min(MAX_PAYMENT_TRANSACTION_BYTES)
                .min(64 * 1024);
            let mut out: Vec<u8> = Vec::with_capacity(hint);
            // Fast path: JSON objects emitted by JS Uint8Array serialization
            // arrive in ascending 0..N order, so we push straight into `out`
            // with 1 B/byte overhead instead of 16 B/byte. Only out-of-order
            // maps allocate the compact `(u32, u8)` fallback vector.
            let mut fallback: Option<Vec<(u32, u8)>> = None;
            let mut max_idx: usize = 0;

            while let Some((key, StrictJsonByte(byte))) =
                map.next_entry::<std::borrow::Cow<'de, str>, StrictJsonByte>()?
            {
                let seen_count = out.len() + fallback.as_ref().map_or(0, Vec::len);
                if seen_count >= MAX_PAYMENT_TRANSACTION_BYTES {
                    return Err(DeError::custom(
                        "payment transaction object must be non-empty and within 64 MiB",
                    ));
                }
                let idx = parse_canonical_dense_index(key.as_ref())
                    .ok_or_else(|| DeError::custom(INVALID_KEYS))?;
                if idx >= MAX_PAYMENT_TRANSACTION_BYTES {
                    return Err(DeError::custom(INVALID_KEYS));
                }
                if idx > max_idx {
                    max_idx = idx;
                }

                if let Some(ref mut entries) = fallback {
                    if idx < out.len() {
                        // Duplicate of an index already placed in the ordered prefix.
                        return Err(DeError::custom(INVALID_KEYS));
                    }
                    entries.push((idx as u32, byte));
                } else if idx == out.len() {
                    out.push(byte);
                } else if idx < out.len() {
                    // Duplicate of an index already placed in the ordered prefix.
                    return Err(DeError::custom(INVALID_KEYS));
                } else {
                    fallback = Some(vec![(idx as u32, byte)]);
                }
            }

            let Some(entries) = fallback else {
                if out.is_empty() {
                    return Err(DeError::custom(INVALID_KEYS));
                }
                return Ok(out);
            };

            let prefix_len = out.len();
            let len = prefix_len + entries.len();
            if len == 0 || max_idx.checked_add(1) != Some(len) {
                return Err(DeError::custom(INVALID_KEYS));
            }

            let suffix_len = len - prefix_len;
            out.resize(len, 0u8);
            let mut seen_bits = vec![0u64; suffix_len.div_ceil(64)];
            for (raw_idx, byte) in entries {
                let idx = raw_idx as usize;
                let rel = idx - prefix_len;
                let word = &mut seen_bits[rel / 64];
                let mask = 1u64 << (rel % 64);
                if (*word & mask) != 0 {
                    return Err(DeError::custom(INVALID_KEYS));
                }
                *word |= mask;
                out[idx] = byte;
            }
            Ok(out)
        }
    }

    deserializer.deserialize_any(PeerPayTxVisitor)
}

/// Custom instructions embedded in a PeerPay transaction output.
///
/// Serializes to camelCase JSON for the TS wire format.
/// `payee` is omitted when None (TS omits it when there's no explicit payee override).
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PaymentCustomInstructions {
    pub derivation_prefix: String,
    pub derivation_suffix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payee: Option<String>,
}

impl std::fmt::Debug for PaymentCustomInstructions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentCustomInstructions")
            .field("derivation_prefix", &"[REDACTED]")
            .field("derivation_suffix", &"[REDACTED]")
            .field("payee", &self.payee)
            .finish()
    }
}

/// A PeerPay payment token sent to a recipient's payment_inbox.
///
/// Serializes to camelCase JSON matching the TS PaymentToken wire format:
/// - `transaction` serializes as a number array (`Vec<u8>`) and deserializes
///   from a byte array, canonical padded Base64 string, or dense `0..N` byte object
/// - `outputIndex` is omitted at creation time (`None`); defaulted to 0 at accept time
/// - `note` and `paymail` are optional sender metadata; malformed values on
///   deserialization are silently dropped to `None` so payments are never lost
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PaymentToken {
    pub custom_instructions: PaymentCustomInstructions,
    /// Raw transaction bytes.
    #[serde(deserialize_with = "deserialize_peer_pay_transaction")]
    pub transaction: Vec<u8>,
    pub amount: u64,
    /// Only present after being set by the sender; defaults to 0 at accept time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_index: Option<u32>,
    /// Optional sender note (bounded to 500 Unicode scalar values / 2000 UTF-8 bytes, no control chars).
    #[serde(
        default,
        deserialize_with = "deserialize_optional_note",
        skip_serializing_if = "Option::is_none"
    )]
    pub note: Option<String>,
    /// Optional sender paymail address (`alias@domain`, <= 254 bytes).
    #[serde(
        default,
        deserialize_with = "deserialize_optional_paymail",
        skip_serializing_if = "Option::is_none"
    )]
    pub paymail: Option<String>,
}

impl std::fmt::Debug for PaymentToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentToken")
            .field("custom_instructions", &self.custom_instructions)
            .field(
                "transaction",
                &format_args!("<{} bytes>", self.transaction.len()),
            )
            .field("amount", &self.amount)
            .field("output_index", &self.output_index)
            .field("note", &self.note.as_ref().map(|_| "[REDACTED]"))
            .field("paymail", &self.paymail.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// A parsed incoming payment from the payment_inbox.
///
/// Holds the decoded token plus routing metadata needed for accept/reject.
/// NOT serialized — constructed internally from a ServerPeerMessage.
#[derive(Clone, Debug)]
pub struct IncomingPayment {
    pub token: PaymentToken,
    pub sender: String,
    pub message_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Phase 2 — permission type tests
    // -----------------------------------------------------------------------

    #[test]
    fn set_permission_params_serializes_camel_case() {
        let p = SetPermissionParams {
            message_box: "payment_inbox".to_string(),
            sender: None,
            recipient_fee: 100,
        };
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("\"messageBox\""), "messageBox field name");
        assert!(json.contains("\"recipientFee\""), "recipientFee field name");
        assert!(!json.contains("message_box"), "no snake_case leakage");
        assert!(!json.contains("recipient_fee"), "no snake_case leakage");
        assert!(!json.contains("sender"), "sender absent when None");
    }

    #[test]
    fn set_permission_params_includes_sender_when_some() {
        let p = SetPermissionParams {
            message_box: "inbox".to_string(),
            sender: Some("03abc".to_string()),
            recipient_fee: 0,
        };
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("\"sender\""), "sender present when Some");
        assert!(json.contains("\"03abc\""), "sender value correct");
    }

    #[test]
    fn message_box_permission_deserializes_camel_case() {
        let raw = r#"{
            "messageBox": "payment_inbox",
            "recipientFee": 50,
            "createdAt": "2024-01-01T00:00:00Z",
            "updatedAt": "2024-01-02T00:00:00Z"
        }"#;
        let perm: MessageBoxPermission = serde_json::from_str(raw).unwrap();
        assert_eq!(perm.message_box, "payment_inbox");
        assert_eq!(perm.recipient_fee, 50);
        assert_eq!(perm.created_at, "2024-01-01T00:00:00Z");
        assert_eq!(perm.updated_at, "2024-01-02T00:00:00Z");
    }

    #[test]
    fn message_box_permission_deserializes_snake_case() {
        // The /permissions/list endpoint returns snake_case field names.
        let raw = r#"{
            "message_box": "payment_inbox",
            "recipient_fee": 75,
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2024-01-02T00:00:00Z"
        }"#;
        let perm: MessageBoxPermission = serde_json::from_str(raw).unwrap();
        assert_eq!(perm.message_box, "payment_inbox");
        assert_eq!(perm.recipient_fee, 75);
        assert_eq!(perm.created_at, "2024-01-01T00:00:00Z");
        assert_eq!(perm.updated_at, "2024-01-02T00:00:00Z");
    }

    #[test]
    fn message_box_permission_status_computes_correctly() {
        let make = |fee: i64| MessageBoxPermission {
            sender: None,
            message_box: "inbox".to_string(),
            recipient_fee: fee,
            created_at: "2024-01-01".to_string(),
            updated_at: "2024-01-01".to_string(),
        };
        assert_eq!(make(-1).status(), "blocked");
        assert_eq!(make(0).status(), "always_allow");
        assert_eq!(make(100).status(), "payment_required");
        assert_eq!(make(1).status(), "payment_required");
    }

    #[test]
    fn message_box_quote_can_be_constructed() {
        // MessageBoxQuote is manually constructed — not deserialized from JSON.
        let quote = MessageBoxQuote {
            delivery_fee: 10,
            recipient_fee: 50,
            delivery_agent_identity_key: "03deadbeef".to_string(),
        };
        assert_eq!(quote.delivery_fee, 10);
        assert_eq!(quote.recipient_fee, 50);
        assert_eq!(quote.delivery_agent_identity_key, "03deadbeef");
    }

    // -----------------------------------------------------------------------
    // Phase 3 — payment type tests
    // -----------------------------------------------------------------------

    #[test]
    fn payment_custom_instructions_round_trip() {
        let ci = PaymentCustomInstructions {
            derivation_prefix: "pfx123".to_string(),
            derivation_suffix: "sfx456".to_string(),
            payee: Some("03abc".to_string()),
        };
        let json = serde_json::to_string(&ci).unwrap();
        let back: PaymentCustomInstructions = serde_json::from_str(&json).unwrap();
        assert_eq!(back.derivation_prefix, "pfx123");
        assert_eq!(back.derivation_suffix, "sfx456");
        assert_eq!(back.payee, Some("03abc".to_string()));
    }

    #[test]
    fn payment_token_serializes_camel_case() {
        let token = PaymentToken {
            custom_instructions: PaymentCustomInstructions {
                derivation_prefix: "pfx".to_string(),
                derivation_suffix: "sfx".to_string(),
                payee: Some("03recipient".to_string()),
            },
            transaction: vec![1, 2, 3],
            amount: 1000,
            output_index: Some(0),
            note: Some("thanks!".to_string()),
            paymail: Some("alice@example.com".to_string()),
        };
        let json = serde_json::to_string(&token).unwrap();
        // Verify camelCase field names
        assert!(
            json.contains("\"customInstructions\""),
            "customInstructions field name"
        );
        assert!(
            json.contains("\"derivationPrefix\""),
            "derivationPrefix field name"
        );
        assert!(
            json.contains("\"derivationSuffix\""),
            "derivationSuffix field name"
        );
        assert!(json.contains("\"payee\""), "payee present when Some");
        assert!(
            json.contains("\"outputIndex\""),
            "outputIndex present when Some"
        );
        assert!(json.contains("\"note\":\"thanks!\""), "note serialized");
        assert!(
            json.contains("\"paymail\":\"alice@example.com\""),
            "paymail serialized"
        );
        // No snake_case leakage
        assert!(
            !json.contains("custom_instructions"),
            "no snake_case leakage"
        );
        assert!(!json.contains("derivation_prefix"), "no snake_case leakage");
        assert!(!json.contains("output_index"), "no snake_case leakage");
    }

    #[test]
    fn payment_token_no_output_index_by_default() {
        let token = PaymentToken {
            custom_instructions: PaymentCustomInstructions {
                derivation_prefix: "pfx".to_string(),
                derivation_suffix: "sfx".to_string(),
                payee: None,
            },
            transaction: vec![0xab, 0xcd],
            amount: 500,
            output_index: None,
            note: None,
            paymail: None,
        };
        let json = serde_json::to_string(&token).unwrap();
        // outputIndex must be absent when None
        assert!(
            !json.contains("outputIndex"),
            "outputIndex absent when None"
        );
        // payee, note, paymail must be absent when None
        assert!(!json.contains("payee"), "payee absent when None");
        assert!(!json.contains("note"), "note absent when None");
        assert!(!json.contains("paymail"), "paymail absent when None");
    }

    #[test]
    fn incoming_payment_can_be_constructed() {
        let token = PaymentToken {
            custom_instructions: PaymentCustomInstructions {
                derivation_prefix: "p".to_string(),
                derivation_suffix: "s".to_string(),
                payee: None,
            },
            transaction: vec![0x01],
            amount: 2000,
            output_index: None,
            note: None,
            paymail: None,
        };
        let incoming = IncomingPayment {
            token: token.clone(),
            sender: "03sender".to_string(),
            message_id: "msg001".to_string(),
        };
        assert_eq!(incoming.sender, "03sender");
        assert_eq!(incoming.message_id, "msg001");
        assert_eq!(incoming.token.amount, 2000);
    }

    #[test]
    fn payment_token_deserializes_base64_and_dense_object_transactions() {
        // Canonical padded Base64 ("AQID" == [1, 2, 3])
        let b64_json = r#"{
            "customInstructions": { "derivationPrefix": "cG8=", "derivationSuffix": "c3U=" },
            "transaction": "AQID",
            "amount": 1000,
            "note": "lunch",
            "paymail": "bob@bsv.example"
        }"#;
        let tok: PaymentToken = serde_json::from_str(b64_json).unwrap();
        assert_eq!(tok.transaction, vec![1, 2, 3]);
        assert_eq!(tok.note.as_deref(), Some("lunch"));
        assert_eq!(tok.paymail.as_deref(), Some("bob@bsv.example"));

        // Dense numeric-key object (JSON-serialized Uint8Array)
        let obj_json = r#"{
            "customInstructions": { "derivationPrefix": "cG8=", "derivationSuffix": "c3U=" },
            "transaction": { "0": 10, "1": 20, "2": 30 },
            "amount": 500
        }"#;
        let tok2: PaymentToken = serde_json::from_str(obj_json).unwrap();
        assert_eq!(tok2.transaction, vec![10, 20, 30]);

        // Unpadded or whitespace Base64 rejected
        let unpadded = r#"{
            "customInstructions": { "derivationPrefix": "cG8=", "derivationSuffix": "c3U=" },
            "transaction": "AQI",
            "amount": 100
        }"#;
        assert!(serde_json::from_str::<PaymentToken>(unpadded).is_err());

        // Sparse object rejected
        let sparse = r#"{
            "customInstructions": { "derivationPrefix": "cG8=", "derivationSuffix": "c3U=" },
            "transaction": { "0": 1, "2": 3 },
            "amount": 100
        }"#;
        assert!(serde_json::from_str::<PaymentToken>(sparse).is_err());

        // Empty array rejected
        let empty = r#"{
            "customInstructions": { "derivationPrefix": "cG8=", "derivationSuffix": "c3U=" },
            "transaction": [],
            "amount": 100
        }"#;
        assert!(serde_json::from_str::<PaymentToken>(empty).is_err());
    }

    #[test]
    fn payment_token_drops_invalid_note_and_paymail_without_failing() {
        let json = r#"{
            "customInstructions": { "derivationPrefix": "cG8=", "derivationSuffix": "c3U=" },
            "transaction": [1, 2, 3],
            "amount": 1000,
            "note": "has\u0007control",
            "paymail": "not-a-paymail"
        }"#;
        let tok: PaymentToken = serde_json::from_str(json).unwrap();
        assert_eq!(tok.transaction, vec![1, 2, 3]);
        assert_eq!(tok.note, None);
        assert_eq!(tok.paymail, None);

        let non_string_meta = r#"{
            "customInstructions": { "derivationPrefix": "cG8=", "derivationSuffix": "c3U=" },
            "transaction": [1, 2, 3],
            "amount": 1000,
            "note": 12345,
            "paymail": ["a@b.com"]
        }"#;
        let tok2: PaymentToken = serde_json::from_str(non_string_meta).unwrap();
        assert_eq!(tok2.note, None);
        assert_eq!(tok2.paymail, None);
    }

    #[test]
    fn socket_options_validation_rejects_forbidden_fields() {
        assert!(SocketOptions::default().validate().is_ok());
        assert!(SocketOptions {
            authentication_success_timeout: Some(std::time::Duration::from_secs(5)),
            auto_connect: Some(true),
            retries: None,
        }
        .to_authsocket_options()
        .is_ok());

        assert!(SocketOptions {
            auto_connect: Some(false),
            ..Default::default()
        }
        .validate()
        .is_err());

        assert!(SocketOptions {
            retries: Some(3),
            ..Default::default()
        }
        .validate()
        .is_err());

        assert!(SocketOptions {
            authentication_success_timeout: Some(std::time::Duration::ZERO),
            ..Default::default()
        }
        .validate()
        .is_err());
    }

    // -----------------------------------------------------------------------
    // Phase 5 — overlay/device registration type tests
    // -----------------------------------------------------------------------

    #[test]
    fn register_device_request_camel_case() {
        let req = RegisterDeviceRequest {
            fcm_token: "tok123".to_string(),
            device_id: Some("dev-abc".to_string()),
            platform: Some("android".to_string()),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"fcmToken\""), "fcmToken field name");
        assert!(json.contains("\"deviceId\""), "deviceId field name");
        assert!(json.contains("\"platform\""), "platform field name");
        assert!(!json.contains("fcm_token"), "no snake_case leakage");
        assert!(!json.contains("device_id"), "no snake_case leakage");
    }

    #[test]
    fn register_device_request_omits_optional_fields_when_none() {
        let req = RegisterDeviceRequest {
            fcm_token: "tok456".to_string(),
            device_id: None,
            platform: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"fcmToken\""), "fcmToken present");
        assert!(!json.contains("deviceId"), "deviceId absent when None");
        assert!(!json.contains("platform"), "platform absent when None");
    }

    #[test]
    fn registered_device_deserializes_camel_case() {
        let raw = r#"{
            "id": 42,
            "deviceId": "dev-123",
            "platform": "ios",
            "fcmToken": "fcm-abc",
            "active": true,
            "createdAt": "2024-01-01T00:00:00Z",
            "updatedAt": "2024-01-02T00:00:00Z",
            "lastUsed": "2024-01-03T00:00:00Z"
        }"#;
        let dev: RegisteredDevice = serde_json::from_str(raw).unwrap();
        assert_eq!(dev.id, Some(42));
        assert_eq!(dev.device_id.as_deref(), Some("dev-123"));
        assert_eq!(dev.platform.as_deref(), Some("ios"));
        assert_eq!(dev.fcm_token, "fcm-abc");
        assert_eq!(dev.active, Some(true));
        assert_eq!(dev.created_at.as_deref(), Some("2024-01-01T00:00:00Z"));
        assert_eq!(dev.last_used.as_deref(), Some("2024-01-03T00:00:00Z"));
    }

    // -----------------------------------------------------------------------
    // Phase 1 — existing tests
    // -----------------------------------------------------------------------

    #[test]
    fn send_message_params_serializes_camel_case() {
        let p = SendMessageParams {
            recipient: "03abc".to_string(),
            message_box: "inbox".to_string(),
            body: "hello".to_string(),
            message_id: "deadbeef".to_string(),
        };
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("\"messageBox\""), "messageBox field name");
        assert!(json.contains("\"messageId\""), "messageId field name");
        assert!(!json.contains("message_box"), "no snake_case leakage");
        assert!(!json.contains("message_id"), "no snake_case leakage");
    }

    #[test]
    fn acknowledge_params_serializes_camel_case() {
        let p = AcknowledgeMessageParams {
            message_ids: vec!["id1".to_string(), "id2".to_string()],
        };
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("\"messageIds\""), "messageIds field name");
        assert!(!json.contains("message_ids"), "no snake_case leakage");
    }

    #[test]
    fn server_peer_message_tolerates_unknown_fields() {
        // The server may add fields not in our struct — must NOT reject them.
        let raw = r#"{
            "messageId": "abc123",
            "body": "hello",
            "sender": "03xyz",
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2024-01-01T00:00:00Z",
            "acknowledged": false,
            "unknownField": "should be ignored",
            "anotherExtra": 42
        }"#;
        let msg: ServerPeerMessage = serde_json::from_str(raw).unwrap();
        assert_eq!(msg.message_id, "abc123");
        assert_eq!(msg.body, "hello");
        assert_eq!(msg.acknowledged, Some(false));
    }

    #[test]
    fn sensitive_debug_impls_redact_secrets() {
        let req_res = PaymentRequestResult {
            request_id: "req-1".to_string(),
            request_proof: "deadbeef_secret_proof".to_string(),
        };
        let dbg = format!("{req_res:?}");
        assert!(!dbg.contains("deadbeef_secret_proof"));
        assert!(dbg.contains("[REDACTED]"));

        let req_msg = PaymentRequestMessage {
            request_id: "req-1".to_string(),
            sender_identity_key: "02abc".to_string(),
            request_proof: "secret_hmac_proof".to_string(),
            amount: Some(1000),
            description: Some("coffee".to_string()),
            expires_at: Some(999),
            cancelled: None,
        };
        assert!(!format!("{req_msg:?}").contains("secret_hmac_proof"));

        let dev_req = RegisterDeviceRequest {
            fcm_token: "super_secret_fcm_token".to_string(),
            device_id: Some("d1".to_string()),
            platform: Some("ios".to_string()),
        };
        assert!(!format!("{dev_req:?}").contains("super_secret_fcm_token"));

        let reg_dev = RegisteredDevice {
            id: Some(1),
            device_id: Some("d1".to_string()),
            platform: Some("ios".to_string()),
            fcm_token: "super_secret_fcm_token_2".to_string(),
            active: Some(true),
            created_at: None,
            updated_at: None,
            last_used: None,
        };
        assert!(!format!("{reg_dev:?}").contains("super_secret_fcm_token_2"));

        let ci = PaymentCustomInstructions {
            derivation_prefix: "secret_prefix_val".to_string(),
            derivation_suffix: "secret_suffix_val".to_string(),
            payee: Some("03payee".to_string()),
        };
        let ci_dbg = format!("{ci:?}");
        assert!(!ci_dbg.contains("secret_prefix_val"));
        assert!(!ci_dbg.contains("secret_suffix_val"));

        let rem = PaymentRemittanceInfo {
            derivation_prefix: "rem_secret_prefix".to_string(),
            derivation_suffix: "rem_secret_suffix".to_string(),
            sender_identity_key: "03sender".to_string(),
        };
        let rem_dbg = format!("{rem:?}");
        assert!(!rem_dbg.contains("rem_secret_prefix"));
        assert!(!rem_dbg.contains("rem_secret_suffix"));

        let tok = PaymentToken {
            custom_instructions: ci,
            transaction: vec![0xaa, 0xbb, 0xcc],
            amount: 500,
            output_index: Some(0),
            note: Some("private note".to_string()),
            paymail: Some("alice@example.com".to_string()),
        };
        let tok_dbg = format!("{tok:?}");
        assert!(!tok_dbg.contains("private note"));
        assert!(!tok_dbg.contains("alice@example.com"));
        assert!(tok_dbg.contains("<3 bytes>"));
    }

    #[test]
    fn streaming_peer_pay_transaction_rejects_malformed_and_sparse_objects() {
        // Valid out-of-order dense object
        let valid_unordered = r#"{
            "customInstructions": { "derivationPrefix": "cG8=", "derivationSuffix": "c3U=" },
            "transaction": { "2": 30, "0": 10, "1": 20 },
            "amount": 500
        }"#;
        let tok: PaymentToken = serde_json::from_str(valid_unordered).unwrap();
        assert_eq!(tok.transaction, vec![10, 20, 30]);

        for bad in [
            // Leading zero key
            r#"{"customInstructions":{"derivationPrefix":"cG8=","derivationSuffix":"c3U="},"transaction":{"0":1,"01":2},"amount":100}"#,
            // Huge sparse index (must not OOM)
            r#"{"customInstructions":{"derivationPrefix":"cG8=","derivationSuffix":"c3U="},"transaction":{"67108863":1},"amount":100}"#,
            // Duplicate key
            r#"{"customInstructions":{"derivationPrefix":"cG8=","derivationSuffix":"c3U="},"transaction":{"0":1,"0":2},"amount":100}"#,
            // Out of u8 range in array
            r#"{"customInstructions":{"derivationPrefix":"cG8=","derivationSuffix":"c3U="},"transaction":[1,256],"amount":100}"#,
            // Negative value in array
            r#"{"customInstructions":{"derivationPrefix":"cG8=","derivationSuffix":"c3U="},"transaction":[1,-1],"amount":100}"#,
            // Float in array
            r#"{"customInstructions":{"derivationPrefix":"cG8=","derivationSuffix":"c3U="},"transaction":[1.5],"amount":100}"#,
        ] {
            assert!(
                serde_json::from_str::<PaymentToken>(bad).is_err(),
                "expected malformed PeerPay transaction to be rejected: {bad}"
            );
        }
    }
}
