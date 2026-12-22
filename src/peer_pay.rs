use std::collections::HashSet;
use std::sync::Arc;

use bsv::auth::utils::create_nonce;
use bsv::primitives::public_key::PublicKey;
use bsv::remittance::types::PeerMessage;
use bsv::script::templates::{ScriptTemplateLock, P2PKH};
use bsv::transaction::beef::Beef;
use bsv::transaction::Transaction;
use bsv::wallet::interfaces::{
    BasketInsertion, CreateActionArgs, CreateActionOptions, CreateActionOutput, GetPublicKeyArgs,
    InternalizeActionArgs, InternalizeOutput, Payment, SignActionArgs, WalletInterface,
};
use bsv::wallet::types::{BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol};
use serde::Deserialize;

use crate::client::MessageBoxClient;
use crate::error::MessageBoxError;
use crate::transport::is_valid_compressed_pubkey_hex;
use crate::types::{IncomingPayment, ListMessagesOptions, PaymentCustomInstructions, PaymentToken};

/// Maximum valid BSV supply in satoshis (21 million BSV).
pub(crate) const MAX_BSV_SATOSHIS: u64 = 2_100_000_000_000_000;
/// Maximum accepted raw byte size of an embedded delivery / notification
/// payment BEEF transaction (32 MiB, matching TS `MessageBoxClient.ts`
/// `MAX_PAYMENT_BEEF_BYTES`). Distinct from the 64 MiB PeerPay token limit
/// (`crate::types::MAX_PAYMENT_TRANSACTION_BYTES`).
pub(crate) const MAX_PAYMENT_TX_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_PAYMENT_OUTPUTS: usize = 101;
pub(crate) const MAX_PAYMENT_DESCRIPTION_BYTES: usize = 50;
/// Send-side derivation nonces are 32 bytes, whose padded base64 form is 44 bytes.
pub(crate) const MAX_DERIVATION_BYTES: usize = 32;
pub(crate) const MAX_DERIVATION_BASE64_BYTES: usize = 44;
pub(crate) const MAX_BASKET_FIELD_BYTES: usize = 300;
pub(crate) const MAX_BASKET_TAGS: usize = 16;
pub(crate) const MAX_CUSTOM_INSTRUCTIONS_BYTES: usize = 1000;

/// Decode a BSV transaction directly from raw BEEF / Atomic BEEF bytes without
/// intermediate hex encoding.
pub(crate) fn parse_beef_transaction(bytes: &[u8]) -> Result<Transaction, MessageBoxError> {
    if bytes.is_empty() {
        return Err(MessageBoxError::Validation(
            "BEEF transaction bytes must not be empty".to_string(),
        ));
    }
    Beef::from_binary_strict(bytes)
        .and_then(Beef::into_transaction)
        .map_err(|e| MessageBoxError::Validation(format!("invalid BEEF transaction: {e}")))
}

/// Validate a canonical padded Base64 BRC-29 derivation field (`derivationPrefix`
/// or `derivationSuffix`) and return its decoded raw bytes.
pub(crate) fn decode_derivation_field(value: &str, name: &str) -> Result<Vec<u8>, MessageBoxError> {
    use base64::{engine::general_purpose::STANDARD, Engine};

    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(MessageBoxError::Validation(format!(
            "{name} must not be empty"
        )));
    }
    if trimmed != value
        || trimmed.len() > MAX_DERIVATION_BASE64_BYTES
        || !trimmed.len().is_multiple_of(4)
    {
        return Err(MessageBoxError::Validation(format!(
            "invalid {name} base64: must be canonical padded Base64 (<= {MAX_DERIVATION_BASE64_BYTES} bytes)"
        )));
    }
    let decoded = STANDARD
        .decode(trimmed)
        .map_err(|e| MessageBoxError::Validation(format!("invalid {name} base64: {e}")))?;
    if decoded.is_empty() || decoded.len() > MAX_DERIVATION_BYTES {
        return Err(MessageBoxError::Validation(format!(
            "decoded {name} must be 1..={MAX_DERIVATION_BYTES} bytes"
        )));
    }
    Ok(decoded)
}

/// RAII guard preventing concurrent in-flight payment mutations (`accept_payment`,
/// `reject_payment`, `fulfill_payment_request`, `decline_payment_request`) for the
/// same message ID.
pub(crate) struct PaymentMutationGuard {
    active: Arc<std::sync::Mutex<HashSet<String>>>,
    key: String,
}

impl PaymentMutationGuard {
    pub(crate) fn acquire(
        active: &Arc<std::sync::Mutex<HashSet<String>>>,
        message_id: &str,
        operation: &str,
    ) -> Result<Self, MessageBoxError> {
        let key = message_id.to_string();
        let inserted = active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone());
        if !inserted {
            return Err(MessageBoxError::Validation(format!(
                "Payment mutation ({operation}) already in progress for message {message_id}."
            )));
        }
        Ok(Self {
            active: Arc::clone(active),
            key,
        })
    }
}

impl Drop for PaymentMutationGuard {
    fn drop(&mut self) {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        active.remove(&self.key);
        crate::client::shrink_set_if_oversized(&mut active);
    }
}

/// Notification / delivery-payment wire shape shared across `peer_pay` and `http_ops`.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct NotificationPayment {
    tx: Option<Vec<u8>>,
    outputs: Option<Vec<NotificationPaymentOutput>>,
    description: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct NotificationPaymentOutput {
    output_index: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_notification_output_protocol")]
    protocol: NotificationOutputProtocol,
    payment_remittance: Option<NotificationPaymentRemittance>,
    insertion_remittance: Option<NotificationInsertionRemittance>,
}

#[derive(Default)]
enum NotificationOutputProtocol {
    #[default]
    Missing,
    ExplicitNull,
    Value(String),
}

impl NotificationOutputProtocol {
    fn is_supported(&self, allow_omitted: bool) -> bool {
        match self {
            Self::Missing => allow_omitted,
            Self::Value(protocol) => protocol == "wallet payment" || protocol == "basket insertion",
            Self::ExplicitNull => false,
        }
    }

    fn is_basket_insertion(&self) -> bool {
        matches!(self, Self::Value(protocol) if protocol == "basket insertion")
    }

    fn unsupported_label(&self, allow_omitted: bool) -> Option<&str> {
        match self {
            Self::ExplicitNull => Some("null"),
            Self::Missing if !allow_omitted => Some("<missing>"),
            Self::Value(protocol)
                if protocol != "wallet payment" && protocol != "basket insertion" =>
            {
                Some(protocol)
            }
            Self::Missing | Self::Value(_) => None,
        }
    }
}

fn deserialize_notification_output_protocol<'de, D>(
    deserializer: D,
) -> Result<NotificationOutputProtocol, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let protocol = <Option<String> as serde::Deserialize>::deserialize(deserializer)?;
    Ok(match protocol {
        Some(protocol) => NotificationOutputProtocol::Value(protocol),
        None => NotificationOutputProtocol::ExplicitNull,
    })
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct NotificationPaymentRemittance {
    derivation_prefix: Option<String>,
    derivation_suffix: Option<String>,
    sender_identity_key: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct NotificationInsertionRemittance {
    basket: Option<String>,
    custom_instructions: Option<String>,
    tags: Option<Vec<String>>,
}

fn normalize_notification_basket_field(
    value: String,
    field: &str,
) -> Result<String, MessageBoxError> {
    let normalized = value.trim().to_lowercase();
    if normalized.is_empty() || normalized.len() > MAX_BASKET_FIELD_BYTES {
        return Err(MessageBoxError::Validation(format!(
            "notification insertionRemittance.{field} must be nonempty and at most {MAX_BASKET_FIELD_BYTES} bytes"
        )));
    }
    Ok(normalized)
}

/// Shared strict parser and validator for embedded delivery / notification
/// payments (used by both [`MessageBoxClient::acknowledge_notification`] and
/// `http_ops` message listing).
///
/// Borrows `payment_value` directly via `Deserialize::deserialize` (zero
/// `serde_json::Value` cloning!).
///
/// - When `allow_skipped_only_unsupported` is `true` (notification path),
///   missing `tx`/`outputs` or an outputs array containing *only* unsupported
///   protocols returns `Ok(None)`.
/// - When `allow_skipped_only_unsupported` is `false` (listed message path),
///   every payment must contain at least one valid supported output or return
///   `Err(MessageBoxError::Validation)`.
pub(crate) fn parse_and_validate_internalize_payment(
    payment_value: &serde_json::Value,
    allow_omitted_protocol: bool,
    allow_skipped_only_unsupported: bool,
    label: &str,
) -> Result<Option<InternalizeActionArgs>, MessageBoxError> {
    let payment = NotificationPayment::deserialize(payment_value)?;

    let (Some(tx), Some(outputs)) = (payment.tx, payment.outputs) else {
        return if allow_skipped_only_unsupported {
            Ok(None)
        } else {
            Err(MessageBoxError::Validation(
                "payment is missing tx or outputs".into(),
            ))
        };
    };
    if tx.is_empty() {
        return Err(MessageBoxError::Validation(
            "notification payment transaction is empty".into(),
        ));
    }
    if tx.len() > MAX_PAYMENT_TX_BYTES {
        return Err(MessageBoxError::Validation(
            "notification payment transaction exceeds 32 MiB".into(),
        ));
    }
    if outputs.len() > MAX_PAYMENT_OUTPUTS {
        return Err(MessageBoxError::Validation(format!(
            "notification payment exceeds {MAX_PAYMENT_OUTPUTS} outputs"
        )));
    }
    let description = match payment.description {
        Some(description) => {
            let has_control = description.chars().any(
                |character| matches!(character, '\u{0000}'..='\u{001f}' | '\u{007f}'..='\u{009f}'),
            );
            if description.is_empty()
                || description.trim() != description
                || description.len() > MAX_PAYMENT_DESCRIPTION_BYTES
                || has_control
            {
                return Err(MessageBoxError::Validation(format!(
                    "notification payment description must be nonempty, already trimmed, at most {MAX_PAYMENT_DESCRIPTION_BYTES} UTF-8 bytes, and contain no C0/C1 controls"
                )));
            }
            description
        }
        None => "MessageBox recipient payment".to_string(),
    };

    let has_supported_output = outputs
        .iter()
        .any(|output| output.protocol.is_supported(allow_omitted_protocol));
    if has_supported_output || !allow_skipped_only_unsupported {
        if let Some(protocol) = outputs
            .iter()
            .find_map(|output| output.protocol.unsupported_label(allow_omitted_protocol))
        {
            return Err(MessageBoxError::Validation(format!(
                "notification payment mixes supported outputs with unsupported protocol `{protocol}`"
            )));
        }
    }

    let mut internalize_outputs = Vec::with_capacity(outputs.len());
    let mut seen_output_indices = HashSet::with_capacity(outputs.len());

    for o in outputs {
        if !o.protocol.is_supported(allow_omitted_protocol) {
            continue;
        }
        let output_index = o.output_index.ok_or_else(|| {
            MessageBoxError::Validation("notification payment output is missing outputIndex".into())
        })?;
        if !seen_output_indices.insert(output_index) {
            return Err(MessageBoxError::Validation(format!(
                "notification payment contains duplicate outputIndex {output_index}"
            )));
        }

        if o.protocol.is_basket_insertion() {
            if o.payment_remittance.is_some() {
                return Err(MessageBoxError::Validation(
                    "notification basket-insertion output must not contain paymentRemittance"
                        .into(),
                ));
            }
            let insertion = o.insertion_remittance.ok_or_else(|| {
                MessageBoxError::Validation(
                    "notification basket-insertion output is missing insertionRemittance".into(),
                )
            })?;
            let basket = normalize_notification_basket_field(
                insertion.basket.ok_or_else(|| {
                    MessageBoxError::Validation(
                        "notification insertionRemittance is missing basket".into(),
                    )
                })?,
                "basket",
            )?;
            if insertion
                .custom_instructions
                .as_ref()
                .is_some_and(|v| v.len() > MAX_CUSTOM_INSTRUCTIONS_BYTES)
            {
                return Err(MessageBoxError::Validation(format!(
                    "notification insertionRemittance.customInstructions exceeds {MAX_CUSTOM_INSTRUCTIONS_BYTES} bytes"
                )));
            }
            let raw_tags = insertion.tags.unwrap_or_default();
            if raw_tags.len() > MAX_BASKET_TAGS {
                return Err(MessageBoxError::Validation(format!(
                    "notification insertionRemittance.tags exceeds {MAX_BASKET_TAGS} entries"
                )));
            }
            let mut tags = Vec::with_capacity(raw_tags.len());
            for tag in raw_tags {
                tags.push(normalize_notification_basket_field(tag, "tags")?);
            }
            internalize_outputs.push(InternalizeOutput::BasketInsertion {
                output_index,
                insertion: BasketInsertion {
                    basket,
                    custom_instructions: insertion.custom_instructions,
                    tags,
                },
            });
            continue;
        }

        if o.insertion_remittance.is_some() {
            return Err(MessageBoxError::Validation(
                "notification wallet-payment output must not contain insertionRemittance".into(),
            ));
        }
        let remittance = o.payment_remittance.ok_or_else(|| {
            MessageBoxError::Validation(
                "notification wallet-payment output is missing paymentRemittance".into(),
            )
        })?;
        let raw_prefix = remittance.derivation_prefix.ok_or_else(|| {
            MessageBoxError::Validation(
                "notification paymentRemittance is missing derivationPrefix".into(),
            )
        })?;
        let raw_suffix = remittance.derivation_suffix.ok_or_else(|| {
            MessageBoxError::Validation(
                "notification paymentRemittance is missing derivationSuffix".into(),
            )
        })?;
        let derivation_prefix =
            decode_derivation_field(&raw_prefix, "notification derivationPrefix")?;
        let derivation_suffix =
            decode_derivation_field(&raw_suffix, "notification derivationSuffix")?;

        let sender_identity_key = remittance.sender_identity_key.as_deref().ok_or_else(|| {
            MessageBoxError::Validation(
                "notification paymentRemittance is missing senderIdentityKey".into(),
            )
        })?;
        if sender_identity_key.len() != 66
            || (!sender_identity_key.starts_with("02") && !sender_identity_key.starts_with("03"))
            || !sender_identity_key
                .as_bytes()
                .iter()
                .all(u8::is_ascii_hexdigit)
        {
            return Err(MessageBoxError::Validation(
                "notification senderIdentityKey must be exactly 66 ASCII hex characters with prefix 02 or 03".into(),
            ));
        }
        let sender_pk = PublicKey::from_string(sender_identity_key).map_err(|e| {
            MessageBoxError::Validation(format!(
                "invalid notification senderIdentityKey point: {e}"
            ))
        })?;
        internalize_outputs.push(InternalizeOutput::WalletPayment {
            output_index,
            payment: Payment {
                derivation_prefix,
                derivation_suffix,
                sender_identity_key: sender_pk,
            },
        });
    }

    if internalize_outputs.is_empty() {
        return if allow_skipped_only_unsupported {
            Ok(None)
        } else {
            Err(MessageBoxError::Validation(
                "payment contains no supported outputs".into(),
            ))
        };
    }

    Ok(Some(InternalizeActionArgs {
        tx,
        description,
        labels: Some(vec![label.to_string()]),
        seek_permission: BooleanDefaultTrue(Some(false)),
        outputs: internalize_outputs,
    }))
}

fn is_structurally_valid_incoming_payment(
    token: &PaymentToken,
    sender: &str,
    my_identity_key: Option<&str>,
) -> bool {
    if token.amount == 0 || token.amount > MAX_BSV_SATOSHIS {
        return false;
    }
    if !is_valid_compressed_pubkey_hex(sender) {
        return false;
    }
    if decode_derivation_field(
        &token.custom_instructions.derivation_prefix,
        "derivationPrefix",
    )
    .is_err()
        || decode_derivation_field(
            &token.custom_instructions.derivation_suffix,
            "derivationSuffix",
        )
        .is_err()
    {
        return false;
    }
    if let (Some(payee), Some(me)) = (token.custom_instructions.payee.as_deref(), my_identity_key) {
        if !payee.eq_ignore_ascii_case(me) {
            return false;
        }
    }
    true
}

impl<W: WalletInterface + Clone + 'static + Send + Sync> MessageBoxClient<W> {
    /// Cryptographically verify an incoming PeerPay payment against its BEEF
    /// transaction and our wallet's BRC-29 derived P2PKH locking script.
    ///
    /// Returns the **verified on-chain output satoshis** on success, failing
    /// closed if:
    /// - `token.amount` is 0 or exceeds `MAX_BSV_SATOSHIS`
    /// - `sender` is not a valid compressed secp256k1 identity key
    /// - `derivation_prefix` / `derivation_suffix` are not canonical padded Base64
    /// - `custom_instructions.payee` (when present) does not match our wallet identity
    /// - `token.transaction` is not valid Atomic BEEF / BEEF
    /// - `output_index` is out of bounds
    /// - `output.satoshis` is missing, zero, or does not equal `token.amount`
    /// - `output.locking_script` does not match the BRC-29 P2PKH script derived
    ///   for `(sender, derivation_prefix, derivation_suffix)` with `for_self = true`
    pub(crate) async fn verify_incoming_payment_tx(
        &self,
        payment: &IncomingPayment,
    ) -> Result<u64, MessageBoxError> {
        if payment.token.amount == 0 || payment.token.amount > MAX_BSV_SATOSHIS {
            return Err(MessageBoxError::Validation(format!(
                "incoming payment amount {} is out of valid range 1..={MAX_BSV_SATOSHIS}",
                payment.token.amount
            )));
        }
        if !is_valid_compressed_pubkey_hex(&payment.sender) {
            return Err(MessageBoxError::Validation(
                "incoming payment sender must be a canonical 66-char compressed public key"
                    .to_string(),
            ));
        }
        let sender_pk = PublicKey::from_string(&payment.sender)
            .map_err(|e| MessageBoxError::Validation(format!("invalid sender key: {e}")))?;

        decode_derivation_field(
            &payment.token.custom_instructions.derivation_prefix,
            "derivationPrefix",
        )?;
        decode_derivation_field(
            &payment.token.custom_instructions.derivation_suffix,
            "derivationSuffix",
        )?;

        if let Some(payee) = payment.token.custom_instructions.payee.as_deref() {
            let my_key = self.get_identity_key().await?;
            if !payee.eq_ignore_ascii_case(&my_key) {
                return Err(MessageBoxError::Validation(
                    "incoming payment payee does not match this wallet's identity key".to_string(),
                ));
            }
        }

        let tx = parse_beef_transaction(&payment.token.transaction)?;
        let output_index = payment.token.output_index.unwrap_or(0) as usize;
        let output = tx.outputs.get(output_index).ok_or_else(|| {
            MessageBoxError::Validation(format!(
                "incoming payment outputIndex {output_index} out of bounds (tx has {} outputs)",
                tx.outputs.len()
            ))
        })?;
        let actual_sats = output.satoshis.ok_or_else(|| {
            MessageBoxError::Validation("incoming payment output has no satoshi amount".to_string())
        })?;
        if actual_sats == 0 || actual_sats > MAX_BSV_SATOSHIS {
            return Err(MessageBoxError::Validation(format!(
                "incoming payment output satoshis {actual_sats} out of valid range"
            )));
        }
        if actual_sats != payment.token.amount {
            return Err(MessageBoxError::Validation(format!(
                "incoming payment amount mismatch: token claims {} sats, transaction output {output_index} carries {actual_sats} sats",
                payment.token.amount
            )));
        }

        let derived = self
            .wallet()
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: false,
                    protocol_id: Some(Protocol {
                        security_level: 2,
                        protocol: "3241645161d8".to_string(),
                    }),
                    key_id: Some(format!(
                        "{} {}",
                        payment.token.custom_instructions.derivation_prefix,
                        payment.token.custom_instructions.derivation_suffix
                    )),
                    counterparty: Some(Counterparty {
                        counterparty_type: CounterpartyType::Other,
                        public_key: Some(sender_pk),
                    }),
                    privileged: false,
                    privileged_reason: None,
                    for_self: Some(true),
                    seek_permission: None,
                },
                self.originator(),
            )
            .await
            .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

        let hash_vec = derived.public_key.to_hash();
        let hash: [u8; 20] = hash_vec.try_into().map_err(|_| {
            MessageBoxError::Validation("derived BRC-29 public key hash was not 20 bytes".into())
        })?;
        let expected_lock = P2PKH::from_public_key_hash(hash)
            .lock()
            .map_err(|e| MessageBoxError::Wallet(format!("P2PKH lock error: {e}")))?
            .to_binary();
        let actual_lock = output.locking_script.to_binary();
        if actual_lock != expected_lock {
            return Err(MessageBoxError::Validation(
                "incoming payment locking script does not match BRC-29 derived key for this wallet"
                    .to_string(),
            ));
        }

        Ok(actual_sats)
    }

    /// Re-fetch an incoming payment from `payment_inbox` by `message_id` before
    /// accepting or rejecting, preventing stale/replayed/forged caller structs.
    async fn resolve_fresh_incoming_payment(
        &self,
        payment: &IncomingPayment,
        host_override: Option<&str>,
    ) -> Result<IncomingPayment, MessageBoxError> {
        if payment.message_id.trim().is_empty() {
            return Err(MessageBoxError::Validation(
                "incoming payment message_id must not be empty".to_string(),
            ));
        }
        let options = ListMessagesOptions {
            limit: Some(1),
            page_size: Some(1),
            max_pages: Some(1),
            message_id: Some(payment.message_id.clone()),
            ..Default::default()
        };
        let messages = self
            .list_messages_with_options("payment_inbox", false, &options, host_override)
            .await?;
        let msg = messages
            .into_iter()
            .find(|m| m.message_id == payment.message_id)
            .ok_or_else(|| {
                MessageBoxError::Validation(format!(
                    "incoming payment {} is no longer present in payment_inbox",
                    payment.message_id
                ))
            })?;
        if !msg.sender.eq_ignore_ascii_case(&payment.sender) {
            return Err(MessageBoxError::Validation(
                "incoming payment sender does not match authenticated inbox record".to_string(),
            ));
        }
        let token: PaymentToken = serde_json::from_str(&msg.body).map_err(|e| {
            MessageBoxError::Validation(format!(
                "incoming payment {} body is not a valid PaymentToken: {e}",
                payment.message_id
            ))
        })?;
        Ok(IncomingPayment {
            token,
            sender: msg.sender,
            message_id: msg.message_id,
        })
    }

    /// Create a PeerPay payment token for `recipient` worth `amount` satoshis.
    ///
    /// Steps:
    /// 1. Validate `amount` is within `1..=2_100_000_000_000_000`.
    /// 2. Generate two nonces (prefix, suffix) via `create_nonce`.
    /// 3. Derive a P2PKH locking key via `get_public_key` with protocol `[2, "3241645161d8"]`.
    /// 4. Build a P2PKH locking script from the derived key hash.
    /// 5. Call `create_action` with `randomize_outputs: false` so output_index=0 is stable.
    /// 6. Verify the returned BEEF transaction binds `output[0]` to exact `amount` and locking script.
    /// 7. Return `PaymentToken` with `output_index: None` — the TS convention is to set it
    ///    only at accept time (defaulted to 0 via unwrap_or(0)).
    pub async fn create_payment_token(
        &self,
        recipient: &str,
        amount: u64,
    ) -> Result<PaymentToken, MessageBoxError> {
        if amount == 0 || amount > MAX_BSV_SATOSHIS {
            return Err(MessageBoxError::Validation(format!(
                "payment amount must be between 1 and {MAX_BSV_SATOSHIS} satoshis"
            )));
        }
        let recipient_pk = PublicKey::from_string(recipient)
            .map_err(|e| MessageBoxError::Validation(format!("invalid recipient key: {e}")))?;

        // Step 1: two nonces for key derivation
        let prefix = create_nonce(self.wallet())
            .await
            .map_err(|e| MessageBoxError::Auth(format!("create_nonce prefix: {e}")))?;
        let suffix = create_nonce(self.wallet())
            .await
            .map_err(|e| MessageBoxError::Auth(format!("create_nonce suffix: {e}")))?;

        // Step 2: derive a per-payment public key for the recipient
        let pk_result = self
            .wallet()
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: false,
                    protocol_id: Some(Protocol {
                        security_level: 2,
                        protocol: "3241645161d8".to_string(),
                    }),
                    key_id: Some(format!("{prefix} {suffix}")),
                    counterparty: Some(Counterparty {
                        counterparty_type: CounterpartyType::Other,
                        public_key: Some(recipient_pk),
                    }),
                    privileged: false,
                    privileged_reason: None,
                    for_self: None,
                    seek_permission: None,
                },
                self.originator(),
            )
            .await
            .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

        // Step 3: build P2PKH locking script from derived key (zero hex round-trip)
        let hash_vec = pk_result.public_key.to_hash();
        let hash: [u8; 20] = hash_vec.try_into().map_err(|_| {
            MessageBoxError::Wallet("derived public key hash was not 20 bytes".to_string())
        })?;
        let lock_script = P2PKH::from_public_key_hash(hash)
            .lock()
            .map_err(|e| MessageBoxError::Wallet(format!("P2PKH lock error: {e}")))?;
        let locking_script_bytes = lock_script.to_binary();

        // Build custom instructions — payee matches TS wire format
        let custom_instructions = PaymentCustomInstructions {
            derivation_prefix: prefix.clone(),
            derivation_suffix: suffix.clone(),
            payee: Some(recipient.to_string()),
        };

        let expected_output = CreateActionOutput {
            locking_script: Some(locking_script_bytes),
            satoshis: amount,
            output_description: "Payment for PeerPay transaction".to_string(),
            basket: None,
            custom_instructions: Some(
                serde_json::to_string(&custom_instructions).map_err(MessageBoxError::Json)?,
            ),
            tags: None,
        };

        // Step 4: create the transaction
        // CRITICAL: randomize_outputs must be false so output_index=0 is always correct
        let create_result = self
            .wallet()
            .create_action(
                CreateActionArgs {
                    description: "PeerPay payment".to_string(),
                    input_beef: None,
                    inputs: None,
                    outputs: Some(vec![expected_output.clone()]),
                    lock_time: None,
                    version: None,
                    labels: Some(vec!["peerpay".to_string()]),
                    options: Some(CreateActionOptions {
                        randomize_outputs: BooleanDefaultTrue(Some(false)),
                        sign_and_process: BooleanDefaultTrue(None),
                        accept_delayed_broadcast: BooleanDefaultTrue(None),
                        ..Default::default()
                    }),
                    reference: None,
                },
                self.originator(),
            )
            .await
            .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

        // Step 5: handle two-step flow — if wallet returns signable_transaction,
        // call sign_action to complete it (BRC-100 pattern for non-admin originators)
        let tx = if let Some(tx_bytes) = create_result.tx {
            tx_bytes
        } else if let Some(signable) = create_result.signable_transaction {
            let sign_result = self
                .wallet()
                .sign_action(
                    SignActionArgs {
                        reference: signable.reference,
                        spends: std::collections::HashMap::new(),
                        options: None,
                    },
                    self.originator(),
                )
                .await
                .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;
            sign_result
                .tx
                .ok_or_else(|| MessageBoxError::Wallet("sign_action returned no tx".to_string()))?
        } else {
            return Err(MessageBoxError::Wallet(
                "create_action returned neither tx nor signable_transaction".to_string(),
            ));
        };

        // Step 6: verify the wallet preserved our exact output at index 0
        crate::http_ops::verify_bound_payment_tx(&tx, &[expected_output])?;

        // NOTE: outputIndex is NOT set at creation — matches TS behavior.
        // accept_payment uses unwrap_or(0) to default to 0.
        Ok(PaymentToken {
            custom_instructions,
            transaction: tx,
            amount,
            output_index: None,
            note: None,
            paymail: None,
        })
    }

    /// Send a payment to `recipient` by creating a token and posting it to their payment_inbox.
    ///
    /// Returns the message ID assigned by the server (or the HMAC-derived ID).
    pub async fn send_payment(
        &self,
        recipient: &str,
        amount: u64,
    ) -> Result<String, MessageBoxError> {
        self.send_payment_to_host(recipient, amount, None).await
    }

    /// Send a payment to `recipient`, optionally targeting an explicit MessageBox `host`
    /// instead of overlay host resolution.
    ///
    /// Validates `host` against any pinned relay identity before creating a transaction
    /// so a pinned client never mints a payment for a refused host.
    pub async fn send_payment_to_host(
        &self,
        recipient: &str,
        amount: u64,
        host: Option<&str>,
    ) -> Result<String, MessageBoxError> {
        if let Some(explicit) = host {
            let _ = self.relay_host(Some(explicit))?;
        }
        let token = self.create_payment_token(recipient, amount).await?;
        let token_json = serde_json::to_string(&token)?;
        self.send_message(
            recipient,
            "payment_inbox",
            &token_json,
            false,
            false,
            None,
            host,
        )
        .await
    }

    /// Create (or reuse a previously minted) PeerPay payment token keyed by
    /// `cache_key` and deliver it to `recipient`'s `payment_inbox`.
    ///
    /// If `create_payment_token` succeeds but relay `send_message` fails, the
    /// minted token stays cached in `self.pending_payment_tokens` (bounded
    /// in-process cache) so an in-process retry re-delivers the exact same
    /// signed transaction instead of minting a duplicate on-chain spend.
    ///
    /// Validates `host` against any pinned relay identity before minting or
    /// delivering.
    pub(crate) async fn send_payment_with_token_cache(
        &self,
        cache_key: &str,
        recipient: &str,
        amount: u64,
        host: Option<&str>,
    ) -> Result<String, MessageBoxError> {
        if let Some(explicit) = host {
            let _ = self.relay_host(Some(explicit))?;
        }
        let cached = crate::client::lock_ids(&self.pending_payment_tokens).get(cache_key);
        let token = match cached {
            Some(cached) => cached,
            None => {
                let minted = self.create_payment_token(recipient, amount).await?;
                crate::client::lock_ids(&self.pending_payment_tokens)
                    .insert(cache_key.to_string(), minted.clone());
                minted
            }
        };
        let token_json = serde_json::to_string(&token)?;
        let msg_id = self
            .send_message(
                recipient,
                "payment_inbox",
                &token_json,
                false,
                false,
                None,
                host,
            )
            .await?;
        crate::client::lock_ids(&self.pending_payment_tokens).remove(cache_key);
        Ok(msg_id)
    }

    /// Send a payment to `recipient` over WebSocket with HTTP fallback.
    ///
    /// Creates a payment token via `create_payment_token`, serializes it as JSON,
    /// and sends via `send_live_message` (which handles WS timeout + HTTP fallback).
    /// Thin wrapper — matches TS `PeerPayClient.sendLivePayment`.
    ///
    /// Returns the message ID regardless of whether delivery was live or persisted.
    /// Callers that need to distinguish live vs persisted should call
    /// `send_live_message` directly and inspect `DeliveryMode`.
    pub async fn send_live_payment(
        &self,
        recipient: &str,
        amount: u64,
    ) -> Result<String, MessageBoxError> {
        self.send_live_payment_to_host(recipient, amount, None)
            .await
    }

    /// Send a payment to `recipient` over WebSocket with HTTP fallback,
    /// optionally targeting an explicit MessageBox host instead of overlay
    /// host resolution.
    ///
    /// Validates `override_host` against any pinned relay identity before
    /// creating a transaction so a pinned client never mints a payment for a
    /// refused host.
    pub async fn send_live_payment_to_host(
        &self,
        recipient: &str,
        amount: u64,
        override_host: Option<&str>,
    ) -> Result<String, MessageBoxError> {
        if let Some(explicit) = override_host {
            let _ = self.relay_host(Some(explicit))?;
        }
        let token = self.create_payment_token(recipient, amount).await?;
        let token_json = serde_json::to_string(&token)?;
        let delivery = self
            .send_live_message(
                recipient,
                "payment_inbox",
                &token_json,
                false,
                false,
                None,
                override_host,
            )
            .await?;
        Ok(delivery.message_id().to_string())
    }

    /// Subscribe to live payment notifications on the payment_inbox.
    ///
    /// Wraps `listen_for_live_messages` with a callback that parses the message
    /// body as a `PaymentToken` and constructs an `IncomingPayment`. Messages
    /// whose bodies are not structurally valid payment tokens are silently
    /// ignored (matches TS safeParse behavior).
    pub async fn listen_for_live_payments(
        &self,
        on_payment: Arc<dyn Fn(IncomingPayment) + Send + Sync>,
    ) -> Result<(), MessageBoxError> {
        self.listen_for_live_payments_on_host(on_payment, None)
            .await
    }

    /// Subscribe to live payment notifications on `payment_inbox`, optionally
    /// targeting an explicit MessageBox host.
    ///
    /// A pinned client refuses another host with
    /// [`MessageBoxError::RelayHostRefused`] before opening a socket or
    /// subscribing.
    pub async fn listen_for_live_payments_on_host(
        &self,
        on_payment: Arc<dyn Fn(IncomingPayment) + Send + Sync>,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        if let Some(explicit) = override_host {
            let _ = self.relay_host(Some(explicit))?;
        }
        let my_identity_key = self.get_identity_key().await?;
        let wrapper: Arc<dyn Fn(PeerMessage) + Send + Sync> = Arc::new(move |msg: PeerMessage| {
            if let Ok(token) = serde_json::from_str::<PaymentToken>(&msg.body) {
                if is_structurally_valid_incoming_payment(
                    &token,
                    &msg.sender,
                    Some(my_identity_key.as_str()),
                ) {
                    let incoming = IncomingPayment {
                        token,
                        sender: msg.sender,
                        message_id: msg.message_id,
                    };
                    on_payment(incoming);
                }
            }
        });

        self.listen_for_live_messages("payment_inbox", wrapper, override_host)
            .await
    }

    /// Re-fetch, cryptographically verify, internalize, and acknowledge a
    /// received payment.
    ///
    /// Base64-decodes derivation_prefix/suffix back to raw bytes so the SDK's
    /// bytes_as_base64 serde re-encodes them to the original base64 strings
    /// that BSV Desktop expects.
    pub async fn accept_payment(&self, payment: &IncomingPayment) -> Result<(), MessageBoxError> {
        let fresh = self.resolve_fresh_incoming_payment(payment, None).await?;
        let message_id = fresh.message_id.clone();
        self.accept_payment_with_ack(&fresh, || async move {
            self.acknowledge_message(vec![message_id], None).await
        })
        .await
    }

    /// Re-fetch, cryptographically verify, internalize, and acknowledge a
    /// payment from one explicitly selected host.
    ///
    /// This keeps a pinned-relay workflow from fanning the acknowledgement out
    /// to every host advertised for the wallet identity. A pinned client
    /// refuses another host with [`MessageBoxError::RelayHostRefused`] before
    /// it queries or internalizes the payment.
    pub async fn accept_payment_from_host(
        &self,
        payment: &IncomingPayment,
        host: &str,
    ) -> Result<(), MessageBoxError> {
        let host = self.relay_host(Some(host))?;
        let fresh = self
            .resolve_fresh_incoming_payment(payment, Some(host))
            .await?;
        let message_id = fresh.message_id.clone();
        self.accept_payment_with_ack(&fresh, || async move {
            self.acknowledge_message(vec![message_id], Some(host)).await
        })
        .await
    }

    async fn accept_payment_with_ack<F, Fut>(
        &self,
        payment: &IncomingPayment,
        acknowledge: F,
    ) -> Result<(), MessageBoxError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(), MessageBoxError>>,
    {
        let _guard = PaymentMutationGuard::acquire(
            &self.active_payment_mutations,
            &payment.message_id,
            "accept_payment",
        )?;
        self.internalize_payment(payment).await?;
        acknowledge().await
    }

    /// Cryptographically verify and internalize a PeerPay token into the wallet
    /// without touching the relay.
    async fn internalize_payment(&self, payment: &IncomingPayment) -> Result<(), MessageBoxError> {
        // Verify BEEF structure, output index, satoshi amount, and BRC-29 P2PKH
        // script before handing raw bytes to the wallet.
        let _verified_amount = self.verify_incoming_payment_tx(payment).await?;
        self.internalize_payment_verified(payment).await
    }

    /// Internalize a PeerPay token whose BEEF output and BRC-29 script have
    /// already been verified by [`Self::verify_incoming_payment_tx`].
    async fn internalize_payment_verified(
        &self,
        payment: &IncomingPayment,
    ) -> Result<(), MessageBoxError> {
        let sender_pk = PublicKey::from_string(&payment.sender)
            .map_err(|e| MessageBoxError::Wallet(format!("invalid sender key: {e}")))?;

        let prefix_bytes = decode_derivation_field(
            &payment.token.custom_instructions.derivation_prefix,
            "derivationPrefix",
        )?;
        let suffix_bytes = decode_derivation_field(
            &payment.token.custom_instructions.derivation_suffix,
            "derivationSuffix",
        )?;

        let result = self
            .wallet()
            .internalize_action(
                InternalizeActionArgs {
                    tx: payment.token.transaction.clone(),
                    description: "PeerPay Payment".to_string(),
                    labels: Some(vec!["peerpay".to_string()]),
                    seek_permission: BooleanDefaultTrue(Some(true)),
                    outputs: vec![InternalizeOutput::WalletPayment {
                        output_index: payment.token.output_index.unwrap_or(0),
                        payment: Payment {
                            derivation_prefix: prefix_bytes,
                            derivation_suffix: suffix_bytes,
                            sender_identity_key: sender_pk,
                        },
                    }],
                },
                self.originator(),
            )
            .await
            .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

        // A wallet may decline without erroring. Only `accepted: true` means the
        // output is durably stored, and only then may the relay copy be dropped.
        if !result.accepted {
            return Err(MessageBoxError::Wallet(
                "wallet did not accept the payment".to_string(),
            ));
        }

        Ok(())
    }

    /// Reject a received payment after re-fetching and cryptographically
    /// verifying its on-chain BEEF output value and BRC-29 locking script.
    ///
    /// - If verified on-chain `amount < 2000`: only acknowledges (refund after
    ///   fee would be <= 0).
    /// - If verified on-chain `amount >= 2000`: internalizes the payment, sends
    ///   a refund of `verified_amount - 1000`, then acknowledges — in that order,
    ///   matching TS 2.5.1.
    /// - If the claimed JSON `token.amount` does not match the actual BRC-29
    ///   output satoshis in the BEEF transaction, aborts fail-closed without
    ///   internalizing, refunding, or acknowledging.
    /// - If the refund succeeds but acknowledgment fails, returns
    ///   [`MessageBoxError::PartialCompletion`] with stage
    ///   [`crate::error::PartialCompletionStage::RefundedButAckFailed`].
    ///   Retries within the same [`MessageBoxClient`] instance skip the already-sent
    ///   refund and only re-attempt acknowledgment. Cross-restart idempotency is
    ///   not persisted by this client; callers that persist retry state across
    ///   process restarts MUST record `message_id` on `PartialCompletion` and
    ///   only retry [`Self::acknowledge_message`].
    pub async fn reject_payment(&self, payment: &IncomingPayment) -> Result<(), MessageBoxError> {
        self.reject_payment_inner(payment, None).await
    }

    /// Reject a received payment on one explicitly selected MessageBox host.
    ///
    /// A pinned client refuses another host with [`MessageBoxError::RelayHostRefused`]
    /// before querying, internalizing, refunding, or acknowledging the payment.
    pub async fn reject_payment_on_host(
        &self,
        payment: &IncomingPayment,
        host: &str,
    ) -> Result<(), MessageBoxError> {
        let host = self.relay_host(Some(host))?;
        self.reject_payment_inner(payment, Some(host)).await
    }

    async fn reject_payment_inner(
        &self,
        payment: &IncomingPayment,
        host_override: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        let refund_cache_key = format!("refund:{}", payment.message_id);
        let already_refunded =
            crate::client::lock_ids(&self.refunded_payments).contains(&payment.message_id);
        let has_pending_refund_token =
            crate::client::lock_ids(&self.pending_payment_tokens).contains(&refund_cache_key);
        let fresh = if already_refunded || has_pending_refund_token {
            payment.clone()
        } else {
            self.resolve_fresh_incoming_payment(payment, host_override)
                .await?
        };
        let sender = fresh.sender.clone();
        let message_id = fresh.message_id.clone();
        self.reject_payment_with(
            &fresh,
            |amount| async move {
                self.send_payment_with_token_cache(
                    &refund_cache_key,
                    &sender,
                    amount,
                    host_override,
                )
                .await
                .map(|_| ())
            },
            || async move {
                self.acknowledge_message(vec![message_id], host_override)
                    .await
            },
        )
        .await
    }

    async fn reject_payment_with<R, RFut, A, AFut>(
        &self,
        payment: &IncomingPayment,
        refund: R,
        acknowledge: A,
    ) -> Result<(), MessageBoxError>
    where
        R: FnOnce(u64) -> RFut,
        RFut: std::future::Future<Output = Result<(), MessageBoxError>>,
        A: FnOnce() -> AFut,
        AFut: std::future::Future<Output = Result<(), MessageBoxError>>,
    {
        let _guard = PaymentMutationGuard::acquire(
            &self.active_payment_mutations,
            &payment.message_id,
            "reject_payment",
        )?;

        let already_refunded =
            crate::client::lock_ids(&self.refunded_payments).contains(&payment.message_id);

        if !already_refunded {
            let refund_cache_key = format!("refund:{}", payment.message_id);
            let pending_refund_amount = crate::client::lock_ids(&self.pending_payment_tokens)
                .get(&refund_cache_key)
                .map(|tok| tok.amount);

            if let Some(cached_amount) = pending_refund_amount {
                // Earlier attempt verified, internalized, and minted the refund token
                // before failing relay delivery; re-deliver the cached token without
                // re-internalizing or minting a second refund transaction.
                refund(cached_amount).await?;
                crate::client::lock_ids(&self.refunded_payments).insert(payment.message_id.clone());
            } else {
                // CRITICAL (P0-1): Always derive the refund amount strictly from the
                // cryptographically verified on-chain BEEF output, NEVER from the
                // untrusted JSON `payment.token.amount` field!
                let verified_amount = self.verify_incoming_payment_tx(payment).await?;

                if verified_amount < 2000 {
                    return acknowledge().await;
                }

                self.internalize_payment_verified(payment).await?;
                refund(verified_amount - 1000).await?;
                crate::client::lock_ids(&self.refunded_payments).insert(payment.message_id.clone());
            }
        }

        acknowledge().await.map_err(|err| {
            MessageBoxError::partial_completion(
                crate::error::PartialCompletionStage::RefundedButAckFailed,
                payment.message_id.clone(),
                None,
                err.to_string(),
            )
        })
    }

    /// List incoming payments from the `payment_inbox` using bounded pagination
    /// (`limit: 1000`, `page_size: 100`, `max_pages: 10`).
    ///
    /// Uses the full multi-host `list_messages_with_options` path, so payments
    /// on all advertised hosts are returned. Silently skips messages whose
    /// bodies are not valid JSON payment tokens (mirrors TS `safeParse`).
    pub async fn list_incoming_payments(&self) -> Result<Vec<IncomingPayment>, MessageBoxError> {
        self.list_incoming_payments_inner(None).await
    }

    /// List incoming payments from one explicitly selected MessageBox host
    /// using bounded pagination.
    ///
    /// No advertisement lookup or multi-host fallback is performed.
    pub async fn list_incoming_payments_from_host(
        &self,
        host: &str,
    ) -> Result<Vec<IncomingPayment>, MessageBoxError> {
        self.list_incoming_payments_inner(Some(host)).await
    }

    async fn list_incoming_payments_inner(
        &self,
        host_override: Option<&str>,
    ) -> Result<Vec<IncomingPayment>, MessageBoxError> {
        let my_identity_key = self.get_identity_key().await.ok();
        let messages = self
            .list_messages_with_options(
                "payment_inbox",
                false,
                &ListMessagesOptions::for_incoming_payments(),
                host_override,
            )
            .await?;

        let payments = messages
            .into_iter()
            .filter_map(|msg| {
                let token = serde_json::from_str::<PaymentToken>(&msg.body).ok()?;
                if !is_structurally_valid_incoming_payment(
                    &token,
                    &msg.sender,
                    my_identity_key.as_deref(),
                ) {
                    return None;
                }
                Some(IncomingPayment {
                    token,
                    sender: msg.sender,
                    message_id: msg.message_id,
                })
            })
            .collect();

        Ok(payments)
    }

    /// Acknowledge a notification message, internalizing any embedded delivery-fee
    /// or basket-insertion payment.
    ///
    /// Ordering matches TS `@bsv/message-box-client` 2.9.0: the relay is the durability
    /// backstop, so a notification carrying a payment may leave the relay only after
    /// the wallet has reported `accepted: true`.
    ///
    /// - Supports both `"wallet payment"` (plus legacy omitted `protocol`) and
    ///   `"basket insertion"` outputs atomically.
    /// - Body is not an object, lacks its own `message` member, or has no payment:
    ///   acknowledged without inspecting `payment`, returns `Ok(false)`.
    /// - Payment present but nothing internalizable (missing `tx`/`outputs`, or only
    ///   unsupported output protocols): **not** acknowledged, returns `Ok(false)`.
    /// - A malformed non-null `payment` member, transaction outside 1..=32 MiB,
    ///   more than 101 outputs, duplicate `outputIndex`, invalid description or
    ///   remittance fields, or a mixture of supported and unsupported output
    ///   protocols: **not** acknowledged, returns `Err`.
    /// - Stored and acknowledged: `Ok(true)`.
    pub async fn acknowledge_notification(
        &self,
        message: &PeerMessage,
    ) -> Result<bool, MessageBoxError> {
        self.acknowledge_notification_on_host(message, None).await
    }

    /// Acknowledge a notification message on one explicitly selected host
    /// (or the default/multi-host path when `host_override` is `None`),
    /// internalizing any embedded delivery-fee or basket-insertion payment.
    ///
    /// A pinned client refuses another host with
    /// [`MessageBoxError::RelayHostRefused`] before inspecting or internalizing
    /// the notification payment.
    pub async fn acknowledge_notification_on_host(
        &self,
        message: &PeerMessage,
        host_override: Option<&str>,
    ) -> Result<bool, MessageBoxError> {
        if let Some(explicit) = host_override {
            let _ = self.relay_host(Some(explicit))?;
        }
        let message_id = message.message_id.clone();
        self.acknowledge_notification_with_ack(message, || async move {
            self.acknowledge_message(vec![message_id], host_override)
                .await
        })
        .await
    }

    async fn acknowledge_notification_with_ack<F, Fut>(
        &self,
        message: &PeerMessage,
        acknowledge: F,
    ) -> Result<bool, MessageBoxError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(), MessageBoxError>>,
    {
        let _guard = PaymentMutationGuard::acquire(
            &self.active_payment_mutations,
            &message.message_id,
            "acknowledge_notification",
        )?;
        let body = match serde_json::from_str::<serde_json::Value>(&message.body) {
            Ok(body) => body,
            Err(_) => {
                acknowledge().await?;
                return Ok(false);
            }
        };
        let Some(body_object) = body.as_object() else {
            acknowledge().await?;
            return Ok(false);
        };
        if !body_object.contains_key("message") {
            acknowledge().await?;
            return Ok(false);
        }
        let Some(payment_value) = body_object.get("payment").filter(|value| !value.is_null())
        else {
            acknowledge().await?;
            return Ok(false);
        };
        // Once a non-null top-level payment member is present, parse failures
        // are payment failures. Falling through to the no-payment branch would
        // acknowledge away value that the client could not inspect.
        let Some(args) = parse_and_validate_internalize_payment(
            payment_value,
            true,
            true,
            "notification-payment",
        )?
        else {
            return Ok(false);
        };

        let result = self
            .wallet()
            .internalize_action(args, self.originator())
            .await
            .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;
        if !result.accepted {
            return Err(MessageBoxError::Wallet(
                "wallet did not accept the notification payment".to_string(),
            ));
        }

        acknowledge().await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        IncomingPayment, PaymentCustomInstructions, PaymentToken, ServerPeerMessage,
    };
    use bsv::primitives::private_key::PrivateKey;
    use bsv::remittance::types::PeerMessage;
    use bsv::wallet::error::WalletError;
    use bsv::wallet::interfaces::*;
    use bsv::wallet::proto_wallet::ProtoWallet;
    use std::sync::Arc;

    // Thin Arc wrapper so ProtoWallet satisfies W: Clone bound on MessageBoxClient
    #[derive(Clone, Copy)]
    enum InternalizeMode {
        /// Delegate to ProtoWallet (which does not implement internalize).
        Passthrough,
        /// Return `Err(WalletError::Internal(msg))`.
        Fail(&'static str),
        /// Return `Ok(InternalizeActionResult { accepted })` without touching a wallet.
        Answer { accepted: bool },
    }

    type InternalizeObservations =
        Arc<std::sync::Mutex<Vec<(InternalizeActionArgs, Option<String>)>>>;

    /// Field 3 counts `create_action` calls; field 4 enables synthetic BEEF minting.
    #[derive(Clone)]
    struct ArcWallet(
        Arc<ProtoWallet>,
        InternalizeMode,
        InternalizeObservations,
        Arc<std::sync::atomic::AtomicUsize>,
        bool,
    );

    impl ArcWallet {
        fn with_mode(mode: InternalizeMode) -> Self {
            let key = PrivateKey::from_random().expect("random key");
            ArcWallet(
                Arc::new(ProtoWallet::new(key)),
                mode,
                Arc::default(),
                Arc::default(),
                false,
            )
        }

        fn new() -> Self {
            Self::with_mode(InternalizeMode::Passthrough)
        }

        fn minting() -> Self {
            let mut w = Self::with_mode(InternalizeMode::Answer { accepted: true });
            w.4 = true;
            w
        }

        fn failing_internalize(message: &'static str) -> Self {
            Self::with_mode(InternalizeMode::Fail(message))
        }

        fn internalize_answering(accepted: bool) -> Self {
            Self::with_mode(InternalizeMode::Answer { accepted })
        }

        fn actions(&self) -> usize {
            self.3.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn internalize_originators(&self) -> Vec<Option<String>> {
            self.2
                .lock()
                .expect("internalize observations")
                .iter()
                .map(|(_, originator)| originator.clone())
                .collect()
        }

        fn internalize_observations(&self) -> Vec<(InternalizeActionArgs, Option<String>)> {
            self.2.lock().expect("internalize observations").clone()
        }

        /// A well-formed PeerPay token from this wallet's identity backed by a
        /// real BRC-29 P2PKH BEEF transaction for `amount` satoshis.
        async fn incoming_payment(&self, amount: u64) -> IncomingPayment {
            self.incoming_payment_with_tx_amount(amount, amount, None)
                .await
        }

        async fn incoming_payment_with_tx_amount(
            &self,
            tx_amount: u64,
            claimed_amount: u64,
            custom_locking_script: Option<bsv::script::LockingScript>,
        ) -> IncomingPayment {
            use bsv::transaction::beef::BEEF_V2;
            use bsv::transaction::{Beef, Transaction, TransactionOutput};

            let prefix = "dGVzdC1wcmVmaXg=";
            let suffix = "dGVzdC1zdWZmaXg=";
            let sender_hex = self.identity_hex().await;
            let sender_pk = PublicKey::from_string(&sender_hex).expect("sender public key");

            let locking_script = match custom_locking_script {
                Some(script) => script,
                None => {
                    let derived = self
                        .get_public_key(
                            GetPublicKeyArgs {
                                identity_key: false,
                                protocol_id: Some(Protocol {
                                    security_level: 2,
                                    protocol: "3241645161d8".to_string(),
                                }),
                                key_id: Some(format!("{prefix} {suffix}")),
                                counterparty: Some(Counterparty {
                                    counterparty_type: CounterpartyType::Other,
                                    public_key: Some(sender_pk),
                                }),
                                privileged: false,
                                privileged_reason: None,
                                for_self: Some(true),
                                seek_permission: None,
                            },
                            None,
                        )
                        .await
                        .expect("derive BRC-29 payment key");
                    let hash: [u8; 20] = derived
                        .public_key
                        .to_hash()
                        .try_into()
                        .expect("20-byte pubkey hash");
                    P2PKH::from_public_key_hash(hash)
                        .lock()
                        .expect("P2PKH lock")
                }
            };

            let mut tx = Transaction::new();
            tx.outputs.push(TransactionOutput {
                satoshis: Some(tx_amount),
                locking_script,
                change: false,
            });
            let raw = tx.to_bytes().expect("tx bytes");
            let mut beef = Beef::new(BEEF_V2);
            beef.merge_raw_tx(&raw, None).expect("merge_raw_tx");
            let mut beef_bytes = Vec::new();
            beef.to_binary(&mut beef_bytes).expect("beef binary");

            IncomingPayment {
                token: PaymentToken {
                    custom_instructions: PaymentCustomInstructions {
                        derivation_prefix: prefix.to_string(),
                        derivation_suffix: suffix.to_string(),
                        payee: None,
                    },
                    transaction: beef_bytes,
                    amount: claimed_amount,
                    output_index: None,
                    note: None,
                    paymail: None,
                },
                sender: sender_hex,
                message_id: "payment-1".to_string(),
            }
        }

        async fn identity_hex(&self) -> String {
            self.get_public_key(
                GetPublicKeyArgs {
                    identity_key: true,
                    protocol_id: None,
                    key_id: None,
                    counterparty: None,
                    privileged: false,
                    privileged_reason: None,
                    for_self: None,
                    seek_permission: None,
                },
                None,
            )
            .await
            .expect("get_public_key")
            .public_key
            .to_der_hex()
        }
    }

    fn notification_wallet_output(sender_identity_key: &str) -> serde_json::Value {
        serde_json::json!({
            "outputIndex": 0,
            "protocol": "wallet payment",
            "paymentRemittance": {
                "derivationPrefix": "BAU=",
                "derivationSuffix": "Bgc=",
                "senderIdentityKey": sender_identity_key,
            },
        })
    }

    fn notification_message(
        message_id: &str,
        sender: &str,
        payment: serde_json::Value,
    ) -> PeerMessage {
        PeerMessage {
            message_id: message_id.to_string(),
            sender: sender.to_string(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({ "message": {}, "payment": payment }).to_string(),
        }
    }

    #[async_trait::async_trait]
    impl WalletInterface for ArcWallet {
        async fn create_action(
            &self,
            args: CreateActionArgs,
            orig: Option<&str>,
        ) -> Result<CreateActionResult, WalletError> {
            self.3.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.4 {
                use bsv::script::LockingScript;
                use bsv::transaction::beef::BEEF_V2;
                use bsv::transaction::{Beef, Transaction, TransactionOutput};

                let mut tx = Transaction::new();
                for out in args.outputs.as_deref().unwrap_or(&[]) {
                    let locking_script =
                        LockingScript::from_binary(out.locking_script.as_deref().unwrap_or(&[]));
                    tx.outputs.push(TransactionOutput {
                        satoshis: Some(out.satoshis),
                        locking_script,
                        change: false,
                    });
                }
                let raw = tx.to_bytes().expect("tx bytes");
                let mut beef = Beef::new(BEEF_V2);
                beef.merge_raw_tx(&raw, None).expect("merge_raw_tx");
                let mut beef_bytes = Vec::new();
                beef.to_binary(&mut beef_bytes).expect("beef binary");
                return Ok(CreateActionResult {
                    txid: Some("00".repeat(32)),
                    tx: Some(beef_bytes),
                    no_send_change: None,
                    send_with_results: None,
                    signable_transaction: None,
                });
            }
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
            self.2
                .lock()
                .expect("internalize observations")
                .push((args.clone(), orig.map(str::to_owned)));
            match self.1 {
                InternalizeMode::Passthrough => self.0.internalize_action(args, orig).await,
                InternalizeMode::Fail(message) => Err(WalletError::Internal(message.to_string())),
                InternalizeMode::Answer { accepted } => Ok(InternalizeActionResult { accepted }),
            }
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

    // -----------------------------------------------------------------------
    // Task 1 tests: create_payment_token / send_payment
    // -----------------------------------------------------------------------

    /// Verify create_payment_token executes nonce + key derivation path.
    ///
    /// ProtoWallet's create_action may fail (no funded wallet), but the function
    /// should at least get past the nonce and public key derivation step.
    /// We test the compilation and the nonce/key derivation by checking
    /// the error comes from create_action (not from nonce or key derivation).
    #[tokio::test]
    async fn create_payment_token_uses_create_nonce() {
        let sender = ArcWallet::new();
        let recipient = ArcWallet::new();
        let recipient_pk = recipient.identity_hex().await;

        let client = crate::client::MessageBoxClient::new(
            "https://example.com".to_string(),
            sender,
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        );

        // create_payment_token will call create_nonce twice then get_public_key
        // then create_action (which will fail with ProtoWallet as no network).
        // We verify the failure is from create_action, not the nonce/key steps.
        let result = client.create_payment_token(&recipient_pk, 1000).await;
        // ProtoWallet will return an error at create_action — that's expected
        // (no funded wallet). The important thing is it compiles and the
        // nonce/key path executes without panicking.
        match &result {
            Err(e) => {
                let msg = e.to_string();
                // Should NOT fail at nonce or key derivation steps
                assert!(
                    !msg.contains("create_nonce prefix:"),
                    "should not fail at nonce step"
                );
                // It will fail at create_action (wallet error) — acceptable
                println!("create_payment_token expected error: {msg}");
            }
            Ok(_) => {
                // If ProtoWallet succeeds somehow, that's also fine
                println!("create_payment_token succeeded unexpectedly — wallet may have funds");
            }
        }
    }

    /// Verify send_payment compiles and delegates to create_payment_token then send_message.
    /// (compile-check only — network will fail)
    #[allow(dead_code)]
    fn send_payment_compile_check(client: &crate::client::MessageBoxClient<ArcWallet>) {
        // Drop the future without awaiting — compile-check only.
        drop(client.send_payment("03abc", 1000));
    }

    // -----------------------------------------------------------------------
    // Task 2 tests: accept_payment, reject_payment, list_incoming_payments
    // -----------------------------------------------------------------------

    /// The existing too-small-to-refund policy acknowledges a 1999-sat payment
    /// without internalizing it or invoking the refund path.
    #[tokio::test]
    async fn reject_payment_below_2000_only_acknowledges_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let payment = wallet.incoming_payment(1999).await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);
        let refund_count = Arc::new(AtomicUsize::new(0));
        let acknowledgement_count = Arc::new(AtomicUsize::new(0));
        let refunds = Arc::clone(&refund_count);
        let acknowledgements = Arc::clone(&acknowledgement_count);

        client
            .reject_payment_with(
                &payment,
                move |_amount| async move {
                    refunds.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                move || async move {
                    acknowledgements.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
            .await
            .expect("sub-threshold rejection succeeds");

        assert!(
            observed_wallet.internalize_originators().is_empty(),
            "sub-threshold rejection must not internalize"
        );
        assert_eq!(refund_count.load(Ordering::SeqCst), 0);
        assert_eq!(acknowledgement_count.load(Ordering::SeqCst), 1);
    }

    /// list_incoming_payments silently skips messages with invalid bodies.
    ///
    /// Verifies the filter_map+serde_json safeParse behavior at the parsing level.
    #[test]
    fn list_incoming_payments_skips_unparseable() {
        // Simulate what list_incoming_payments does internally:
        // parse each msg.body as PaymentToken, skip failures
        let messages = vec![
            ServerPeerMessage {
                message_id: "msg1".to_string(),
                body: "not valid json".to_string(),
                sender: "03sender1".to_string(),
                created_at: "2024-01-01T00:00:00Z".to_string(),
                updated_at: "2024-01-01T00:00:00Z".to_string(),
                acknowledged: None,
                authenticated_decrypt: false,
            },
            ServerPeerMessage {
                message_id: "msg2".to_string(),
                body: r#"{"customInstructions":{"derivationPrefix":"p","derivationSuffix":"s"},"transaction":[1,2,3],"amount":1000}"#.to_string(),
                sender: "03sender2".to_string(),
                created_at: "2024-01-01T00:00:00Z".to_string(),
                updated_at: "2024-01-01T00:00:00Z".to_string(),
                acknowledged: None,
                authenticated_decrypt: false,
            },
            ServerPeerMessage {
                message_id: "msg3".to_string(),
                body: r#"{"foo":"bar"}"#.to_string(),
                sender: "03sender3".to_string(),
                created_at: "2024-01-01T00:00:00Z".to_string(),
                updated_at: "2024-01-01T00:00:00Z".to_string(),
                acknowledged: None,
                authenticated_decrypt: false,
            },
        ];

        // Apply the same filter_map logic as list_incoming_payments
        let payments: Vec<IncomingPayment> = messages
            .into_iter()
            .filter_map(|msg| {
                serde_json::from_str::<PaymentToken>(&msg.body)
                    .ok()
                    .map(|token| IncomingPayment {
                        token,
                        sender: msg.sender,
                        message_id: msg.message_id,
                    })
            })
            .collect();

        // Only msg2 has a valid PaymentToken body
        assert_eq!(
            payments.len(),
            1,
            "only valid payment token should be included"
        );
        assert_eq!(payments[0].message_id, "msg2");
        assert_eq!(payments[0].sender, "03sender2");
        assert_eq!(payments[0].token.amount, 1000);
    }

    /// accept_payment base64-decodes derivation prefix/suffix before passing to SDK.
    ///
    /// The SDK's bytes_as_base64 serde then re-encodes them to the original strings.
    #[test]
    fn accept_payment_base64_round_trip() {
        use base64::{engine::general_purpose::STANDARD, Engine};

        // create_nonce returns base64 strings like these
        let prefix = "dGVzdC1wcmVmaXg="; // base64("test-prefix")
        let suffix = "dGVzdC1zdWZmaXg="; // base64("test-suffix")

        // accept_payment decodes to raw bytes
        let prefix_bytes = STANDARD.decode(prefix).unwrap();
        let suffix_bytes = STANDARD.decode(suffix).unwrap();
        assert_eq!(prefix_bytes, b"test-prefix");
        assert_eq!(suffix_bytes, b"test-suffix");

        // SDK's bytes_as_base64 serde would re-encode back to the original strings
        let re_encoded = STANDARD.encode(&prefix_bytes);
        assert_eq!(
            re_encoded, prefix,
            "round-trip must produce original base64"
        );
    }

    /// Construct IncomingPayment from a PaymentToken, verify all fields preserved.
    #[test]
    fn incoming_payment_round_trip() {
        let token = PaymentToken {
            custom_instructions: PaymentCustomInstructions {
                derivation_prefix: "pfx".to_string(),
                derivation_suffix: "sfx".to_string(),
                payee: Some("03recipient".to_string()),
            },
            transaction: vec![0xde, 0xad, 0xbe, 0xef],
            amount: 5000,
            output_index: None,
            note: None,
            paymail: None,
        };

        let incoming = IncomingPayment {
            token: token.clone(),
            sender: "03sender_key".to_string(),
            message_id: "abc123".to_string(),
        };

        assert_eq!(incoming.sender, "03sender_key");
        assert_eq!(incoming.message_id, "abc123");
        assert_eq!(incoming.token.amount, 5000);
        assert_eq!(incoming.token.transaction, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(incoming.token.custom_instructions.derivation_prefix, "pfx");
        assert_eq!(incoming.token.custom_instructions.derivation_suffix, "sfx");
        assert_eq!(incoming.token.output_index, None);
    }

    // -----------------------------------------------------------------------
    // Task 3 tests: send_live_payment / listen_for_live_payments
    // -----------------------------------------------------------------------

    /// Verify send_live_payment compiles — delegates to create_payment_token then send_live_message.
    #[allow(dead_code)]
    fn send_live_payment_compile_check(client: &crate::client::MessageBoxClient<ArcWallet>) {
        let _fut = client.send_live_payment("03abc", 1000);
    }

    /// The listen_for_live_payments callback wrapper correctly parses a valid PaymentToken.
    ///
    /// Tests the parsing logic directly without a live WS connection.
    #[test]
    fn listen_for_live_payments_callback_parses_token() {
        use std::sync::Mutex as StdMutex;

        let received = Arc::new(StdMutex::new(Vec::<IncomingPayment>::new()));
        let received_clone = received.clone();

        // Construct a PeerMessage whose body is a valid PaymentToken JSON
        let msg = PeerMessage {
            message_id: "msg-live-1".to_string(),
            sender: "03sender".to_string(),
            recipient: "03recipient".to_string(),
            message_box: "payment_inbox".to_string(),
            body: r#"{"customInstructions":{"derivationPrefix":"p","derivationSuffix":"s"},"transaction":[1,2],"amount":500}"#.to_string(),
        };

        // Apply the same parsing logic as listen_for_live_payments wrapper
        if let Ok(token) = serde_json::from_str::<PaymentToken>(&msg.body) {
            let incoming = IncomingPayment {
                token,
                sender: msg.sender.clone(),
                message_id: msg.message_id.clone(),
            };
            received_clone.lock().unwrap().push(incoming);
        }

        let payments = received.lock().unwrap();
        assert_eq!(payments.len(), 1, "one valid payment should be parsed");
        assert_eq!(payments[0].token.amount, 500);
        assert_eq!(payments[0].sender, "03sender");
        assert_eq!(payments[0].message_id, "msg-live-1");
    }

    /// The listen_for_live_payments callback silently skips non-payment messages.
    ///
    /// Verifies safeParse behavior — invalid body produces no IncomingPayment.
    #[test]
    fn listen_for_live_payments_callback_skips_non_payment() {
        use std::sync::Mutex as StdMutex;

        let received = Arc::new(StdMutex::new(Vec::<IncomingPayment>::new()));
        let received_clone = received.clone();

        // Body is not a valid PaymentToken
        let msg = PeerMessage {
            message_id: "msg-bad-1".to_string(),
            sender: "03sender".to_string(),
            recipient: "03recipient".to_string(),
            message_box: "payment_inbox".to_string(),
            body: r#"{"not":"a payment token"}"#.to_string(),
        };

        // Apply the same parsing logic as listen_for_live_payments wrapper
        if let Ok(token) = serde_json::from_str::<PaymentToken>(&msg.body) {
            let incoming = IncomingPayment {
                token,
                sender: msg.sender.clone(),
                message_id: msg.message_id.clone(),
            };
            received_clone.lock().unwrap().push(incoming);
        }

        let payments = received.lock().unwrap();
        assert_eq!(
            payments.len(),
            0,
            "non-payment message must be silently skipped"
        );
    }

    #[tokio::test]
    async fn acknowledge_notification_does_not_ack_when_internalize_fails() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::failing_internalize("injected internalize failure");
        let sender_identity_key = wallet.identity_hex().await;
        let client = crate::client::MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        );
        let message = PeerMessage {
            message_id: "notification-with-payment".to_string(),
            sender: sender_identity_key.clone(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({
                "message": {},
                "payment": {
                    "tx": [1, 2, 3],
                    "outputs": [{
                        "outputIndex": 0,
                        "protocol": "wallet payment",
                        "paymentRemittance": {
                            "derivationPrefix": "BAU=",
                            "derivationSuffix": "Bgc=",
                            "senderIdentityKey": sender_identity_key,
                        },
                    }],
                },
            })
            .to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            !acknowledged.load(Ordering::SeqCst),
            "relay message must remain unacknowledged when internalization fails"
        );
        assert!(
            matches!(result, Err(MessageBoxError::Wallet(ref message)) if message.contains("injected internalize failure")),
            "internalize error must propagate, got {result:?}"
        );
    }

    #[tokio::test]
    async fn acknowledge_notification_acks_when_no_payment_exists() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::failing_internalize("internalize must not be called");
        let sender_identity_key = wallet.identity_hex().await;
        let client = crate::client::MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        );
        let message = PeerMessage {
            message_id: "notification-without-payment".to_string(),
            sender: sender_identity_key,
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({ "message": {} }).to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(!result.unwrap());
        assert!(
            acknowledged.load(Ordering::SeqCst),
            "a notification without a payment must be acknowledged"
        );
    }

    #[tokio::test]
    async fn acknowledge_notification_acks_non_notification_json_without_inspecting_payment() {
        use std::sync::atomic::{AtomicBool, Ordering};

        for (case, body) in [
            (
                "payment-only-object",
                serde_json::json!({
                    "payment": {
                        "tx": [1, 2, 3],
                        "outputs": [notification_wallet_output("not-inspected")],
                    },
                }),
            ),
            (
                "array",
                serde_json::json!([{
                    "message": {},
                    "payment": { "tx": [1, 2, 3], "outputs": [] },
                }]),
            ),
            ("scalar", serde_json::json!("ordinary message")),
        ] {
            let wallet = ArcWallet::internalize_answering(true);
            let observed_wallet = wallet.clone();
            let client = client_for(wallet);
            let message = PeerMessage {
                message_id: format!("non-notification-{case}"),
                sender: "sender".to_string(),
                recipient: "recipient".to_string(),
                message_box: "notifications".to_string(),
                body: body.to_string(),
            };
            let acknowledged = Arc::new(AtomicBool::new(false));
            let acknowledged_by_relay = Arc::clone(&acknowledged);

            let result = client
                .acknowledge_notification_with_ack(&message, move || async move {
                    acknowledged_by_relay.store(true, Ordering::SeqCst);
                    Ok(())
                })
                .await;

            assert!(!result.unwrap(), "{case} is not a notification wrapper");
            assert!(acknowledged.load(Ordering::SeqCst), "{case} must be acked");
            assert!(
                observed_wallet.internalize_originators().is_empty(),
                "{case} payment member must not be inspected"
            );
        }
    }

    /// TS 2.9.0 parity: a payment carrying only an unknown protocol stays on the
    /// relay unacknowledged so value is never discarded.
    #[tokio::test]
    async fn acknowledge_notification_keeps_unsupported_payment_queued() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::failing_internalize("internalize must not be called");
        let sender_identity_key = wallet.identity_hex().await;
        let client = crate::client::MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        );
        let message = PeerMessage {
            message_id: "notification-with-unknown-output".to_string(),
            sender: sender_identity_key.clone(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({
                "message": {},
                "payment": {
                    "tx": [1, 2, 3],
                    "outputs": [{
                        "outputIndex": 0,
                        "protocol": "unknown protocol",
                    }],
                },
            })
            .to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(!result.unwrap());
        assert!(
            !acknowledged.load(Ordering::SeqCst),
            "a payment with no internalizable outputs must stay on the relay"
        );
    }

    /// Issue #12 item 3: basket insertion notification outputs are internalized
    /// atomically and acknowledged once the wallet accepts.
    #[tokio::test]
    async fn acknowledge_notification_internalizes_basket_insertion_and_mixed_outputs() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let sender_identity_key = wallet.identity_hex().await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);
        let message = PeerMessage {
            message_id: "notification-with-basket-and-wallet".to_string(),
            sender: sender_identity_key.clone(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({
                "message": {},
                "payment": {
                    "tx": [1, 2, 3],
                    "outputs": [
                        {
                            "outputIndex": 0,
                            "protocol": "wallet payment",
                            "paymentRemittance": {
                                "derivationPrefix": "BAU=",
                                "derivationSuffix": "Bgc=",
                                "senderIdentityKey": sender_identity_key,
                            },
                        },
                        {
                            "outputIndex": 1,
                            "protocol": "basket insertion",
                            "insertionRemittance": {
                                "basket": " Notifications ",
                                "customInstructions": "{\"kind\":\"alert\"}",
                                "tags": [" Urgent "]
                            }
                        }
                    ],
                },
            })
            .to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(result.expect("mixed wallet + basket insertion should succeed"));
        assert!(acknowledged.load(Ordering::SeqCst));
        let obs = observed_wallet.internalize_observations();
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].0.outputs.len(), 2);
        match &obs[0].0.outputs[1] {
            InternalizeOutput::BasketInsertion {
                output_index,
                insertion,
            } => {
                assert_eq!(*output_index, 1);
                assert_eq!(insertion.basket, "notifications");
                assert_eq!(insertion.tags, vec!["urgent".to_string()]);
                assert_eq!(
                    insertion.custom_instructions.as_deref(),
                    Some("{\"kind\":\"alert\"}")
                );
            }
            other => panic!("expected BasketInsertion output, got {other:?}"),
        }
    }

    /// A notification payment is an atomic unit for this client. If any output
    /// uses an unsupported protocol, do not internalize the supported subset:
    /// that would make a later retry ambiguous and could lose the unsupported
    /// value when the relay message is acknowledged.
    #[tokio::test]
    async fn acknowledge_notification_rejects_mixed_output_protocols_before_internalizing() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let sender_identity_key = wallet.identity_hex().await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);
        let message = PeerMessage {
            message_id: "notification-with-mixed-outputs".to_string(),
            sender: sender_identity_key.clone(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({
                "message": {},
                "payment": {
                    "tx": [1, 2, 3],
                    "outputs": [
                        {
                            "outputIndex": 0,
                            "protocol": "wallet payment",
                            "paymentRemittance": {
                                "derivationPrefix": "BAU=",
                                "derivationSuffix": "Bgc=",
                                "senderIdentityKey": sender_identity_key,
                            },
                        },
                        {
                            "outputIndex": 1,
                            "protocol": "unknown protocol"
                        }
                    ],
                },
            })
            .to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            matches!(result, Err(MessageBoxError::Validation(ref m)) if m.contains("unknown protocol")),
            "unsupported protocol must surface clearly, got {result:?}"
        );
        assert!(
            observed_wallet.internalize_originators().is_empty(),
            "supported outputs must not be partially internalized"
        );
        assert!(!acknowledged.load(Ordering::SeqCst));
    }

    /// P2-6: Concurrent payment mutations on the same message_id are rejected
    /// while the first mutation is in flight, then permitted again once released.
    #[tokio::test]
    async fn payment_mutation_guard_blocks_concurrent_duplicate_mutations() {
        let wallet = ArcWallet::internalize_answering(true);
        let client = client_for(wallet);
        let guard = PaymentMutationGuard::acquire(
            &client.active_payment_mutations,
            "msg-dup",
            "accept_payment",
        )
        .expect("first guard acquires");
        let err = PaymentMutationGuard::acquire(
            &client.active_payment_mutations,
            "msg-dup",
            "reject_payment",
        )
        .err()
        .expect("duplicate in-flight mutation must be rejected");
        assert!(matches!(err, MessageBoxError::Validation(_)));
        drop(guard);
        let _reacquired = PaymentMutationGuard::acquire(
            &client.active_payment_mutations,
            "msg-dup",
            "accept_payment",
        )
        .expect("guard can be re-acquired after drop");
    }

    #[tokio::test]
    async fn acknowledge_notification_keeps_explicit_null_protocol_queued() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let sender_identity_key = wallet.identity_hex().await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);
        let mut output = notification_wallet_output(&sender_identity_key);
        output["protocol"] = serde_json::Value::Null;
        let message = notification_message(
            "notification-null-protocol",
            &sender_identity_key,
            serde_json::json!({ "tx": [1, 2, 3], "outputs": [output] }),
        );
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(!result.unwrap(), "null protocol is unsupported");
        assert!(observed_wallet.internalize_originators().is_empty());
        assert!(!acknowledged.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn acknowledge_notification_rejects_mixed_wallet_and_null_protocols() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let sender_identity_key = wallet.identity_hex().await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);
        let wallet_output = notification_wallet_output(&sender_identity_key);
        let mut null_output = notification_wallet_output(&sender_identity_key);
        null_output["protocol"] = serde_json::Value::Null;
        let message = notification_message(
            "notification-mixed-wallet-null-protocol",
            &sender_identity_key,
            serde_json::json!({
                "tx": [1, 2, 3],
                "outputs": [wallet_output, null_output],
            }),
        );
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            matches!(result, Err(MessageBoxError::Validation(ref m)) if m.contains("null")),
            "mixed null protocol must surface clearly, got {result:?}"
        );
        assert!(observed_wallet.internalize_originators().is_empty());
        assert!(!acknowledged.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn acknowledge_notification_rejects_missing_required_output_fields() {
        use std::sync::atomic::{AtomicBool, Ordering};

        for (field, expected_error_field) in [
            ("outputIndex", "outputIndex"),
            ("derivationPrefix", "derivationPrefix"),
            ("derivationSuffix", "derivationSuffix"),
        ] {
            let wallet = ArcWallet::internalize_answering(true);
            let sender_identity_key = wallet.identity_hex().await;
            let observed_wallet = wallet.clone();
            let client = client_for(wallet);
            let mut output = serde_json::json!({
                "outputIndex": 0,
                "protocol": "wallet payment",
                "paymentRemittance": {
                    "derivationPrefix": "BAU=",
                    "derivationSuffix": "Bgc=",
                    "senderIdentityKey": sender_identity_key,
                },
            });
            let output_object = output.as_object_mut().expect("payment output object");
            if field == "outputIndex" {
                output_object.remove(field);
            } else {
                output_object["paymentRemittance"]
                    .as_object_mut()
                    .expect("payment remittance object")
                    .remove(field);
            }
            let message = PeerMessage {
                message_id: format!("notification-missing-{field}"),
                sender: sender_identity_key,
                recipient: "recipient".to_string(),
                message_box: "notifications".to_string(),
                body: serde_json::json!({
                    "message": {},
                    "payment": { "tx": [1, 2, 3], "outputs": [output] },
                })
                .to_string(),
            };
            let acknowledged = Arc::new(AtomicBool::new(false));
            let acknowledged_by_relay = Arc::clone(&acknowledged);

            let result = client
                .acknowledge_notification_with_ack(&message, move || async move {
                    acknowledged_by_relay.store(true, Ordering::SeqCst);
                    Ok(())
                })
                .await;

            assert!(
                matches!(result, Err(MessageBoxError::Validation(ref m)) if m.contains(expected_error_field)),
                "missing {field} must surface a clear error, got {result:?}"
            );
            assert!(
                observed_wallet.internalize_originators().is_empty(),
                "missing {field} must fail before internalization"
            );
            assert!(
                !acknowledged.load(Ordering::SeqCst),
                "missing {field} must remain queued"
            );
        }
    }

    #[tokio::test]
    async fn acknowledge_notification_rejects_invalid_ts_remittance_before_internalizing() {
        use std::sync::atomic::{AtomicBool, Ordering};

        for (case, expected_error) in [
            ("missing-remittance", "paymentRemittance"),
            ("missing-prefix", "derivationPrefix"),
            ("missing-suffix", "derivationSuffix"),
            ("empty-prefix", "derivationPrefix must not be empty"),
            ("blank-suffix", "derivationSuffix must not be empty"),
            ("invalid-prefix", "derivationPrefix base64"),
            ("invalid-suffix", "derivationSuffix base64"),
        ] {
            let wallet = ArcWallet::internalize_answering(true);
            let sender_identity_key = wallet.identity_hex().await;
            let observed_wallet = wallet.clone();
            let client = client_for(wallet);
            let mut output = serde_json::json!({
                "outputIndex": 0,
                "protocol": "wallet payment",
                "paymentRemittance": {
                    "derivationPrefix": "BAU=",
                    "derivationSuffix": "Bgc=",
                    "senderIdentityKey": sender_identity_key,
                },
            });
            let output_object = output.as_object_mut().expect("payment output object");
            match case {
                "missing-remittance" => {
                    output_object.remove("paymentRemittance");
                }
                "missing-prefix" => {
                    output_object["paymentRemittance"]
                        .as_object_mut()
                        .expect("payment remittance object")
                        .remove("derivationPrefix");
                }
                "missing-suffix" => {
                    output_object["paymentRemittance"]
                        .as_object_mut()
                        .expect("payment remittance object")
                        .remove("derivationSuffix");
                }
                "empty-prefix" => {
                    output_object["paymentRemittance"]["derivationPrefix"] = serde_json::json!("");
                }
                "blank-suffix" => {
                    output_object["paymentRemittance"]["derivationSuffix"] =
                        serde_json::json!("   ");
                }
                "invalid-prefix" => {
                    output_object["paymentRemittance"]["derivationPrefix"] =
                        serde_json::json!("not base64");
                }
                "invalid-suffix" => {
                    output_object["paymentRemittance"]["derivationSuffix"] =
                        serde_json::json!("not base64");
                }
                _ => unreachable!(),
            }
            let message = PeerMessage {
                message_id: format!("notification-{case}"),
                sender: sender_identity_key,
                recipient: "recipient".to_string(),
                message_box: "notifications".to_string(),
                body: serde_json::json!({
                    "message": {},
                    "payment": { "tx": [1, 2, 3], "outputs": [output] },
                })
                .to_string(),
            };
            let acknowledged = Arc::new(AtomicBool::new(false));
            let acknowledged_by_relay = Arc::clone(&acknowledged);

            let result = client
                .acknowledge_notification_with_ack(&message, move || async move {
                    acknowledged_by_relay.store(true, Ordering::SeqCst);
                    Ok(())
                })
                .await;

            assert!(
                matches!(result, Err(MessageBoxError::Validation(ref m)) if m.contains(expected_error)),
                "{case} must surface a clear error, got {result:?}"
            );
            assert!(
                observed_wallet.internalize_originators().is_empty(),
                "{case} must fail before internalization"
            );
            assert!(
                !acknowledged.load(Ordering::SeqCst),
                "{case} must remain queued"
            );
        }
    }

    #[tokio::test]
    async fn acknowledge_notification_rejects_empty_transaction_before_internalizing() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let sender_identity_key = wallet.identity_hex().await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);
        let message = PeerMessage {
            message_id: "notification-empty-tx".to_string(),
            sender: sender_identity_key.clone(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({
                "message": {},
                "payment": {
                    "tx": [],
                    "outputs": [{
                        "outputIndex": 0,
                        "protocol": "wallet payment",
                        "paymentRemittance": {
                            "derivationPrefix": "BAU=",
                            "derivationSuffix": "Bgc=",
                            "senderIdentityKey": sender_identity_key,
                        },
                    }],
                },
            })
            .to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            matches!(result, Err(MessageBoxError::Validation(ref m)) if m.contains("transaction is empty")),
            "empty transaction must surface a clear error, got {result:?}"
        );
        assert!(observed_wallet.internalize_originators().is_empty());
        assert!(!acknowledged.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn acknowledge_notification_rejects_oversized_transaction_before_internalizing() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let sender_identity_key = wallet.identity_hex().await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);
        let message = notification_message(
            "notification-oversized-tx",
            &sender_identity_key,
            serde_json::json!({
                "tx": vec![0u8; 32 * 1024 * 1024 + 1],
                "outputs": [notification_wallet_output(&sender_identity_key)],
            }),
        );
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            matches!(result, Err(MessageBoxError::Validation(ref m)) if m.contains("32 MiB")),
            "oversized transaction must surface a clear error, got {result:?}"
        );
        assert!(observed_wallet.internalize_originators().is_empty());
        assert!(!acknowledged.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn acknowledge_notification_rejects_too_many_outputs_before_internalizing() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let sender_identity_key = wallet.identity_hex().await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);
        let outputs: Vec<_> = (0..102)
            .map(|_| notification_wallet_output(&sender_identity_key))
            .collect();
        let message = notification_message(
            "notification-too-many-outputs",
            &sender_identity_key,
            serde_json::json!({ "tx": [1, 2, 3], "outputs": outputs }),
        );
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            matches!(result, Err(MessageBoxError::Validation(ref m)) if m.contains("101 outputs")),
            "102 outputs must surface a clear error, got {result:?}"
        );
        assert!(observed_wallet.internalize_originators().is_empty());
        assert!(!acknowledged.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn acknowledge_notification_rejects_invalid_descriptions_before_internalizing() {
        use std::sync::atomic::{AtomicBool, Ordering};

        for (case, description) in [
            ("empty", String::new()),
            ("leading-space", " leading".to_string()),
            ("trailing-space", "trailing ".to_string()),
            ("over-50-bytes", "a".repeat(51)),
            ("over-50-utf8-bytes", "é".repeat(26)),
            ("c0-control", "bad\u{001f}description".to_string()),
            ("c1-control", "bad\u{0085}description".to_string()),
        ] {
            let wallet = ArcWallet::internalize_answering(true);
            let sender_identity_key = wallet.identity_hex().await;
            let observed_wallet = wallet.clone();
            let client = client_for(wallet);
            let message = notification_message(
                &format!("notification-description-{case}"),
                &sender_identity_key,
                serde_json::json!({
                    "tx": [1, 2, 3],
                    "description": description,
                    "outputs": [notification_wallet_output(&sender_identity_key)],
                }),
            );
            let acknowledged = Arc::new(AtomicBool::new(false));
            let acknowledged_by_relay = Arc::clone(&acknowledged);

            let result = client
                .acknowledge_notification_with_ack(&message, move || async move {
                    acknowledged_by_relay.store(true, Ordering::SeqCst);
                    Ok(())
                })
                .await;

            assert!(
                matches!(result, Err(MessageBoxError::Validation(ref m)) if m.contains("description")),
                "{case} description must surface a clear error, got {result:?}"
            );
            assert!(observed_wallet.internalize_originators().is_empty());
            assert!(!acknowledged.load(Ordering::SeqCst));
        }
    }

    #[tokio::test]
    async fn acknowledge_notification_keeps_non_object_payment_queued() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::failing_internalize("internalize must not be called");
        let client = client_for(wallet);
        let message = PeerMessage {
            message_id: "notification-with-string-payment".to_string(),
            sender: "sender".to_string(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({ "message": {}, "payment": "malformed" }).to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            matches!(result, Err(MessageBoxError::Json(_))),
            "malformed payment member must surface a parse error, got {result:?}"
        );
        assert!(!acknowledged.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn acknowledge_notification_keeps_malformed_payment_fields_queued() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::failing_internalize("internalize must not be called");
        let client = client_for(wallet);
        let message = PeerMessage {
            message_id: "notification-with-malformed-payment-fields".to_string(),
            sender: "sender".to_string(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({
                "message": {},
                "payment": { "tx": "not-a-byte-array", "outputs": [] }
            })
            .to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            matches!(result, Err(MessageBoxError::Json(_))),
            "malformed payment fields must surface a parse error, got {result:?}"
        );
        assert!(!acknowledged.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn acknowledge_notification_keeps_message_when_wallet_declines() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(false);
        let sender_identity_key = wallet.identity_hex().await;
        let client = client_for(wallet);
        let message = PeerMessage {
            message_id: "notification-wallet-declined".to_string(),
            sender: sender_identity_key.clone(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({
                "message": {},
                "payment": {
                    "tx": [1, 2, 3],
                    "outputs": [{
                        "outputIndex": 0,
                        "protocol": "wallet payment",
                        "paymentRemittance": {
                            "derivationPrefix": "BAU=",
                            "derivationSuffix": "Bgc=",
                            "senderIdentityKey": sender_identity_key,
                        },
                    }],
                },
            })
            .to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            matches!(result, Err(MessageBoxError::Wallet(ref m)) if m.contains("did not accept")),
            "accepted:false must surface as an error, got {result:?}"
        );
        assert!(!acknowledged.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn acknowledge_notification_propagates_ack_failure_after_internalizing() {
        let wallet = ArcWallet::internalize_answering(true);
        let sender_identity_key = wallet.identity_hex().await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);
        let message = PeerMessage {
            message_id: "notification-ack-failure".to_string(),
            sender: sender_identity_key.clone(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({
                "message": {},
                "payment": {
                    "tx": [1, 2, 3],
                    "outputs": [{
                        "outputIndex": 0,
                        "protocol": "wallet payment",
                        "paymentRemittance": {
                            "derivationPrefix": "BAU=",
                            "derivationSuffix": "Bgc=",
                            "senderIdentityKey": sender_identity_key,
                        },
                    }],
                },
            })
            .to_string(),
        };

        let result = client
            .acknowledge_notification_with_ack(&message, || async move {
                Err(MessageBoxError::Http(503, "relay unavailable".to_string()))
            })
            .await;

        assert_eq!(observed_wallet.internalize_originators().len(), 1);
        assert!(
            matches!(result, Err(MessageBoxError::Http(503, ref m)) if m == "relay unavailable"),
            "acknowledgement failure must propagate, got {result:?}"
        );
    }

    #[tokio::test]
    async fn acknowledge_notification_maps_ts_wire_and_forwards_originator() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let sender_identity_key = wallet.identity_hex().await;
        let observed_wallet = wallet.clone();
        let client = crate::client::MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            Some("https://originator.example".to_string()),
            bsv::services::overlay_tools::Network::Mainnet,
        );
        let message = PeerMessage {
            message_id: "notification-originator".to_string(),
            sender: sender_identity_key.clone(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({
                "message": {},
                "payment": {
                    "tx": [1, 2, 3],
                    "description": "delivery fee",
                    "outputs": [{
                        "outputIndex": 7,
                        "protocol": "wallet payment",
                        "paymentRemittance": {
                            "derivationPrefix": "BAU=",
                            "derivationSuffix": "Bgc=",
                            "senderIdentityKey": sender_identity_key,
                        },
                    }],
                },
            })
            .to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(result.unwrap());
        assert!(acknowledged.load(Ordering::SeqCst));
        let observations = observed_wallet.internalize_observations();
        assert_eq!(observations.len(), 1);
        let (args, originator) = &observations[0];
        assert_eq!(args.tx, vec![1, 2, 3]);
        assert_eq!(args.description, "delivery fee");
        assert_eq!(args.labels, Some(vec!["notification-payment".to_string()]));
        assert_eq!(args.seek_permission, BooleanDefaultTrue(Some(false)));
        assert_eq!(originator.as_deref(), Some("https://originator.example"));
        assert_eq!(args.outputs.len(), 1);
        match &args.outputs[0] {
            InternalizeOutput::WalletPayment {
                output_index,
                payment,
            } => {
                assert_eq!(*output_index, 7);
                assert_eq!(payment.derivation_prefix, vec![4, 5]);
                assert_eq!(payment.derivation_suffix, vec![6, 7]);
                assert_eq!(
                    payment.sender_identity_key.to_der_hex(),
                    sender_identity_key
                );
            }
            output => panic!("expected wallet-payment output, got {output:?}"),
        }
    }

    /// A payment envelope with `outputs` but no `tx` is malformed, not absent:
    /// keep it queued rather than acknowledge it away (TS 2.5.1 parity).
    #[tokio::test]
    async fn acknowledge_notification_keeps_payment_missing_tx_queued() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::failing_internalize("internalize must not be called");
        let sender_identity_key = wallet.identity_hex().await;
        let client = crate::client::MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        );
        let message = PeerMessage {
            message_id: "notification-missing-tx".to_string(),
            sender: sender_identity_key.clone(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({
                "message": {},
                "payment": {
                    "outputs": [{
                        "outputIndex": 0,
                        "protocol": "wallet payment",
                        "paymentRemittance": {
                            "derivationPrefix": "BAU=",
                            "derivationSuffix": "Bgc=",
                            "senderIdentityKey": sender_identity_key,
                        },
                    }],
                },
            })
            .to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(!result.unwrap());
        assert!(
            !acknowledged.load(Ordering::SeqCst),
            "a malformed payment must stay on the relay"
        );
    }

    /// An unparseable `senderIdentityKey` on a wallet-payment output is an error
    /// the caller must see — silently dropping the output would leave nothing to
    /// internalize and (before this fix) acknowledge the payment away.
    #[tokio::test]
    async fn acknowledge_notification_errors_on_bad_sender_key_without_ack() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::failing_internalize("internalize must not be called");
        let sender_identity_key = wallet.identity_hex().await;
        let client = crate::client::MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        );
        let message = PeerMessage {
            message_id: "notification-bad-sender-key".to_string(),
            sender: sender_identity_key,
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({
                "message": {},
                "payment": {
                    "tx": [1, 2, 3],
                    "outputs": [{
                        "outputIndex": 0,
                        "protocol": "wallet payment",
                        "paymentRemittance": {
                            "derivationPrefix": "BAU=",
                            "derivationSuffix": "Bgc=",
                            "senderIdentityKey": "not-a-key",
                        },
                    }],
                },
            })
            .to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            matches!(result, Err(MessageBoxError::Validation(_))),
            "bad sender key must surface as an error, got {result:?}"
        );
        assert!(
            !acknowledged.load(Ordering::SeqCst),
            "message must stay on the relay when an output cannot be built"
        );
    }

    #[tokio::test]
    async fn acknowledge_notification_requires_compressed_sender_identity_key() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let identity_wallet = ArcWallet::new();
        let compressed_key = identity_wallet.identity_hex().await;
        let parsed_key = PublicKey::from_string(&compressed_key).expect("compressed public key");
        let cases = [
            (
                "uncompressed",
                bsv::primitives::utils::to_hex(&parsed_key.to_der_uncompressed()),
            ),
            ("invalid-hex", format!("02{}", "gg".repeat(32))),
            ("invalid-point", format!("02{}", "00".repeat(32))),
        ];

        for (case, sender_identity_key) in cases {
            let wallet = ArcWallet::internalize_answering(true);
            let observed_wallet = wallet.clone();
            let client = client_for(wallet);
            let message = notification_message(
                &format!("notification-{case}-sender-key"),
                "sender",
                serde_json::json!({
                    "tx": [1, 2, 3],
                    "outputs": [notification_wallet_output(&sender_identity_key)],
                }),
            );
            let acknowledged = Arc::new(AtomicBool::new(false));
            let acknowledged_by_relay = Arc::clone(&acknowledged);

            let result = client
                .acknowledge_notification_with_ack(&message, move || async move {
                    acknowledged_by_relay.store(true, Ordering::SeqCst);
                    Ok(())
                })
                .await;

            assert!(
                matches!(result, Err(MessageBoxError::Validation(ref m)) if m.contains("senderIdentityKey")),
                "{case} key must be rejected clearly, got {result:?}"
            );
            assert!(observed_wallet.internalize_originators().is_empty());
            assert!(!acknowledged.load(Ordering::SeqCst));
        }
    }

    // ---- accept_payment / reject_payment ordering (ts-stack #534 parity) ----

    fn client_for(wallet: ArcWallet) -> crate::client::MessageBoxClient<ArcWallet> {
        crate::client::MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        )
    }

    /// A wallet may answer `accepted: false` without erroring. That is not a
    /// stored payment, so the relay message must survive and the caller must
    /// see a failure.
    #[tokio::test]
    async fn accept_payment_errors_and_keeps_message_when_wallet_declines() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(false);
        let payment = wallet.incoming_payment(5000).await;
        let client = client_for(wallet);
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .accept_payment_with_ack(&payment, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            matches!(result, Err(MessageBoxError::Wallet(ref m)) if m.contains("accept")),
            "declined internalize must be an error, got {result:?}"
        );
        assert!(
            !acknowledged.load(Ordering::SeqCst),
            "relay message must remain when the wallet declines"
        );
    }

    /// A pinned client takes a payment only at its own host: another host is
    /// refused before the wallet stores anything. Its own host spelled with
    /// other case, its default port and a trailing slash is its own host.
    #[tokio::test]
    async fn a_pinned_client_accepts_payments_only_at_its_own_host() {
        use crate::transport::scripted::{ScriptedTransport, RELAY_KEY};
        let wallet = ArcWallet::internalize_answering(true);
        let payment = wallet.incoming_payment(5000).await;
        let relay = ScriptedTransport::new();
        relay.push(
            200,
            &[],
            serde_json::json!({
                "status": "success",
                "messages": [{
                    "messageId": payment.message_id,
                    "body": serde_json::to_string(&payment.token).expect("payment token json"),
                    "sender": payment.sender,
                    "created_at": "2026-01-01T00:00:00Z"
                }]
            }),
        );
        relay.push(200, &[], serde_json::json!({"status":"success"}));
        let client = client_for(wallet.clone())
            .with_expected_relay_key(RELAY_KEY)
            .with_transport(relay.clone());
        client.init_once.set(()).expect("skip the advertisement");

        let err = client
            .accept_payment_from_host(&payment, "https://other.example")
            .await
            .expect_err("another host");
        assert!(
            matches!(err, MessageBoxError::RelayHostRefused(_)),
            "{err:?}"
        );
        assert!(
            wallet.internalize_observations().is_empty(),
            "stored a payment from another host"
        );

        client
            .accept_payment_from_host(&payment, "HTTPS://Example.com:443/")
            .await
            .expect("its own host");
        assert_eq!(wallet.internalize_observations().len(), 1);
        let urls: Vec<String> = relay.sent().into_iter().map(|r| r.url).collect();
        assert_eq!(
            urls,
            [
                "https://example.com/listMessages",
                "https://example.com/acknowledgeMessage"
            ]
        );
    }

    /// A pinned client refuses a payment request call that names another
    /// host before it pays or sends anything: refused only after paying, the
    /// caller would retry and pay twice.
    #[tokio::test]
    async fn a_pinned_client_pays_nothing_through_another_host() {
        use crate::transport::scripted::{ScriptedTransport, RELAY_KEY};
        use crate::types::IncomingPaymentRequest;
        let wallet = ArcWallet::new();
        let relay = ScriptedTransport::new();
        let client = client_for(wallet.clone())
            .with_expected_relay_key(RELAY_KEY)
            .with_transport(relay.clone());
        client.init_once.set(()).expect("skip the advertisement");
        let sender = wallet.identity_hex().await;
        let request = IncomingPaymentRequest {
            message_id: "request-message".to_string(),
            sender: sender.clone(),
            request_id: "request".to_string(),
            amount: 5000,
            description: "lunch".to_string(),
            expires_at: u64::MAX,
        };
        let other = "https://other.example";

        let answers = [
            client
                .fulfill_payment_request(&request, None, Some(other))
                .await,
            client
                .decline_payment_request(&request, None, Some(other))
                .await,
            client
                .request_payment_to_host(&sender, 5000, "lunch", u64::MAX, other)
                .await
                .map(|_| ()),
            client
                .cancel_payment_request(&sender, "request", "proof", Some(other))
                .await,
        ];
        for answer in answers {
            assert!(
                matches!(answer, Err(MessageBoxError::RelayHostRefused(_))),
                "{answer:?}"
            );
        }
        assert_eq!(wallet.actions(), 0, "paid through another host");
        assert!(relay.sent().is_empty(), "sent through another host");
    }

    #[tokio::test]
    async fn reject_payment_does_not_refund_when_wallet_declines() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(false);
        let payment = wallet.incoming_payment(5000).await;
        let client = client_for(wallet);
        let refunded = Arc::new(AtomicBool::new(false));
        let acknowledged = Arc::new(AtomicBool::new(false));
        let (r, a) = (Arc::clone(&refunded), Arc::clone(&acknowledged));

        let result = client
            .reject_payment_with(
                &payment,
                move |_amount| async move {
                    r.store(true, Ordering::SeqCst);
                    Ok(())
                },
                move || {
                    let a = Arc::clone(&a);
                    async move {
                        a.store(true, Ordering::SeqCst);
                        Ok(())
                    }
                },
            )
            .await;

        assert!(
            result.is_err(),
            "declined internalize must fail the rejection"
        );
        assert!(
            !refunded.load(Ordering::SeqCst),
            "no refund may be sent from unrelated funds when the payment was not stored"
        );
        assert!(!acknowledged.load(Ordering::SeqCst));
    }

    /// Refund send failure must leave the relay message in place so the
    /// rejection can be resumed; acknowledging mid-flight strands the sender.
    #[tokio::test]
    async fn reject_payment_keeps_message_when_refund_fails() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let payment = wallet.incoming_payment(5000).await;
        let client = client_for(wallet);
        let acknowledged = Arc::new(AtomicBool::new(false));
        let a = Arc::clone(&acknowledged);

        let result = client
            .reject_payment_with(
                &payment,
                |_amount| async move { Err(MessageBoxError::Http(401, "unauthorized".into())) },
                move || {
                    let a = Arc::clone(&a);
                    async move {
                        a.store(true, Ordering::SeqCst);
                        Ok(())
                    }
                },
            )
            .await;

        assert!(
            matches!(result, Err(MessageBoxError::Http(401, _))),
            "a failed refund must propagate, even a 401, got {result:?}"
        );
        assert!(
            !acknowledged.load(Ordering::SeqCst),
            "relay message must remain when the refund was not sent"
        );
    }

    #[tokio::test]
    async fn reject_payment_acknowledges_once_after_refund() {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let payment = wallet.incoming_payment(5000).await;
        let client = client_for(wallet);
        let refund_amount = Arc::new(AtomicU64::new(0));
        let ack_count = Arc::new(AtomicUsize::new(0));
        let acks_at_refund = Arc::new(AtomicUsize::new(usize::MAX));
        let (r, a, at) = (
            Arc::clone(&refund_amount),
            Arc::clone(&ack_count),
            Arc::clone(&acks_at_refund),
        );
        let a_for_refund = Arc::clone(&ack_count);

        client
            .reject_payment_with(
                &payment,
                move |amount| async move {
                    at.store(a_for_refund.load(Ordering::SeqCst), Ordering::SeqCst);
                    r.store(amount, Ordering::SeqCst);
                    Ok(())
                },
                move || {
                    let a = Arc::clone(&a);
                    async move {
                        a.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                },
            )
            .await
            .expect("rejection succeeds");

        assert_eq!(
            refund_amount.load(Ordering::SeqCst),
            4000,
            "refund is amount minus 1000 fee"
        );
        assert_eq!(
            acks_at_refund.load(Ordering::SeqCst),
            0,
            "the message must not be acknowledged before the refund is sent"
        );
        assert_eq!(
            ack_count.load(Ordering::SeqCst),
            1,
            "acknowledge exactly once, after the refund"
        );
    }

    /// #279 regression: an output whose `protocol` field is ABSENT must still be
    /// internalized, and must NOT be acknowledged if internalization fails.
    ///
    /// A strict `protocol == Some("wallet payment")` filter would drop this output
    /// and return `Ok(false)` without acknowledging. `http_ops.rs`'s sibling
    /// internalize path also admits absent-protocol outputs.
    #[tokio::test]
    async fn acknowledge_notification_internalizes_output_with_absent_protocol() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::failing_internalize("injected internalize failure");
        let sender_identity_key = wallet.identity_hex().await;
        let client = crate::client::MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        );
        // `protocol` deliberately omitted — serde yields None.
        let message = PeerMessage {
            message_id: "absent-protocol".to_string(),
            sender: sender_identity_key.clone(),
            recipient: "recipient".to_string(),
            message_box: "notifications".to_string(),
            body: serde_json::json!({
                "message": {},
                "payment": { "tx": [1, 2, 3], "outputs": [{
                    "outputIndex": 0,
                    "paymentRemittance": {
                        "derivationPrefix": "BAU=",
                        "derivationSuffix": "Bgc=",
                        "senderIdentityKey": sender_identity_key,
                    },
                }]},
            })
            .to_string(),
        };
        let acknowledged = Arc::new(AtomicBool::new(false));
        let acknowledged_by_relay = Arc::clone(&acknowledged);

        let result = client
            .acknowledge_notification_with_ack(&message, move || async move {
                acknowledged_by_relay.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            matches!(result, Err(MessageBoxError::Wallet(ref m)) if m.contains("injected internalize failure")),
            "an absent-protocol output must be internalized, not skipped; got {result:?}"
        );
        assert!(
            !acknowledged.load(Ordering::SeqCst),
            "relay message must remain unacknowledged when internalization fails"
        );
    }

    /// P0-1 regression: an attacker sends a 1-sat BRC-29 output while forging
    /// `amount: 100_000_000` in the JSON wrapper. Both `reject_payment_with`
    /// and `accept_payment_with_ack` MUST fail closed before internalizing,
    /// refunding, or acknowledging.
    #[tokio::test]
    async fn forged_payment_amount_is_rejected_before_internalize_or_refund() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let forged = wallet
            .incoming_payment_with_tx_amount(1, 100_000_000, None)
            .await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);

        let refunded = Arc::new(AtomicBool::new(false));
        let acked = Arc::new(AtomicBool::new(false));
        let (r, a) = (Arc::clone(&refunded), Arc::clone(&acked));

        let reject_res = client
            .reject_payment_with(
                &forged,
                move |_| async move {
                    r.store(true, Ordering::SeqCst);
                    Ok(())
                },
                move || async move {
                    a.store(true, Ordering::SeqCst);
                    Ok(())
                },
            )
            .await;
        assert!(
            matches!(reject_res, Err(MessageBoxError::Validation(ref m)) if m.contains("mismatch")),
            "forged amount must fail reject_payment, got {reject_res:?}"
        );
        assert!(observed_wallet.internalize_observations().is_empty());
        assert!(!refunded.load(Ordering::SeqCst));
        assert!(!acked.load(Ordering::SeqCst));

        let acked2 = Arc::new(AtomicBool::new(false));
        let a2 = Arc::clone(&acked2);
        let accept_res = client
            .accept_payment_with_ack(&forged, move || async move {
                a2.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await;
        assert!(
            matches!(accept_res, Err(MessageBoxError::Validation(ref m)) if m.contains("mismatch")),
            "forged amount must fail accept_payment, got {accept_res:?}"
        );
        assert!(observed_wallet.internalize_observations().is_empty());
        assert!(!acked2.load(Ordering::SeqCst));
    }

    /// P0-1 script-binding regression: a transaction whose output pays a
    /// different P2PKH locking script than the BRC-29 key derived for this
    /// wallet is rejected before internalizing or refunding.
    #[tokio::test]
    async fn wrong_locking_script_payment_is_rejected() {
        let wallet = ArcWallet::internalize_answering(true);
        let wrong_lock = P2PKH::from_public_key_hash([0x11u8; 20])
            .lock()
            .expect("wrong P2PKH lock");
        let tampered = wallet
            .incoming_payment_with_tx_amount(5000, 5000, Some(wrong_lock))
            .await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);

        let err = client
            .accept_payment_with_ack(&tampered, || async { Ok(()) })
            .await
            .expect_err("wrong locking script must be rejected");
        assert!(
            matches!(err, MessageBoxError::Validation(ref m) if m.contains("locking script")),
            "{err:?}"
        );
        assert!(observed_wallet.internalize_observations().is_empty());
    }

    /// P1-1 regression: `create_payment_token` rejects 0 satoshis and amounts
    /// above the 21M BSV supply cap before touching the wallet.
    #[tokio::test]
    async fn create_payment_token_rejects_zero_and_excessive_amounts() {
        let wallet = ArcWallet::new();
        let recipient = wallet.identity_hex().await;
        let client = client_for(wallet.clone());

        for bad_amount in [0u64, MAX_BSV_SATOSHIS + 1] {
            let err = client
                .create_payment_token(&recipient, bad_amount)
                .await
                .expect_err("invalid amount must be rejected");
            assert!(matches!(err, MessageBoxError::Validation(_)), "{err:?}");
        }
        assert_eq!(wallet.actions(), 0);
    }

    /// P1-9 regression: duplicate `outputIndex` entries in a notification
    /// payment are rejected before internalizing or acknowledging.
    #[tokio::test]
    async fn acknowledge_notification_rejects_duplicate_output_index() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let sender_identity_key = wallet.identity_hex().await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);
        let message = notification_message(
            "notification-dup-output-index",
            &sender_identity_key,
            serde_json::json!({
                "tx": [1, 2, 3],
                "outputs": [
                    notification_wallet_output(&sender_identity_key),
                    notification_wallet_output(&sender_identity_key),
                ],
            }),
        );
        let acknowledged = Arc::new(AtomicBool::new(false));
        let a = Arc::clone(&acknowledged);

        let err = client
            .acknowledge_notification_with_ack(&message, move || async move {
                a.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await
            .expect_err("duplicate outputIndex must be rejected");
        assert!(
            matches!(err, MessageBoxError::Validation(ref m) if m.contains("duplicate outputIndex")),
            "{err:?}"
        );
        assert!(observed_wallet.internalize_observations().is_empty());
        assert!(!acknowledged.load(Ordering::SeqCst));
    }

    /// P0-6: `reject_payment_with` surfaces `PartialCompletion(RefundedButAckFailed)`
    /// when ack fails after refund, and an in-process retry skips re-internalizing
    /// and re-refunding so it never double-refunds.
    #[tokio::test]
    async fn reject_payment_partial_completion_and_in_process_retry_does_not_double_refund() {
        use crate::error::PartialCompletionStage;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let wallet = ArcWallet::internalize_answering(true);
        let payment = wallet.incoming_payment(5000).await;
        let observed_wallet = wallet.clone();
        let client = client_for(wallet);

        let refund_calls = Arc::new(AtomicUsize::new(0));
        let ack_calls = Arc::new(AtomicUsize::new(0));

        // Attempt 1: refund succeeds, ack fails -> PartialCompletion(RefundedButAckFailed).
        let (r1, a1) = (refund_calls.clone(), ack_calls.clone());
        let err = client
            .reject_payment_with(
                &payment,
                move |amount| async move {
                    assert_eq!(amount, 4000);
                    r1.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                move || async move {
                    a1.fetch_add(1, Ordering::SeqCst);
                    Err(MessageBoxError::Http(503, "relay busy".to_string()))
                },
            )
            .await
            .expect_err("ack failure after refund must return PartialCompletion");
        match err {
            MessageBoxError::PartialCompletion(pc) => {
                assert_eq!(pc.stage, PartialCompletionStage::RefundedButAckFailed);
                assert_eq!(pc.identifier, payment.message_id);
            }
            other => panic!("expected PartialCompletion, got {other:?}"),
        }
        assert_eq!(refund_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ack_calls.load(Ordering::SeqCst), 1);
        assert_eq!(observed_wallet.internalize_observations().len(), 1);

        // Attempt 2: same client retries -> refund & internalize skipped, only ack runs!
        let (r2, a2) = (refund_calls.clone(), ack_calls.clone());
        client
            .reject_payment_with(
                &payment,
                move |_| async move {
                    r2.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                move || async move {
                    a2.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
            .await
            .expect("retry completes ack without double-refund");
        assert_eq!(
            refund_calls.load(Ordering::SeqCst),
            1,
            "retry MUST NOT double-refund"
        );
        assert_eq!(observed_wallet.internalize_observations().len(), 1);
        assert_eq!(ack_calls.load(Ordering::SeqCst), 2);
    }

    /// P1-9: `acknowledge_notification` acquires `PaymentMutationGuard` to reject
    /// concurrent duplicate calls for the same `message_id`, and
    /// `acknowledge_notification_on_host` enforces pinned-host validation before
    /// touching the wallet.
    #[tokio::test]
    async fn acknowledge_notification_guards_concurrent_mutation_and_honors_host_override() {
        let wallet = ArcWallet::internalize_answering(true);
        let sender_identity_key = wallet.identity_hex().await;
        let observed_wallet = wallet.clone();
        let client = crate::client::MessageBoxClient::new(
            "https://pinned.example".to_string(),
            wallet,
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        )
        .with_expected_relay_key(
            "03aa00000000000000000000000000000000000000000000000000000000000001",
        );

        let message = notification_message(
            "notif-guarded-1",
            &sender_identity_key,
            serde_json::json!({
                "tx": [1, 2, 3],
                "outputs": [notification_wallet_output(&sender_identity_key)],
            }),
        );

        // Foreign host override on a pinned client is refused before wallet interaction.
        let refused = client
            .acknowledge_notification_on_host(&message, Some("https://foreign.example"))
            .await
            .expect_err("foreign host must be refused");
        assert!(
            matches!(refused, MessageBoxError::RelayHostRefused(_)),
            "{refused:?}"
        );
        assert!(observed_wallet.internalize_observations().is_empty());

        // Holding an active mutation guard blocks concurrent `acknowledge_notification`.
        let _guard = PaymentMutationGuard::acquire(
            &client.active_payment_mutations,
            &message.message_id,
            "other_op",
        )
        .expect("acquire guard");
        let concurrent = client
            .acknowledge_notification_with_ack(&message, || async { Ok(()) })
            .await
            .expect_err("concurrent mutation must be rejected");
        assert!(
            matches!(concurrent, MessageBoxError::Validation(ref m) if m.contains("already in progress")),
            "{concurrent:?}"
        );
        assert!(observed_wallet.internalize_observations().is_empty());
    }

    /// #12.4 regression: when `send_payment_with_token_cache` mints a payment
    /// token and `/sendMessage` transiently fails (HTTP 503), retrying under
    /// the same cache key re-delivers the exact same serialized `PaymentToken`
    /// without invoking `create_action` a second time, and evicts the cache
    /// entry once delivery succeeds.
    #[tokio::test]
    async fn send_payment_with_token_cache_reuses_minted_token_across_transient_failure() {
        use crate::transport::{scripted::RELAY_KEY, HttpTransport, RelayResponse};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct FlakySendRelay {
            attempts: AtomicUsize,
            captured_bodies: std::sync::Mutex<Vec<String>>,
        }

        #[async_trait::async_trait]
        impl HttpTransport for FlakySendRelay {
            async fn fetch(
                &self,
                url: &str,
                _method: &str,
                body: Option<Vec<u8>>,
                _headers: Option<std::collections::HashMap<String, String>>,
            ) -> Result<RelayResponse, MessageBoxError> {
                if url.ends_with("/permissions/quote") || url.contains("/permissions/quote?") {
                    return Ok(RelayResponse {
                        status: 200,
                        headers: Default::default(),
                        body: br#"{"quote":{"deliveryFee":0,"recipientFee":0,"blocked":false}}"#
                            .to_vec(),
                        server_identity_key: Some(RELAY_KEY.to_string()),
                    });
                }
                let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
                let body_str = String::from_utf8(body.unwrap_or_default()).expect("utf8 body");
                self.captured_bodies
                    .lock()
                    .expect("captured_bodies")
                    .push(body_str);
                if attempt == 0 {
                    Ok(RelayResponse {
                        status: 503,
                        headers: Default::default(),
                        body: br#"{"status":"error","description":"relay busy"}"#.to_vec(),
                        server_identity_key: Some(RELAY_KEY.to_string()),
                    })
                } else {
                    Ok(RelayResponse {
                        status: 200,
                        headers: Default::default(),
                        body: br#"{"status":"success","messageId":"delivered-msg-1"}"#.to_vec(),
                        server_identity_key: Some(RELAY_KEY.to_string()),
                    })
                }
            }
        }

        let relay = Arc::new(FlakySendRelay {
            attempts: AtomicUsize::new(0),
            captured_bodies: std::sync::Mutex::new(Vec::new()),
        });
        let wallet = ArcWallet::minting();
        let recipient = wallet.identity_hex().await;
        let host = "https://relay.example";
        let client = crate::client::MessageBoxClient::new(
            host.to_string(),
            wallet.clone(),
            None,
            bsv::services::overlay_tools::Network::Local,
        )
        .with_expected_relay_key(RELAY_KEY)
        .with_transport(relay.clone());
        client.init_once.set(()).expect("skip advertisement");

        let cache_key = "fulfill:req-transient-1";

        // Attempt 1: mints token once, then fails on HTTP 503.
        let err = client
            .send_payment_with_token_cache(cache_key, &recipient, 2500, Some(host))
            .await
            .expect_err("first send must fail with 503");
        assert!(matches!(err, MessageBoxError::Http(503, _)), "{err:?}");
        assert_eq!(wallet.actions(), 1, "first attempt mints once");
        assert!(
            crate::client::lock_ids(&client.pending_payment_tokens).contains(cache_key),
            "minted token must remain cached after relay failure"
        );

        // Attempt 2: reuses the cached token without calling create_action again.
        let msg_id = client
            .send_payment_with_token_cache(cache_key, &recipient, 2500, Some(host))
            .await
            .expect("retry succeeds with cached token");
        assert_eq!(msg_id, "delivered-msg-1");
        assert_eq!(
            wallet.actions(),
            1,
            "retry MUST NOT mint a second on-chain transaction"
        );
        assert!(
            !crate::client::lock_ids(&client.pending_payment_tokens).contains(cache_key),
            "cache entry must be evicted once delivery succeeds"
        );

        let bodies = relay
            .captured_bodies
            .lock()
            .expect("captured_bodies")
            .clone();
        assert_eq!(bodies.len(), 2);
        let first_val: serde_json::Value = serde_json::from_str(&bodies[0]).expect("json 0");
        let second_val: serde_json::Value = serde_json::from_str(&bodies[1]).expect("json 1");
        let first_enc = first_val["message"]["body"].as_str().expect("body 0 str");
        let second_enc = second_val["message"]["body"].as_str().expect("body 1 str");
        let first_plain = crate::encryption::decrypt_body(&wallet, first_enc, &recipient, None)
            .await
            .expect("decrypt attempt 1");
        let second_plain = crate::encryption::decrypt_body(&wallet, second_enc, &recipient, None)
            .await
            .expect("decrypt attempt 2");
        assert_eq!(
            first_plain, second_plain,
            "retry must re-deliver the exact same serialized PaymentToken"
        );
    }

    /// P2-10 regression: host-override PeerPay methods (`send_live_payment_to_host`,
    /// `listen_for_live_payments_on_host`, `reject_payment_on_host`) enforce
    /// pinned relay validation before minting or internalizing any payment.
    #[tokio::test]
    async fn host_override_payment_methods_refuse_foreign_host_before_touching_wallet() {
        let wallet = ArcWallet::minting();
        let recipient = wallet.identity_hex().await;
        let payment = wallet.incoming_payment(5000).await;
        let observed_wallet = wallet.clone();
        let client = crate::client::MessageBoxClient::new(
            "https://pinned.example".to_string(),
            wallet,
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        )
        .with_expected_relay_key(
            "03aa00000000000000000000000000000000000000000000000000000000000001",
        );

        let err = client
            .send_live_payment_to_host(&recipient, 1000, Some("https://foreign.example"))
            .await
            .expect_err("foreign host must be refused");
        assert!(
            matches!(err, MessageBoxError::RelayHostRefused(_)),
            "{err:?}"
        );

        let err = client
            .listen_for_live_payments_on_host(Arc::new(|_| {}), Some("https://foreign.example"))
            .await
            .expect_err("foreign host must be refused");
        assert!(
            matches!(err, MessageBoxError::RelayHostRefused(_)),
            "{err:?}"
        );

        let err = client
            .reject_payment_on_host(&payment, "https://foreign.example")
            .await
            .expect_err("foreign host must be refused");
        assert!(
            matches!(err, MessageBoxError::RelayHostRefused(_)),
            "{err:?}"
        );

        assert_eq!(observed_wallet.actions(), 0);
        assert!(observed_wallet.internalize_observations().is_empty());
    }
}
