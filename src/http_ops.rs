use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use bsv::remittance::types::PeerMessage;
use bsv::wallet::interfaces::{CreateActionOutput, InternalizeActionArgs, WalletInterface};
use futures_util::future::join_all;
use futures_util::stream::{self, StreamExt};
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::client::check_status_error;
use crate::client::MessageBoxClient;
use crate::encryption;
use crate::error::MessageBoxError;
use crate::peer_pay::{
    parse_and_validate_internalize_payment, parse_beef_transaction, MAX_PAYMENT_TX_BYTES,
};
use crate::permissions::validate_message_fee;
use crate::transport::{is_valid_compressed_pubkey_hex, RelayHttp};
use crate::types::{
    AcknowledgeMessageParams, FailedRecipient, ListMessagePaymentOutcome, ListMessagesOptions,
    ListMessagesParams, ListMessagesResponse, Payment as WirePayment, PaymentAwarePeerMessage,
    PaymentAwareServerPeerMessage, PaymentOutput, PaymentRemittanceInfo, SendBatchBody,
    SendBatchMessageParams, SendBatchMessageRequest, SendListParams, SendListResult,
    SendMessageOptions, SendMessageParams, SendMessageRequest, SendMessageResponse, SentRecipient,
    ServerPeerMessage, DEFAULT_LIST_MAX_PAGES,
};

/// Deduplicate messages from multiple hosts by `message_id`, preserving order.
///
/// First occurrence wins — matches TS `Promise.allSettled` + Map-based dedup semantics.
/// Server returns messages newest-first; this preserves that ordering by using a
/// HashSet for seen-tracking and a Vec for ordered output (TS parity: sorted newest-first).
#[cfg(test)]
pub(crate) fn dedup_messages(results: Vec<Vec<PeerMessage>>) -> Vec<PeerMessage> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for host_messages in results {
        for msg in host_messages {
            if seen.insert(msg.message_id.clone()) {
                out.push(msg);
            }
        }
    }
    out
}

/// The answers of one call made to several hosts, in host order. When every
/// host failed, the first host's error instead, so the caller sees the relay's
/// own refusal (`RateLimited`, `Relay(...)`) rather than a summary.
fn answers_or_first_error<T>(
    outcomes: Vec<Result<T, MessageBoxError>>,
) -> Result<Vec<T>, MessageBoxError> {
    let mut answers = Vec::new();
    let mut first_error = None;
    for outcome in outcomes {
        match outcome {
            Ok(answer) => answers.push(answer),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    match first_error {
        Some(e) if answers.is_empty() => Err(e),
        _ => Ok(answers),
    }
}

struct SplitMessageBody {
    inner_body: String,
    payment: Option<Result<InternalizeActionArgs, ()>>,
    raw_payment_envelope: Option<String>,
    oversized: bool,
}

struct ProcessedMessageBody {
    inner_body: String,
    authenticated_decrypt: bool,
    payment_outcome: ListMessagePaymentOutcome,
    raw_payment_envelope: Option<String>,
}

/// Maximum outbound message body size in bytes (aligned with server 4 MiB JSON limit).
pub(crate) const MAX_MESSAGE_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum authenticated `/listMessages` response body accepted for one host.
///
/// 32 MiB matches the message-box server's largest bounded list-response profile
/// (`highThroughput`) and admits multiple 4 MiB nested envelopes plus response
/// metadata. Every full, lite, and background-poll list path checks this before
/// any response JSON deserialization. It cannot prevent `AuthFetch` from buffering
/// the authenticated response frame first: bsv-sdk exposes the completed body as
/// a `Vec<u8>`.
const MAX_LIST_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
/// Conservative nested-envelope processing cap aligned with the server's 4 MiB
/// HTTP JSON request ceiling. Apply it before nested JSON parsing so a hostile
/// stored body cannot trigger an unbounded parse tree or a second retained copy.
/// Oversized bodies are represented by a bounded marker.
pub(crate) const MAX_LIST_MESSAGE_BODY_BYTES: usize = MAX_MESSAGE_BODY_BYTES;
pub(crate) const OVERSIZED_MESSAGE_BODY: &str = "[Message body exceeds the 4 MiB processing limit]";

#[derive(serde::Deserialize)]
struct ListStatusProjection<'a> {
    #[serde(default, borrow)]
    status: Option<Cow<'a, str>>,
    #[serde(default)]
    description: ErrorDescription,
}

#[derive(Default)]
struct ErrorDescription(Option<String>);

impl<'de> serde::Deserialize<'de> for ErrorDescription {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct DescriptionVisitor;

        impl<'de> Visitor<'de> for DescriptionVisitor {
            type Value = ErrorDescription;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_borrowed_str<E>(self, value: &'de str) -> Result<Self::Value, E> {
                Ok(ErrorDescription(Some(value.to_string())))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(ErrorDescription(Some(value.to_string())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(ErrorDescription(Some(value)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(ErrorDescription::default())
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ErrorDescription::default())
            }

            fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(ErrorDescription::default())
            }

            fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(ErrorDescription::default())
            }

            fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(ErrorDescription::default())
            }

            fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(ErrorDescription::default())
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while sequence.next_element::<IgnoredAny>()?.is_some() {}
                Ok(ErrorDescription::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(ErrorDescription::default())
            }
        }

        deserializer.deserialize_any(DescriptionVisitor)
    }
}

fn list_error_description(body: &[u8]) -> Option<String> {
    let projection: ListStatusProjection<'_> = serde_json::from_slice(body).ok()?;
    if projection.status.as_deref() != Some("error") {
        return None;
    }
    Some(
        projection
            .description
            .0
            .as_deref()
            .unwrap_or("unknown error")
            .to_string(),
    )
}

pub(crate) fn parse_bounded_list_response(
    body: &[u8],
) -> Result<ListMessagesResponse, MessageBoxError> {
    if body.len() > MAX_LIST_RESPONSE_BYTES {
        return Err(MessageBoxError::Validation(format!(
            "listMessages response exceeds the {} MiB page limit",
            MAX_LIST_RESPONSE_BYTES / (1024 * 1024)
        )));
    }

    // Successful responses take one typed streaming-deserialization pass. Unlike
    // `check_status_error`, this does not first materialize the entire page as an
    // arbitrary `serde_json::Value`. Only a typed failure or a logical-error
    // status receives a second, small status/description projection; unknown
    // fields (including `messages`) are skipped rather than retained.
    match serde_json::from_slice::<ListMessagesResponse>(body) {
        Ok(response) if response.status != "error" => Ok(response),
        Ok(_) => Err(MessageBoxError::Auth(
            list_error_description(body).unwrap_or_else(|| "unknown error".to_string()),
        )),
        Err(parse_error) => match list_error_description(body) {
            Some(description) => Err(MessageBoxError::Auth(description)),
            None => Err(MessageBoxError::Json(parse_error)),
        },
    }
}

fn into_legacy_peer_message(receipt: PaymentAwarePeerMessage) -> PeerMessage {
    let mut message = receipt.message;
    if !receipt.payment_outcome.payment_is_safe() {
        if let Some(raw_envelope) = receipt.raw_payment_envelope {
            message.body = raw_envelope;
        }
    }
    message
}

fn into_legacy_server_message(receipt: PaymentAwareServerPeerMessage) -> ServerPeerMessage {
    let mut message = receipt.message;
    if !receipt.payment_outcome.payment_is_safe() {
        if let Some(raw_envelope) = receipt.raw_payment_envelope {
            message.body = raw_envelope;
            message.authenticated_decrypt = false;
        }
    }
    message
}

fn build_internalize_args_from_value(
    payment_value: &serde_json::Value,
) -> Result<InternalizeActionArgs, ()> {
    match parse_and_validate_internalize_payment(payment_value, false, false, "server-delivery-fee")
    {
        Ok(Some(args)) => Ok(args),
        Ok(None) | Err(_) => Err(()),
    }
}

fn split_message_body(raw_body: &str) -> SplitMessageBody {
    if raw_body.len() > MAX_LIST_MESSAGE_BODY_BYTES {
        return SplitMessageBody {
            inner_body: OVERSIZED_MESSAGE_BODY.to_string(),
            payment: None,
            raw_payment_envelope: None,
            oversized: true,
        };
    }

    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw_body) else {
        return SplitMessageBody {
            inner_body: raw_body.to_string(),
            payment: None,
            raw_payment_envelope: None,
            oversized: false,
        };
    };
    let Some(object) = value.as_object() else {
        return SplitMessageBody {
            inner_body: raw_body.to_string(),
            payment: None,
            raw_payment_envelope: None,
            oversized: false,
        };
    };

    let inner_body = match object.get("message") {
        Some(serde_json::Value::String(message)) => message.clone(),
        Some(message) => message.to_string(),
        None => raw_body.to_string(),
    };
    let Some(payment_value) = object.get("payment").filter(|value| !value.is_null()) else {
        return SplitMessageBody {
            inner_body,
            payment: None,
            raw_payment_envelope: None,
            oversized: false,
        };
    };

    SplitMessageBody {
        inner_body,
        payment: Some(build_internalize_args_from_value(payment_value)),
        raw_payment_envelope: Some(raw_body.to_string()),
        oversized: false,
    }
}

/// Verify that a wallet-created payment transaction (`create_action` BEEF/AtomicBEEF
/// bytes) preserves every requested payment output's satoshi amount and locking
/// script at its exact remittance index.
///
/// Mirrors TypeScript `createBoundPaymentAction` (`MessageBoxClient.ts:4848-4882`).
pub(crate) fn verify_bound_payment_tx(
    tx_bytes: &[u8],
    expected_outputs: &[CreateActionOutput],
) -> Result<(), MessageBoxError> {
    if tx_bytes.is_empty() || tx_bytes.len() > MAX_PAYMENT_TX_BYTES {
        return Err(MessageBoxError::Wallet(
            "Payment transaction must be non-empty and within the 32 MiB limit.".to_string(),
        ));
    }
    let tx = parse_beef_transaction(tx_bytes).map_err(|e| {
        MessageBoxError::Wallet(format!("Payment transaction must be valid BEEF: {e}"))
    })?;
    if tx.outputs.len() < expected_outputs.len() {
        return Err(MessageBoxError::Wallet(
            "Payment transaction omitted a requested output.".to_string(),
        ));
    }
    for (index, expected) in expected_outputs.iter().enumerate() {
        let actual = &tx.outputs[index];
        let actual_sats = actual.satoshis.unwrap_or(0);
        let expected_script = expected.locking_script.as_deref().unwrap_or(&[]);
        let actual_script = actual.locking_script.to_binary();
        if actual_sats != expected.satoshis || actual_script != expected_script {
            return Err(MessageBoxError::Wallet(format!(
                "Payment transaction reordered or modified requested output at index {index}."
            )));
        }
    }
    Ok(())
}

const MAX_BATCH_RECIPIENTS: usize = 100;

type ValidatedListOptions = (u64, Option<u64>, Option<u64>, usize);

fn validate_list_options(
    options: &ListMessagesOptions,
) -> Result<ValidatedListOptions, MessageBoxError> {
    if let (Some(offset), Some(skip)) = (options.offset, options.skip) {
        if offset != skip {
            return Err(MessageBoxError::Validation(
                "offset and skip must match when both are provided".to_string(),
            ));
        }
    }
    if options.limit == Some(0) {
        return Err(MessageBoxError::Validation(
            "limit must be a positive integer".to_string(),
        ));
    }
    if options.page_size == Some(0) {
        return Err(MessageBoxError::Validation(
            "pageSize must be a positive integer".to_string(),
        ));
    }
    if options.max_pages == Some(0) {
        return Err(MessageBoxError::Validation(
            "maxPages must be a positive integer".to_string(),
        ));
    }
    let starting_offset = options.offset.or(options.skip).unwrap_or(0);
    let max_pages = options.max_pages.unwrap_or(DEFAULT_LIST_MAX_PAGES);
    Ok((starting_offset, options.limit, options.page_size, max_pages))
}

fn next_message_page_offset(
    resp: &ListMessagesResponse,
    page_count: usize,
    current_offset: u64,
    requested_page_size: Option<u64>,
) -> Result<u64, MessageBoxError> {
    if let Some(next) = resp.next_offset {
        if next <= current_offset {
            return Err(MessageBoxError::Validation(format!(
                "relay returned non-advancing nextOffset ({next} <= {current_offset})"
            )));
        }
        return Ok(next);
    }
    let step = if page_count > 0 {
        page_count as u64
    } else if let Some(server_limit) = resp.limit.filter(|&l| l > 0) {
        server_limit
    } else {
        requested_page_size.unwrap_or(1_000)
    };
    current_offset.checked_add(step).ok_or_else(|| {
        MessageBoxError::Validation("message pagination offset overflow".to_string())
    })
}

impl<W: WalletInterface + Clone + 'static + Send + Sync> MessageBoxClient<W> {
    /// Send a message to a recipient's inbox.
    ///
    /// CRITICAL TS PARITY: resolves the recipient's MessageBox host via overlay
    /// (`resolveHostForRecipient`) before sending — matching TS:
    /// `const finalHost = overrideHost ?? await this.resolveHostForRecipient(message.recipient)`
    ///
    /// When `override_host` is Some, it is used directly without overlay resolution.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_message(
        &self,
        recipient: &str,
        message_box: &str,
        body: &str,
        skip_encryption: bool,
        check_permissions: bool,
        message_id: Option<&str>,
        override_host: Option<&str>,
    ) -> Result<String, MessageBoxError> {
        let options = SendMessageOptions {
            skip_encryption,
            check_permissions,
            message_id: message_id.map(str::to_string),
            maximum_payment: None,
        };
        self.send_message_with_options(recipient, message_box, body, &options, override_host)
            .await
    }

    /// Send a message to a recipient's inbox with extended options such as `maximum_payment`.
    pub async fn send_message_with_options(
        &self,
        recipient: &str,
        message_box: &str,
        body: &str,
        options: &SendMessageOptions,
        override_host: Option<&str>,
    ) -> Result<String, MessageBoxError> {
        self.assert_initialized(override_host).await?;
        let host = match override_host {
            Some(h) => h.to_string(),
            None => self.resolve_host_for_recipient(recipient).await?,
        };
        self.send_message_to_host_with_max_payment_until(
            &host,
            recipient,
            message_box,
            body,
            options.skip_encryption,
            options.check_permissions,
            options.message_id.as_deref(),
            None,
            options.maximum_payment,
            self.rate_limit_deadline(),
        )
        .await
    }

    /// Send a message to a recipient's inbox at an explicit host.
    ///
    /// Lower-level helper used by `send_message` (after host resolution) and by
    /// `RemittanceAdapter` when `host_override` is provided.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_message_to_host(
        &self,
        host: &str,
        recipient: &str,
        message_box: &str,
        body: &str,
        skip_encryption: bool,
        check_permissions: bool,
        message_id: Option<&str>,
        payment: Option<WirePayment>,
    ) -> Result<String, MessageBoxError> {
        self.send_message_to_host_with_max_payment_until(
            host,
            recipient,
            message_box,
            body,
            skip_encryption,
            check_permissions,
            message_id,
            payment,
            None,
            self.rate_limit_deadline(),
        )
        .await
    }

    /// [`send_message_to_host`](Self::send_message_to_host), waiting on the
    /// relay's rate limit only until `deadline`, so a live send's HTTP
    /// fallback shares the live send's deadline.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_message_to_host_until(
        &self,
        host: &str,
        recipient: &str,
        message_box: &str,
        body: &str,
        skip_encryption: bool,
        check_permissions: bool,
        message_id: Option<&str>,
        payment: Option<WirePayment>,
        rate_deadline: tokio::time::Instant,
    ) -> Result<String, MessageBoxError> {
        self.send_message_to_host_with_max_payment_until(
            host,
            recipient,
            message_box,
            body,
            skip_encryption,
            check_permissions,
            message_id,
            payment,
            None,
            rate_deadline,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_message_to_host_with_max_payment_until(
        &self,
        host: &str,
        recipient: &str,
        message_box: &str,
        body: &str,
        skip_encryption: bool,
        check_permissions: bool,
        message_id: Option<&str>,
        payment: Option<WirePayment>,
        maximum_payment: Option<u64>,
        rate_deadline: tokio::time::Instant,
    ) -> Result<String, MessageBoxError> {
        // A pinned client refuses another host before it encrypts, quotes or
        // pays anything for it.
        let host = self.relay_host(Some(host))?;
        if body.len() > MAX_MESSAGE_BODY_BYTES {
            return Err(MessageBoxError::Validation(format!(
                "Message body exceeds the maximum allowed size of {MAX_MESSAGE_BODY_BYTES} bytes."
            )));
        }

        // Check permissions, fee bounds, and maximum_payment BEFORE encrypting
        // or generating HMAC IDs so blocked or over-budget sends fail fast
        // without wasted cryptographic work.
        let quote_for_payment = if check_permissions && payment.is_none() {
            let quote = self
                .get_message_box_quote(recipient, message_box, Some(host))
                .await?;
            if quote.recipient_fee < 0 {
                return Err(MessageBoxError::Validation(
                    "Recipient has blocked messages in this message box.".to_string(),
                ));
            }
            validate_message_fee(quote.delivery_fee, false, "delivery fee")?;
            validate_message_fee(quote.recipient_fee, false, "recipient fee")?;
            let total_fee = (quote.delivery_fee as u64)
                .checked_add(quote.recipient_fee as u64)
                .ok_or_else(|| {
                    MessageBoxError::Validation("Message Box payment overflow.".to_string())
                })?;
            if let Some(max) = maximum_payment {
                if total_fee > max {
                    return Err(MessageBoxError::Validation(format!(
                        "The required Message Box payment ({total_fee} sats) exceeds maximumPayment ({max} sats)."
                    )));
                }
            }
            if quote.delivery_fee > 0 || quote.recipient_fee > 0 {
                Some(quote)
            } else {
                None
            }
        } else {
            None
        };

        // Encrypt body (or use as-is when skipEncryption is true).
        let wire_body = if skip_encryption {
            body.to_string()
        } else {
            encryption::encrypt_body(self.wallet(), body, recipient, self.originator()).await?
        };
        if wire_body.len() > MAX_MESSAGE_BODY_BYTES {
            return Err(MessageBoxError::Validation(format!(
                "Encrypted message body exceeds the maximum allowed size of {MAX_MESSAGE_BODY_BYTES} bytes."
            )));
        }

        // Resolve or generate message ID.
        // NOTE: generate_message_id internally calls serde_json::to_string(body) to replicate
        // TS JSON.stringify(message.body) behavior for exact parity.
        let resolved_message_id = if let Some(id) = message_id {
            id.to_string()
        } else {
            encryption::generate_message_id(self.wallet(), body, recipient, self.originator())
                .await?
        };

        // Build the canonical payment only after quote, body validation, encryption,
        // and message ID generation have all succeeded.
        let payment = if let Some(quote) = quote_for_payment {
            Some(self.create_message_payment(recipient, &quote, None).await?)
        } else {
            payment
        };

        // Build request wire format: {"message": {...}, "payment": ...}
        let request = SendMessageRequest {
            message: SendMessageParams {
                recipient: recipient.to_string(),
                message_box: message_box.to_string(),
                body: wire_body,
                message_id: resolved_message_id.clone(),
            },
            payment,
        };

        let body_bytes = serde_json::to_vec(&request)?;
        let url = crate::host::message_box_endpoint(host, "/sendMessage")?;
        // The relay has no duplicate refusal: it stores with INSERT IGNORE, so
        // a resend of an id whose row still exists is answered 200, and a
        // resend after the row was acked and deleted is stored again. A
        // rate-limited send is resent with these same bytes, so the same id.
        let response = self
            .post_budgeted(host, &url, body_bytes, rate_deadline)
            .await?;

        // 2xx but possibly a logical `{"status":"error",...}` payload.
        check_status_error(&response.body)?;

        // PARITY: TS returns server messageId (or results[0].messageId) when present,
        // falling back to HMAC ID.
        if let Ok(resp) = serde_json::from_slice::<SendMessageResponse>(&response.body) {
            if let Some(server_id) = resp.message_id {
                return Ok(server_id);
            }
            if let Some(first) = resp.results.as_deref().and_then(|r| r.first()) {
                return Ok(first.message_id.clone());
            }
        }
        Ok(resolved_message_id)
    }

    /// Create a canonical BRC-100 message delivery payment for a single recipient.
    ///
    /// Called by `send_message_to_host_with_max_payment_until` when `check_permissions`
    /// is true and fees are required.
    ///
    /// TS PARITY (critical — must match `createMessagePayment` exactly):
    /// - Wire format: `{ tx, outputs: [{ outputIndex, protocol: "wallet payment", paymentRemittance: { derivationPrefix, derivationSuffix, senderIdentityKey } }], description }`
    /// - Protocol: `[2, "3241645161d8"]` (same as PeerPay, NOT `[1, "messagebox"]`)
    /// - Nonces: `Random(32)` + base64 string (NOT raw ASCII byte arrays)
    /// - Delivery fee senderIdentityKey: current user's identity key (NOT the agent's key)
    /// - Recipient fee: derived via `ProtoWallet('anyone')`, senderIdentityKey = anyone wallet's key
    /// - Verifies that the wallet's returned BEEF tx preserves every requested output's
    ///   satoshis and locking script at its exact remittance index.
    async fn create_message_payment(
        &self,
        recipient: &str,
        quote: &crate::types::MessageBoxQuote,
        description: Option<&str>,
    ) -> Result<WirePayment, MessageBoxError> {
        use base64::Engine;
        use bsv::primitives::public_key::PublicKey;
        use bsv::script::templates::{ScriptTemplateLock, P2PKH};
        use bsv::wallet::interfaces::{
            CreateActionArgs, CreateActionOptions, CreateActionOutput, GetPublicKeyArgs,
        };
        use bsv::wallet::proto_wallet::ProtoWallet;
        use bsv::wallet::types::{BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol};

        validate_message_fee(quote.delivery_fee, false, "delivery fee")?;
        validate_message_fee(quote.recipient_fee, false, "recipient fee")?;

        let desc = description.unwrap_or("MessageBox delivery fee");
        let sender_identity_key = self.get_identity_key().await?;

        let mut output_index: u32 = 0;
        let mut outputs = Vec::new();
        let mut payment_outputs = Vec::new();

        // --- Delivery fee output (if > 0) ---
        if quote.delivery_fee > 0 {
            if !is_valid_compressed_pubkey_hex(&quote.delivery_agent_identity_key) {
                return Err(MessageBoxError::Validation(
                    "Delivery-agent identity key must be a valid 33-byte compressed public key."
                        .to_string(),
                ));
            }
            let prefix_bytes: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
            let suffix_bytes: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
            let prefix = base64::engine::general_purpose::STANDARD.encode(&prefix_bytes);
            let suffix = base64::engine::general_purpose::STANDARD.encode(&suffix_bytes);

            let agent_pk = PublicKey::from_string(&quote.delivery_agent_identity_key)
                .map_err(|e| MessageBoxError::Wallet(format!("agent key: {e}")))?;

            let delivery_key = self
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
                            public_key: Some(agent_pk),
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

            let hash_vec = delivery_key.public_key.to_hash();
            let mut hash = [0u8; 20];
            hash.copy_from_slice(&hash_vec);
            let lock = P2PKH::from_public_key_hash(hash)
                .lock()
                .map_err(|e| MessageBoxError::Wallet(format!("P2PKH lock: {e}")))?;
            let lock_bytes = lock.to_binary();

            outputs.push(CreateActionOutput {
                locking_script: Some(lock_bytes),
                satoshis: quote.delivery_fee as u64,
                output_description: "MessageBox server delivery fee".to_string(),
                basket: None,
                custom_instructions: Some(
                    serde_json::json!({
                        "derivationPrefix": prefix,
                        "derivationSuffix": suffix,
                        "recipientIdentityKey": quote.delivery_agent_identity_key,
                    })
                    .to_string(),
                ),
                tags: None,
            });

            payment_outputs.push(PaymentOutput {
                output_index,
                protocol: "wallet payment".to_string(),
                payment_remittance: Some(PaymentRemittanceInfo {
                    derivation_prefix: prefix,
                    derivation_suffix: suffix,
                    sender_identity_key: sender_identity_key.clone(),
                }),
                insertion_remittance: None,
            });
            output_index += 1;
        }

        // --- Recipient fee output (if > 0) ---
        if quote.recipient_fee > 0 {
            let prefix_bytes: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
            let suffix_bytes: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
            let prefix = base64::engine::general_purpose::STANDARD.encode(&prefix_bytes);
            let suffix = base64::engine::general_purpose::STANDARD.encode(&suffix_bytes);

            let anyone_wallet = ProtoWallet::anyone();

            let recipient_pk = PublicKey::from_string(recipient)
                .map_err(|e| MessageBoxError::Wallet(format!("recipient key: {e}")))?;

            let recv_key = anyone_wallet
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
                    None,
                )
                .await
                .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

            let hash_vec2 = recv_key.public_key.to_hash();
            let mut hash2 = [0u8; 20];
            hash2.copy_from_slice(&hash_vec2);
            let lock_recv = P2PKH::from_public_key_hash(hash2)
                .lock()
                .map_err(|e| MessageBoxError::Wallet(format!("P2PKH lock: {e}")))?;
            let lock_recv_bytes = lock_recv.to_binary();

            outputs.push(CreateActionOutput {
                locking_script: Some(lock_recv_bytes),
                satoshis: quote.recipient_fee as u64,
                output_description: "Recipient message fee".to_string(),
                basket: None,
                custom_instructions: Some(
                    serde_json::json!({
                        "derivationPrefix": prefix,
                        "derivationSuffix": suffix,
                        "recipientIdentityKey": recipient,
                    })
                    .to_string(),
                ),
                tags: None,
            });

            let anyone_id = anyone_wallet
                .get_public_key(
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
                .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

            payment_outputs.push(PaymentOutput {
                output_index,
                protocol: "wallet payment".to_string(),
                payment_remittance: Some(PaymentRemittanceInfo {
                    derivation_prefix: prefix,
                    derivation_suffix: suffix,
                    sender_identity_key: anyone_id.public_key.to_der_hex(),
                }),
                insertion_remittance: None,
            });
        }

        let create_result = self
            .wallet()
            .create_action(
                CreateActionArgs {
                    description: desc.to_string(),
                    input_beef: None,
                    inputs: None,
                    outputs: Some(outputs.clone()),
                    lock_time: None,
                    version: None,
                    labels: Some(vec!["messagebox".to_string()]),
                    options: Some(CreateActionOptions {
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

        let tx = create_result
            .tx
            .ok_or_else(|| MessageBoxError::Wallet("create_action returned no tx".to_string()))?;

        verify_bound_payment_tx(&tx, &outputs)?;

        Ok(WirePayment {
            tx,
            outputs: payment_outputs,
            description: desc.to_string(),
            labels: None,
            seek_permission: None,
        })
    }

    /// Send a message to a list of recipients in a single batch HTTP operation per host.
    ///
    /// Matches TS `sendMessageToRecipients` (`MessageBoxClient.ts:2658-2815`):
    /// 1. Validates 1..=100 unique recipients and requires `skip_encryption: Some(true)`
    ///    (the batch route sends a single shared body and cannot perform per-recipient encryption).
    /// 2. Gets multi-recipient quote; separates blocked recipients.
    /// 3. Builds ONE canonical batch payment per host with ONE aggregated server delivery-fee
    ///    output at `outputIndex: 0` (when `total_delivery_fee > 0`) plus per-recipient outputs.
    /// 4. Sends ONE `POST /sendMessage` per host with `{ message: { recipients, messageBox, messageId: [...], body }, payment }`.
    pub async fn send_message_to_recipients(
        &self,
        params: &SendListParams,
        override_host: Option<&str>,
    ) -> Result<SendListResult, MessageBoxError> {
        self.send_message_to_recipients_with_max_payment(params, None, override_host)
            .await
    }

    /// Batch send to multiple recipients with an optional total `maximum_payment` cap in satoshis.
    pub async fn send_message_to_recipients_with_max_payment(
        &self,
        params: &SendListParams,
        maximum_payment: Option<u64>,
        override_host: Option<&str>,
    ) -> Result<SendListResult, MessageBoxError> {
        self.assert_initialized(override_host).await?;

        if params.body.len() > MAX_MESSAGE_BODY_BYTES {
            return Err(MessageBoxError::Validation(format!(
                "Message body exceeds the maximum allowed size of {MAX_MESSAGE_BODY_BYTES} bytes."
            )));
        }

        if params.recipients.is_empty() || params.recipients.len() > MAX_BATCH_RECIPIENTS {
            return Err(MessageBoxError::Validation(format!(
                "Batch send requires 1..={MAX_BATCH_RECIPIENTS} recipients."
            )));
        }
        let mut unique_recipients = HashSet::with_capacity(params.recipients.len());
        for recipient in &params.recipients {
            let trimmed = recipient.trim();
            if trimmed.is_empty() {
                return Err(MessageBoxError::Validation(
                    "Batch send recipients must be non-empty.".to_string(),
                ));
            }
            if !unique_recipients.insert(trimmed.to_ascii_lowercase()) {
                return Err(MessageBoxError::Validation(
                    "Batch send recipients must be unique.".to_string(),
                ));
            }
        }
        if params.skip_encryption != Some(true) {
            return Err(MessageBoxError::Validation(
                "send_message_to_recipients requires skip_encryption: Some(true) because the batch route sends a single shared body.".to_string(),
            ));
        }

        let recipient_refs: Vec<&str> = params.recipients.iter().map(|s| s.as_str()).collect();
        let (multi_quote, host_by_recipient) = self
            .get_message_box_quote_multi_with_hosts(
                &recipient_refs,
                &params.message_box,
                override_host,
            )
            .await?;

        let blocked: Vec<String> = multi_quote.blocked_recipients.clone();
        let blocked_set: HashSet<&str> = blocked.iter().map(String::as_str).collect();
        let mut sendable: Vec<&crate::types::RecipientQuote> = Vec::new();
        let mut failed: Vec<FailedRecipient> = Vec::new();
        for rq in &multi_quote.quotes_by_recipient {
            if (rq.status == "always_allow" || rq.status == "payment_required")
                && !blocked_set.contains(rq.recipient.as_str())
            {
                sendable.push(rq);
            } else if rq.status != "blocked" {
                failed.push(FailedRecipient {
                    recipient: rq.recipient.clone(),
                    error: rq.status.clone(),
                });
            }
        }

        if sendable.is_empty() {
            let description = if failed.is_empty() && blocked.len() == params.recipients.len() {
                format!("All {} recipients are blocked.", params.recipients.len())
            } else {
                format!(
                    "Sent to 0 of {} recipients ({} blocked, {} failed).",
                    params.recipients.len(),
                    blocked.len(),
                    failed.len()
                )
            };
            return Ok(SendListResult {
                status: "error".to_string(),
                description,
                sent: vec![],
                blocked,
                failed,
                totals: multi_quote.totals,
            });
        }

        let mut total_required_payment: u64 = 0;
        for rq in &sendable {
            validate_message_fee(rq.delivery_fee, false, "delivery fee")?;
            validate_message_fee(rq.recipient_fee, false, "recipient fee")?;
            let sum = (rq.delivery_fee as u64)
                .checked_add(rq.recipient_fee as u64)
                .and_then(|s| total_required_payment.checked_add(s))
                .ok_or_else(|| {
                    MessageBoxError::Validation("Batch Message Box payment overflow.".to_string())
                })?;
            total_required_payment = sum;
        }
        if let Some(max) = maximum_payment {
            if total_required_payment > max {
                return Err(MessageBoxError::Validation(format!(
                    "The required Message Box payment ({total_required_payment} sats) exceeds maximumPayment ({max} sats)."
                )));
            }
        }

        // Group allowed recipients by the EXACT host that was quoted for each
        // recipient (preserving order, never re-resolving via overlay).
        let mut host_order: Vec<String> = Vec::new();
        let mut grouped: HashMap<String, Vec<&crate::types::RecipientQuote>> = HashMap::new();
        for rq in &sendable {
            let resolved_host = if let Some(h) = override_host {
                self.relay_host(Some(h))?.to_string()
            } else if let Some(quoted_host) = host_by_recipient.get(&rq.recipient) {
                self.relay_host(Some(quoted_host))?.to_string()
            } else {
                self.host().to_string()
            };
            if !grouped.contains_key(&resolved_host) {
                host_order.push(resolved_host.clone());
            }
            grouped.entry(resolved_host).or_default().push(rq);
        }

        let mut sent: Vec<SentRecipient> = Vec::new();

        for host in host_order {
            let group = match grouped.remove(&host) {
                Some(g) if !g.is_empty() => g,
                _ => continue,
            };

            let first_delivery_fee = group[0].delivery_fee;
            if group.iter().any(|rq| rq.delivery_fee != first_delivery_fee) {
                return Err(MessageBoxError::Validation(
                    "All recipients in a batch must have one consistent delivery fee.".to_string(),
                ));
            }

            // Never substitute another host's delivery-agent identity key:
            // require an exact, valid 33-byte compressed key for this host.
            let agent_key = multi_quote
                .delivery_agent_identity_key_by_host
                .get(&host)
                .map(String::as_str)
                .filter(|k| is_valid_compressed_pubkey_hex(k));

            // Generate per-recipient HMAC messageIds aligned with `recipients`.
            let mut recipients_vec = Vec::with_capacity(group.len());
            let mut message_ids = Vec::with_capacity(group.len());
            for rq in &group {
                let msg_id = encryption::generate_message_id(
                    self.wallet(),
                    &params.body,
                    &rq.recipient,
                    self.originator(),
                )
                .await?;
                recipients_vec.push(rq.recipient.clone());
                message_ids.push(msg_id);
            }

            let needs_payment = group
                .iter()
                .any(|rq| rq.delivery_fee > 0 || rq.recipient_fee > 0);
            let batch_payment = if needs_payment {
                match self
                    .create_message_payment_batch(&group, agent_key, None)
                    .await
                {
                    Ok(p) => p,
                    Err(e) => {
                        for rq in &group {
                            failed.push(FailedRecipient {
                                recipient: rq.recipient.clone(),
                                error: e.to_string(),
                            });
                        }
                        continue;
                    }
                }
            } else {
                None
            };

            let request = SendBatchMessageRequest {
                message: SendBatchMessageParams {
                    recipients: recipients_vec.clone(),
                    message_box: params.message_box.clone(),
                    message_id: message_ids.clone(),
                    body: SendBatchBody::Shared(params.body.clone()),
                },
                payment: batch_payment,
            };

            let body_bytes = serde_json::to_vec(&request)?;
            let url = crate::host::message_box_endpoint(&host, "/sendMessage")?;
            let post_res = self
                .post_budgeted(&host, &url, body_bytes, self.rate_limit_deadline())
                .await;

            match post_res.and_then(|resp| {
                check_status_error(&resp.body)?;
                Ok(resp)
            }) {
                Ok(resp) => match serde_json::from_slice::<SendMessageResponse>(&resp.body) {
                    Ok(parsed) => {
                        if let Some(results) = parsed.results {
                            let allowed_set: HashSet<String> = recipients_vec
                                .iter()
                                .map(|r| r.trim().to_ascii_lowercase())
                                .collect();
                            let mut returned_set: HashSet<String> =
                                HashSet::with_capacity(results.len());
                            for item in results {
                                let norm = item.recipient.trim().to_ascii_lowercase();
                                if allowed_set.contains(&norm) && returned_set.insert(norm) {
                                    sent.push(item);
                                }
                            }
                            let omit_reason = if returned_set.is_empty() {
                                "relay returned empty results array for batch send"
                            } else {
                                "recipient omitted from relay batch response"
                            };
                            for recipient in &recipients_vec {
                                if !returned_set.contains(&recipient.trim().to_ascii_lowercase()) {
                                    failed.push(FailedRecipient {
                                        recipient: recipient.clone(),
                                        error: omit_reason.to_string(),
                                    });
                                }
                            }
                            continue;
                        }
                        for (recipient, message_id) in recipients_vec.into_iter().zip(message_ids) {
                            sent.push(SentRecipient {
                                recipient,
                                message_id,
                            });
                        }
                    }
                    Err(err) => {
                        let err_msg = format!("invalid relay batch send response: {err}");
                        for recipient in recipients_vec {
                            failed.push(FailedRecipient {
                                recipient,
                                error: err_msg.clone(),
                            });
                        }
                    }
                },
                Err(e) => {
                    let err_msg = e.to_string();
                    for recipient in recipients_vec {
                        failed.push(FailedRecipient {
                            recipient,
                            error: err_msg.clone(),
                        });
                    }
                }
            }
        }

        let status = if sent.is_empty() {
            "error"
        } else if failed.is_empty() && blocked.is_empty() {
            "success"
        } else {
            "partial"
        };

        Ok(SendListResult {
            status: status.to_string(),
            description: format!(
                "Sent to {} of {} recipients ({} blocked, {} failed).",
                sent.len(),
                params.recipients.len(),
                blocked.len(),
                failed.len()
            ),
            sent,
            blocked,
            failed,
            totals: multi_quote.totals,
        })
    }

    /// Internal helper: create a canonical batch payment for one host group.
    ///
    /// TS PARITY (`createMessagePaymentBatch`, `MessageBoxClient.ts:4697-4845`):
    /// - Index 0 (when `total_delivery_fee > 0`): ONE aggregated server delivery-fee output
    ///   equal to `delivery_fee_per_recipient * group.len()`, derived with `[2, "3241645161d8"]`
    ///   and `counterparty = server_identity_key`.
    /// - Subsequent indices: one output per recipient with `recipient_fee > 0`, derived via
    ///   `ProtoWallet::anyone()` with `senderIdentityKey = anyone_id_hex`.
    /// - Bound-tx verification via `verify_bound_payment_tx`.
    async fn create_message_payment_batch(
        &self,
        group: &[&crate::types::RecipientQuote],
        server_identity_key: Option<&str>,
        description: Option<&str>,
    ) -> Result<Option<WirePayment>, MessageBoxError> {
        use base64::Engine;
        use bsv::primitives::public_key::PublicKey;
        use bsv::script::templates::{ScriptTemplateLock, P2PKH};
        use bsv::wallet::interfaces::{
            CreateActionArgs, CreateActionOptions, CreateActionOutput, GetPublicKeyArgs,
        };
        use bsv::wallet::proto_wallet::ProtoWallet;
        use bsv::wallet::types::{BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol};

        if group.is_empty() {
            return Ok(None);
        }

        let desc = description.unwrap_or("MessageBox delivery payment (batch)");
        let sender_identity_key = self.get_identity_key().await?;
        let anyone_wallet = ProtoWallet::anyone();
        let anyone_id = anyone_wallet
            .get_public_key(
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
            .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;
        let anyone_id_hex = anyone_id.public_key.to_der_hex();

        let delivery_fee_per_recipient = group[0].delivery_fee;
        validate_message_fee(delivery_fee_per_recipient, false, "delivery fee")?;
        let total_delivery_fee = (delivery_fee_per_recipient as u64)
            .checked_mul(group.len() as u64)
            .filter(|&fee| fee <= crate::peer_pay::MAX_BSV_SATOSHIS)
            .ok_or_else(|| {
                MessageBoxError::Validation("Batch server delivery fee overflow.".to_string())
            })?;

        let mut outputs: Vec<CreateActionOutput> = Vec::new();
        let mut payment_outputs: Vec<PaymentOutput> = Vec::new();

        // Index 0: single aggregated server delivery fee output (if any).
        if total_delivery_fee > 0 {
            let server_identity_key = server_identity_key
                .filter(|k| is_valid_compressed_pubkey_hex(k))
                .ok_or_else(|| {
                    MessageBoxError::Validation(
                        "A valid 33-byte compressed delivery-agent identity key is required for batch delivery fees."
                            .to_string(),
                    )
                })?;
            let prefix_bytes: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
            let suffix_bytes: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
            let prefix = base64::engine::general_purpose::STANDARD.encode(&prefix_bytes);
            let suffix = base64::engine::general_purpose::STANDARD.encode(&suffix_bytes);

            let agent_pk = PublicKey::from_string(server_identity_key)
                .map_err(|e| MessageBoxError::Wallet(format!("agent key: {e}")))?;

            let key = self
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
                            public_key: Some(agent_pk),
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

            let hash_vec = key.public_key.to_hash();
            let mut hash = [0u8; 20];
            hash.copy_from_slice(&hash_vec);
            let lock = P2PKH::from_public_key_hash(hash)
                .lock()
                .map_err(|e| MessageBoxError::Wallet(format!("P2PKH lock: {e}")))?;
            let lock_bytes = lock.to_binary();

            let output_index = outputs.len() as u32;
            outputs.push(CreateActionOutput {
                locking_script: Some(lock_bytes),
                satoshis: total_delivery_fee,
                output_description: "MessageBox server delivery fee (batch)".to_string(),
                basket: None,
                custom_instructions: Some(
                    serde_json::json!({
                        "derivationPrefix": prefix,
                        "derivationSuffix": suffix,
                        "recipientIdentityKey": server_identity_key,
                    })
                    .to_string(),
                ),
                tags: None,
            });
            payment_outputs.push(PaymentOutput {
                output_index,
                protocol: "wallet payment".to_string(),
                payment_remittance: Some(PaymentRemittanceInfo {
                    derivation_prefix: prefix,
                    derivation_suffix: suffix,
                    sender_identity_key: sender_identity_key.clone(),
                }),
                insertion_remittance: None,
            });
        }

        // Subsequent indices: per-recipient fee outputs.
        for rq in group {
            validate_message_fee(rq.recipient_fee, false, "recipient fee")?;
            if rq.recipient_fee <= 0 {
                continue;
            }
            let prefix_bytes: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
            let suffix_bytes: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
            let prefix = base64::engine::general_purpose::STANDARD.encode(&prefix_bytes);
            let suffix = base64::engine::general_purpose::STANDARD.encode(&suffix_bytes);

            let recipient_pk = PublicKey::from_string(&rq.recipient)
                .map_err(|e| MessageBoxError::Wallet(format!("recipient key: {e}")))?;

            let key = anyone_wallet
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
                    None,
                )
                .await
                .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

            let hash_vec = key.public_key.to_hash();
            let mut hash = [0u8; 20];
            hash.copy_from_slice(&hash_vec);
            let lock = P2PKH::from_public_key_hash(hash)
                .lock()
                .map_err(|e| MessageBoxError::Wallet(format!("P2PKH lock: {e}")))?;
            let lock_bytes = lock.to_binary();

            let output_index = outputs.len() as u32;
            outputs.push(CreateActionOutput {
                locking_script: Some(lock_bytes),
                satoshis: rq.recipient_fee as u64,
                output_description: format!("Recipient fee for {}", rq.recipient),
                basket: None,
                custom_instructions: Some(
                    serde_json::json!({
                        "derivationPrefix": prefix,
                        "derivationSuffix": suffix,
                        "recipientIdentityKey": rq.recipient,
                    })
                    .to_string(),
                ),
                tags: None,
            });
            payment_outputs.push(PaymentOutput {
                output_index,
                protocol: "wallet payment".to_string(),
                payment_remittance: Some(PaymentRemittanceInfo {
                    derivation_prefix: prefix,
                    derivation_suffix: suffix,
                    sender_identity_key: anyone_id_hex.clone(),
                }),
                insertion_remittance: None,
            });
        }

        if outputs.is_empty() {
            return Ok(None);
        }

        let create_result = self
            .wallet()
            .create_action(
                CreateActionArgs {
                    description: desc.to_string(),
                    input_beef: None,
                    inputs: None,
                    outputs: Some(outputs.clone()),
                    lock_time: None,
                    version: None,
                    labels: Some(vec!["messagebox".to_string()]),
                    options: Some(CreateActionOptions {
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

        let tx = create_result
            .tx
            .ok_or_else(|| MessageBoxError::Wallet("create_action returned no tx".to_string()))?;

        verify_bound_payment_tx(&tx, &outputs)?;

        Ok(Some(WirePayment {
            tx,
            outputs: payment_outputs,
            description: desc.to_string(),
            labels: None,
            seek_permission: None,
        }))
    }

    /// Fetch one or more pages of raw messages from a single host according to `options`.
    async fn fetch_message_pages(
        &self,
        host: &str,
        message_box: &str,
        options: &ListMessagesOptions,
    ) -> Result<Vec<ServerPeerMessage>, MessageBoxError> {
        let (mut offset, total_limit, requested_page_size, maximum_pages) =
            validate_list_options(options)?;
        let mut messages: Vec<ServerPeerMessage> = Vec::new();
        let mut page: usize = 0;

        while page < maximum_pages {
            let remaining = total_limit.map(|t| t.saturating_sub(messages.len() as u64));
            if remaining == Some(0) {
                return Ok(messages);
            }
            let page_limit = match (requested_page_size, remaining) {
                (Some(ps), Some(rem)) => Some(ps.min(rem)),
                (Some(ps), None) => Some(ps),
                (None, rem) => rem,
            };
            let wire_offset = if page == 0 && options.offset.is_none() && options.skip.is_none() {
                None
            } else {
                Some(offset)
            };
            let params = ListMessagesParams {
                message_box: message_box.to_string(),
                offset: wire_offset,
                limit: page_limit,
                message_id: options.message_id.clone(),
            };
            let body_bytes = serde_json::to_vec(&params)?;
            let url = crate::host::message_box_endpoint(host, "/listMessages")?;
            let response = self
                .post_budgeted(host, &url, body_bytes, self.rate_limit_deadline())
                .await?;
            // Strongest boundary available with AuthFetch: it has already buffered
            // `body: Vec<u8>`, but no JSON inspection or second body copy has occurred here.
            let list_response = parse_bounded_list_response(&response.body)?;
            let page_count = list_response.messages.len();
            let has_more = list_response.has_more == Some(true);
            let next_offset_res = if has_more {
                Some(next_message_page_offset(
                    &list_response,
                    page_count,
                    offset,
                    requested_page_size,
                ))
            } else {
                None
            };

            if let Some(rem) = remaining {
                messages.extend(list_response.messages.into_iter().take(rem as usize));
            } else {
                messages.extend(list_response.messages);
            }

            if !has_more || total_limit.is_some_and(|t| messages.len() as u64 >= t) {
                return Ok(messages);
            }
            if let Some(res) = next_offset_res {
                offset = res?;
            }
            page += 1;
        }

        Err(MessageBoxError::Validation(format!(
            "Message Box pagination exceeded {maximum_pages} pages; acknowledge messages, raise maxPages, or set an application-level limit."
        )))
    }

    /// Retrieve messages from an inbox without payment internalization.
    ///
    /// Calls `/listMessages` and auto-decrypts each message body using `self.originator()`.
    pub async fn list_messages_lite(
        &self,
        message_box: &str,
        override_host: Option<&str>,
    ) -> Result<Vec<ServerPeerMessage>, MessageBoxError> {
        self.list_messages_lite_with_options(
            message_box,
            &ListMessagesOptions::default(),
            override_host,
        )
        .await
    }

    /// Retrieve messages from one host with pagination/filter options and without payment internalization.
    pub async fn list_messages_lite_with_options(
        &self,
        message_box: &str,
        options: &ListMessagesOptions,
        override_host: Option<&str>,
    ) -> Result<Vec<ServerPeerMessage>, MessageBoxError> {
        let detailed = self
            .list_messages_lite_detailed_with_options(message_box, options, override_host)
            .await?;
        Ok(detailed
            .into_iter()
            .map(into_legacy_server_message)
            .collect())
    }

    /// Retrieve messages from one host with explicit payment outcomes.
    ///
    /// The inner message is decrypted with `self.originator()`, while
    /// every payment is reported as `Skipped` and its byte-exact outer envelope
    /// is retained for a later accepting list or application-managed retry.
    pub async fn list_messages_lite_detailed(
        &self,
        message_box: &str,
        override_host: Option<&str>,
    ) -> Result<Vec<PaymentAwareServerPeerMessage>, MessageBoxError> {
        self.list_messages_lite_detailed_with_options(
            message_box,
            &ListMessagesOptions::default(),
            override_host,
        )
        .await
    }

    /// Retrieve messages from one host with pagination/filter options and explicit payment outcomes.
    pub async fn list_messages_lite_detailed_with_options(
        &self,
        message_box: &str,
        options: &ListMessagesOptions,
        override_host: Option<&str>,
    ) -> Result<Vec<PaymentAwareServerPeerMessage>, MessageBoxError> {
        const BODY_PROCESS_CONCURRENCY: usize = 4;
        let host = self.assert_initialized(override_host).await?;
        let raw_messages = self.fetch_message_pages(host, message_box, options).await?;
        let result = stream::iter(raw_messages)
            .map(|mut message| async move {
                let processed = self
                    .process_listed_body(&message.body, &message.sender, false, self.originator())
                    .await;
                message.body = processed.inner_body;
                message.authenticated_decrypt = processed.authenticated_decrypt;
                PaymentAwareServerPeerMessage {
                    message,
                    payment_outcome: processed.payment_outcome,
                    raw_payment_envelope: processed.raw_payment_envelope,
                }
            })
            .buffered(BODY_PROCESS_CONCURRENCY)
            .collect()
            .await;
        Ok(result)
    }

    /// Retrieve messages from an inbox with optional server payment internalization.
    pub async fn list_messages(
        &self,
        message_box: &str,
        accept_payments: bool,
        override_host: Option<&str>,
    ) -> Result<Vec<PeerMessage>, MessageBoxError> {
        self.list_messages_with_options(
            message_box,
            accept_payments,
            &ListMessagesOptions::default(),
            override_host,
        )
        .await
    }

    /// Retrieve messages from an inbox with pagination/filter options and optional payment internalization.
    pub async fn list_messages_with_options(
        &self,
        message_box: &str,
        accept_payments: bool,
        options: &ListMessagesOptions,
        override_host: Option<&str>,
    ) -> Result<Vec<PeerMessage>, MessageBoxError> {
        let detailed = self
            .list_messages_detailed_with_options(
                message_box,
                accept_payments,
                options,
                override_host,
            )
            .await?;
        Ok(detailed.into_iter().map(into_legacy_peer_message).collect())
    }

    /// Retrieve messages with explicit payment outcomes and retry envelopes.
    pub async fn list_messages_detailed(
        &self,
        message_box: &str,
        accept_payments: bool,
        override_host: Option<&str>,
    ) -> Result<Vec<PaymentAwarePeerMessage>, MessageBoxError> {
        self.list_messages_detailed_with_options(
            message_box,
            accept_payments,
            &ListMessagesOptions::default(),
            override_host,
        )
        .await
    }

    /// Retrieve messages with pagination/filter options, explicit payment outcomes, and retry envelopes.
    pub async fn list_messages_detailed_with_options(
        &self,
        message_box: &str,
        accept_payments: bool,
        options: &ListMessagesOptions,
        override_host: Option<&str>,
    ) -> Result<Vec<PaymentAwarePeerMessage>, MessageBoxError> {
        let host = self.assert_initialized(override_host).await?;
        validate_list_options(options)?;

        if override_host.is_some() {
            let mut items = self
                .list_messages_detailed_from_host(host, message_box, accept_payments, options)
                .await?;
            items.sort_by(|a, b| {
                b.1.cmp(&a.1)
                    .then_with(|| a.0.message.message_id.cmp(&b.0.message.message_id))
            });
            return Ok(items.into_iter().map(|(m, _)| m).collect());
        }

        let hosts = self.fan_out_hosts().await?;
        if hosts.len() == 1 {
            let mut items = self
                .list_messages_detailed_from_host(
                    self.host(),
                    message_box,
                    accept_payments,
                    options,
                )
                .await?;
            items.sort_by(|a, b| {
                b.1.cmp(&a.1)
                    .then_with(|| a.0.message.message_id.cmp(&b.0.message.message_id))
            });
            return Ok(items.into_iter().map(|(m, _)| m).collect());
        }
        self.list_messages_detailed_on_hosts(&hosts, message_box, accept_payments, options)
            .await
    }

    /// Lists `message_box` on every host in `hosts` at once, keeps the first
    /// copy of each message id, sorts newest-first by `created_at` descending
    /// (with deterministic `message_id` tie-breaking), and then applies
    /// `options.limit` if set.
    async fn list_messages_detailed_on_hosts(
        &self,
        hosts: &[String],
        message_box: &str,
        accept_payments: bool,
        options: &ListMessagesOptions,
    ) -> Result<Vec<PaymentAwarePeerMessage>, MessageBoxError> {
        let futures: Vec<_> = hosts
            .iter()
            .map(|host| {
                self.list_messages_detailed_from_host(host, message_box, accept_payments, options)
            })
            .collect();
        let listed = answers_or_first_error(join_all(futures).await)?;
        let mut seen = HashSet::new();
        let mut deduped: Vec<(PaymentAwarePeerMessage, String)> = listed
            .into_iter()
            .flatten()
            .filter(|(receipt, _)| seen.insert(receipt.message.message_id.clone()))
            .collect();
        deduped.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.0.message.message_id.cmp(&b.0.message.message_id))
        });
        if let Some(limit) = options.limit {
            deduped.truncate(limit as usize);
        }
        Ok(deduped.into_iter().map(|(m, _)| m).collect())
    }

    /// The hosts a list or acknowledgement without an `override_host` goes
    /// to: this client's own host first, then each other host the overlay
    /// advertises for this identity. A client pinned with
    /// [`with_expected_relay_key`](Self::with_expected_relay_key) uses its own
    /// host alone and does not ask the overlay.
    async fn fan_out_hosts(&self) -> Result<Vec<String>, MessageBoxError> {
        let mut hosts = vec![self.host().to_string()];
        if self.expected_relay_key().is_some() {
            return Ok(hosts);
        }
        let identity_key = self.get_identity_key().await?;
        let ads = self
            .query_advertisements(Some(&identity_key), None)
            .await
            .unwrap_or_default();
        for ad in ads {
            if !hosts.contains(&ad.host) {
                hosts.push(ad.host);
            }
        }
        Ok(hosts)
    }

    /// Retrieve detailed messages (with `created_at` sort key) from a single explicit host.
    async fn list_messages_detailed_from_host(
        &self,
        host: &str,
        message_box: &str,
        accept_payments: bool,
        options: &ListMessagesOptions,
    ) -> Result<Vec<(PaymentAwarePeerMessage, String)>, MessageBoxError> {
        const BODY_PROCESS_CONCURRENCY: usize = 4;
        let identity_key = self.get_identity_key().await?;
        let raw_messages = self.fetch_message_pages(host, message_box, options).await?;
        let recipient_ref = identity_key.as_str();

        let result = stream::iter(raw_messages)
            .map(|msg| async move {
                let processed = self
                    .process_listed_body(&msg.body, &msg.sender, accept_payments, self.originator())
                    .await;
                (
                    PaymentAwarePeerMessage {
                        message: PeerMessage {
                            message_id: msg.message_id,
                            sender: msg.sender,
                            recipient: recipient_ref.to_string(),
                            message_box: message_box.to_string(),
                            body: processed.inner_body,
                        },
                        payment_outcome: processed.payment_outcome,
                        raw_payment_envelope: processed.raw_payment_envelope,
                    },
                    msg.created_at,
                )
            })
            .buffered(BODY_PROCESS_CONCURRENCY)
            .collect()
            .await;

        Ok(result)
    }

    async fn process_listed_body(
        &self,
        raw_body: &str,
        sender: &str,
        accept_payments: bool,
        originator: Option<&str>,
    ) -> ProcessedMessageBody {
        let split = split_message_body(raw_body);
        let payment_outcome = if split.oversized {
            ListMessagePaymentOutcome::Unprocessable
        } else {
            match split.payment {
                None => ListMessagePaymentOutcome::NoPayment,
                Some(_) if !accept_payments => ListMessagePaymentOutcome::Skipped,
                Some(Err(())) => ListMessagePaymentOutcome::Unprocessable,
                Some(Ok(args)) => match self.wallet().internalize_action(args, originator).await {
                    Ok(result) if result.accepted => ListMessagePaymentOutcome::Internalized,
                    Ok(_) => ListMessagePaymentOutcome::Declined,
                    Err(_) => ListMessagePaymentOutcome::Failed,
                },
            }
        };
        let decrypt_outcome = encryption::try_decrypt_message_typed(
            self.wallet(),
            &split.inner_body,
            sender,
            originator,
        )
        .await;
        let authenticated_decrypt = decrypt_outcome.is_authenticated();
        ProcessedMessageBody {
            inner_body: decrypt_outcome.into_body(),
            authenticated_decrypt,
            payment_outcome,
            raw_payment_envelope: if payment_outcome.payment_is_safe() {
                None
            } else {
                split.raw_payment_envelope
            },
        }
    }

    /// Mark messages as acknowledged (read) by their IDs.
    ///
    /// TS PARITY: When `override_host` is None, fans out to ALL advertised hosts in parallel
    /// (same `join_all` pattern as `list_messages`). Returns Ok if ANY host succeeds;
    /// if every host fails, returns this client's own host's error.
    /// When `override_host` is Some, acks on that single host only.
    ///
    /// While the call runs, a subscription drops copies of these ids, so it
    /// cannot delete a row ahead of this ack. Once the call answers, fails
    /// or is cancelled, it acknowledges copies instead of delivering them.
    /// `ERR_INVALID_ACKNOWLEDGMENT` is retried for 5 s, unless every id was
    /// already acknowledged: then the row is most likely gone, and the call
    /// makes one attempt.
    pub async fn acknowledge_message(
        &self,
        message_ids: Vec<String>,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        let host = self.assert_initialized(override_host).await?;
        let fan_out = if override_host.is_some() {
            None
        } else {
            Some(self.fan_out_hosts().await?)
        };

        let flight = crate::client::AckInFlight::begin(&self.acked_ids, &message_ids);
        let grace = if flight.repeat {
            std::time::Duration::ZERO
        } else {
            ACK_GRACE
        };

        if override_host.is_some() {
            return self
                .acknowledge_message_on_host(host, &message_ids, grace)
                .await;
        }

        // Multi-host fan-out: ack on all known hosts concurrently.
        let hosts = fan_out.unwrap_or_default();
        if hosts.len() == 1 {
            return self
                .acknowledge_message_on_host(self.host(), &message_ids, grace)
                .await;
        }
        self.acknowledge_message_on_hosts(&hosts, &message_ids, grace)
            .await
    }

    /// Acknowledges `message_ids` on every host in `hosts` at once. Fails
    /// only when every host fails, with the first host's error.
    async fn acknowledge_message_on_hosts(
        &self,
        hosts: &[String],
        message_ids: &[String],
        grace: std::time::Duration,
    ) -> Result<(), MessageBoxError> {
        let futures: Vec<_> = hosts
            .iter()
            .map(|host| self.acknowledge_message_on_host(host, message_ids, grace))
            .collect();
        answers_or_first_error(join_all(futures).await).map(|_| ())
    }

    /// Acknowledge messages on a single explicit host.
    async fn acknowledge_message_on_host(
        &self,
        host: &str,
        message_ids: &[String],
        grace: std::time::Duration,
    ) -> Result<(), MessageBoxError> {
        acknowledge_on_host_within(&self.http, host, message_ids, grace).await
    }
}

/// How long an ack retries `ERR_INVALID_ACKNOWLEDGMENT`: the relay pushes a
/// live message before it stores it.
const ACK_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Acknowledges a batch of repeated acknowledged ids on `host`.
///
/// If the relay rejects a multi-ID batch with `400 ERR_INVALID_ACKNOWLEDGMENT`
/// (e.g., because one ID was already deleted or not yet persisted), the batch
/// is bisected iteratively so the single stale/missing ID cannot poison
/// healthy sibling IDs in the same batch. Small failing slices (`<= 4`) fan out
/// concurrently so worst-case stale batches avoid `2N - 1` sequential RTTs.
pub(crate) async fn reacknowledge_batch_on_host(
    http: &RelayHttp,
    host: &str,
    message_ids: &[String],
) {
    const LEAF_FANOUT: usize = 4;
    const MAX_BISECT_PROBES: usize = 64;

    if message_ids.is_empty() {
        return;
    }
    let mut stack: Vec<&[String]> = vec![message_ids];
    let mut probes: usize = 0;
    while let Some(slice) = stack.pop() {
        probes += 1;
        if probes > MAX_BISECT_PROBES {
            tracing::warn!(
                remaining = slice.len(),
                "re-ack bisection probe cap reached; deferring remainder"
            );
            break;
        }
        match acknowledge_on_host_within(http, host, slice, std::time::Duration::ZERO).await {
            Ok(()) => {}
            Err(MessageBoxError::Relay(err))
                if err.status == 400 && err.code == "ERR_INVALID_ACKNOWLEDGMENT" =>
            {
                if slice.len() > LEAF_FANOUT {
                    let mid = slice.len() / 2;
                    stack.push(&slice[mid..]);
                    stack.push(&slice[..mid]);
                } else if slice.len() > 1 {
                    let futs = slice.iter().map(|id| {
                        let single = std::slice::from_ref(id);
                        async move {
                            if let Err(e) = acknowledge_on_host_within(
                                http,
                                host,
                                single,
                                std::time::Duration::ZERO,
                            )
                            .await
                            {
                                let stale = matches!(
                                    &e,
                                    MessageBoxError::Relay(r)
                                        if r.status == 400 && r.code == "ERR_INVALID_ACKNOWLEDGMENT"
                                );
                                if !stale {
                                    tracing::warn!(
                                        message_id = %id,
                                        error = %e,
                                        "could not acknowledge repeated acknowledged message"
                                    );
                                }
                            }
                        }
                    });
                    join_all(futs).await;
                }
            }
            Err(e) => tracing::warn!(
                count = slice.len(),
                first_message_id = %slice[0],
                error = %e,
                "could not acknowledge repeated acknowledged message(s)"
            ),
        }
    }
}

/// Acknowledges a repeat of an acknowledged id on `host`, once.
#[cfg(test)]
pub(crate) async fn reacknowledge_on_host(http: &RelayHttp, host: &str, message_id: String) {
    let ids = [message_id];
    reacknowledge_batch_on_host(http, host, &ids).await;
}

/// Acknowledges `message_ids` on `host`, retrying `ERR_INVALID_ACKNOWLEDGMENT`
/// until `grace` has passed. A zero `grace` makes one attempt.
async fn acknowledge_on_host_within(
    http: &RelayHttp,
    host: &str,
    message_ids: &[String],
    grace: std::time::Duration,
) -> Result<(), MessageBoxError> {
    const INITIAL_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(10);
    const MAX_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

    let params = AcknowledgeMessageParams {
        message_ids: message_ids.to_vec(),
    };
    let body_bytes = serde_json::to_vec(&params)?;
    let url = crate::host::message_box_endpoint(host, "/acknowledgeMessage")?;
    let deadline = tokio::time::Instant::now() + grace;
    let mut delay = INITIAL_RETRY_DELAY;

    loop {
        // Atlas uses push-live-first + persist-async. Inspect the structured
        // 400 response so only the exact "row is not visible yet" outcome is
        // retried. Other validation, auth, and server failures remain fatal.
        let response = http
            .fetch_raw(&url, "POST", Some(body_bytes.clone()))
            .await?;
        if response.is_success() {
            check_status_error(&response.body)?;
            return Ok(());
        }
        let error = response.error(&url);
        if !matches!(
            &error,
            MessageBoxError::Relay(err)
                if err.status == 400 && err.code == "ERR_INVALID_ACKNOWLEDGMENT"
        ) {
            return Err(error);
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(error);
        }
        tokio::time::sleep(delay.min(deadline.saturating_duration_since(now))).await;
        delay = (delay * 2).min(MAX_RETRY_DELAY);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use crate::encryption::generate_message_id;
    use crate::error::MessageBoxError;
    use crate::types::{
        AcknowledgeMessageParams, ListMessagesOptions, ListMessagesResponse, SendMessageParams,
        SendMessageRequest,
    };
    use bsv::primitives::private_key::PrivateKey;
    use bsv::remittance::types::PeerMessage;
    use bsv::wallet::error::WalletError;
    use bsv::wallet::interfaces::*;
    use bsv::wallet::proto_wallet::ProtoWallet;
    use std::sync::Arc;

    // Reuse the same ArcWallet helper as client::tests
    #[derive(Clone, Copy)]
    enum InternalizeMode {
        Passthrough,
        Fail,
        Answer(bool),
    }

    type InternalizeObservations =
        Arc<std::sync::Mutex<Vec<(InternalizeActionArgs, Option<String>)>>>;

    #[derive(Clone)]
    struct ArcWallet(Arc<ProtoWallet>, InternalizeMode, InternalizeObservations);

    impl ArcWallet {
        fn new() -> Self {
            let key = PrivateKey::from_random().expect("random key");
            ArcWallet(
                Arc::new(ProtoWallet::new(key)),
                InternalizeMode::Passthrough,
                Arc::new(std::sync::Mutex::new(Vec::new())),
            )
        }

        fn internalize_answering(accepted: bool) -> Self {
            let mut wallet = Self::new();
            wallet.1 = InternalizeMode::Answer(accepted);
            wallet
        }

        fn failing_internalize() -> Self {
            let mut wallet = Self::new();
            wallet.1 = InternalizeMode::Fail;
            wallet
        }

        fn internalize_observations(&self) -> Vec<(InternalizeActionArgs, Option<String>)> {
            self.2.lock().expect("internalize observations").clone()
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
            .expect("identity key")
            .public_key
            .to_der_hex()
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
            self.2
                .lock()
                .expect("internalize observations")
                .push((args.clone(), orig.map(str::to_owned)));
            match self.1 {
                InternalizeMode::Passthrough => self.0.internalize_action(args, orig).await,
                InternalizeMode::Fail => Err(WalletError::Internal("injected failure".into())),
                InternalizeMode::Answer(accepted) => Ok(InternalizeActionResult { accepted }),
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
    // Wire format tests (no HTTP needed)
    // -----------------------------------------------------------------------

    /// Verify the sendMessage wire format serializes correctly.
    #[test]
    fn test_send_message_request_format() {
        let req = SendMessageRequest {
            message: SendMessageParams {
                recipient: "03abc123".to_string(),
                message_box: "payment_inbox".to_string(),
                body: r#"{"encryptedMessage":"abc=="}"#.to_string(),
                message_id: "deadbeef01234567".to_string(),
            },
            payment: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        // Must be wrapped as {"message": {...}}
        assert!(
            json.starts_with(r#"{"message":"#),
            "must have message wrapper"
        );
        assert!(json.contains("\"recipient\""), "camelCase recipient");
        assert!(json.contains("\"messageBox\""), "camelCase messageBox");
        assert!(json.contains("\"messageId\""), "camelCase messageId");
        assert!(
            json.contains("\"payment_inbox\""),
            "messageBox value preserved"
        );
        assert!(!json.contains("message_box"), "no snake_case leakage");
        assert!(!json.contains("message_id"), "no snake_case leakage");
    }

    /// Verify acknowledge request wire format.
    #[test]
    fn test_acknowledge_request_format() {
        let params = AcknowledgeMessageParams {
            message_ids: vec!["id1".to_string(), "id2".to_string()],
        };
        let json = serde_json::to_string(&params).unwrap();
        assert_eq!(json, r#"{"messageIds":["id1","id2"]}"#);
    }

    /// Verify listMessages response can be parsed from a sample JSON payload.
    #[test]
    fn test_list_messages_response_parsing() {
        let raw = r#"{
            "status": "success",
            "messages": [
                {
                    "messageId": "abc123",
                    "body": "hello world",
                    "sender": "03xyz",
                    "created_at": "2024-01-01T00:00:00Z",
                    "updated_at": "2024-01-01T00:01:00Z"
                }
            ]
        }"#;
        let resp: ListMessagesResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(resp.status, "success");
        assert_eq!(resp.messages.len(), 1);
        assert_eq!(resp.messages[0].message_id, "abc123");
        assert_eq!(resp.messages[0].body, "hello world");
        assert_eq!(resp.messages[0].sender, "03xyz");
    }

    /// The shared full/lite response parser accepts exactly the documented page
    /// limit and rejects the next byte before either outer JSON parse runs.
    #[test]
    fn list_response_page_limit_is_inclusive_and_precedes_deserialization() {
        let mut body = br#"{"status":"success","messages":[]}"#.to_vec();
        body.resize(super::MAX_LIST_RESPONSE_BYTES, b' ');
        assert_eq!(body.len(), super::MAX_LIST_RESPONSE_BYTES);

        let parsed = super::parse_bounded_list_response(&body)
            .expect("an exactly-at-limit valid response must parse");
        assert!(parsed.messages.is_empty());

        body.push(b' ');
        let error = super::parse_bounded_list_response(&body)
            .expect_err("one byte over the response limit must be rejected");
        assert!(
            matches!(error, MessageBoxError::Validation(ref message) if message.contains("32 MiB page limit")),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn bounded_list_parser_preserves_logical_error_and_json_error_semantics() {
        for body in [
            br#"{"status":"error","description":"relay refused the list"}"#.as_slice(),
            br#"{"status":"error","description":"relay refused the list","messages":[]}"#
                .as_slice(),
        ] {
            let error = super::parse_bounded_list_response(body).unwrap_err();
            assert!(
                matches!(error, MessageBoxError::Auth(ref message) if message == "relay refused the list"),
                "unexpected logical-error result: {error:?}"
            );
        }

        let missing_description =
            super::parse_bounded_list_response(br#"{"status":"error"}"#).unwrap_err();
        assert!(
            matches!(missing_description, MessageBoxError::Auth(ref message) if message == "unknown error")
        );

        for body in [
            br#"{"status":"error","description":null}"#.as_slice(),
            br#"{"status":"error","description":42}"#.as_slice(),
            br#"{"status":"error","description":["not",{"a":"string"}]}"#.as_slice(),
            br#"{"status":"error","description":{"nested":[1,2,3]}}"#.as_slice(),
        ] {
            let error = super::parse_bounded_list_response(body).unwrap_err();
            assert!(
                matches!(error, MessageBoxError::Auth(ref message) if message == "unknown error"),
                "non-string descriptions retain legacy fallback semantics: {error:?}"
            );
        }

        let malformed_success =
            super::parse_bounded_list_response(br#"{"status":"success"}"#).unwrap_err();
        assert!(matches!(malformed_success, MessageBoxError::Json(_)));

        let success_with_unknown_tree = super::parse_bounded_list_response(
            br#"{"status":"success","messages":[],"future":{"nested":[1,2,3]}}"#,
        )
        .expect("unknown success fields must remain forward-compatible");
        assert!(success_with_unknown_tree.messages.is_empty());
    }

    // -----------------------------------------------------------------------
    // HMAC message ID tests
    // -----------------------------------------------------------------------

    /// HMAC message ID must be exactly 64 lowercase hex characters.
    #[tokio::test]
    async fn test_message_id_is_64_hex_chars() {
        let wallet = ArcWallet::new();
        // Use a placeholder recipient pubkey — need a valid compressed pubkey
        let other = ArcWallet::new();
        let other_pk = other
            .get_public_key(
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
            .to_der_hex();

        let id = generate_message_id(&wallet, "test body", &other_pk, None)
            .await
            .expect("generate_message_id");

        assert_eq!(id.len(), 64, "HMAC hex must be 64 chars (32 bytes)");
        assert!(
            id.chars().all(|c| c.is_ascii_hexdigit()),
            "all characters must be hex"
        );
        assert!(
            id.chars().all(|c| !c.is_uppercase()),
            "hex must be lowercase"
        );
    }

    // -----------------------------------------------------------------------
    // list_messages body parsing tests (no HTTP needed)
    // -----------------------------------------------------------------------

    /// Verify wrapped {message, payment} body is unwrapped to the message sub-field.
    #[test]
    fn list_messages_parses_wrapped_body() {
        let raw = r#"{"message": "hello world", "payment": {"tx": [1,2,3]}}"#;
        let split = super::split_message_body(raw);
        assert_eq!(split.inner_body, "hello world");
        assert!(split.payment.is_some(), "payment sub-field must be present");
        assert_eq!(split.raw_payment_envelope.as_deref(), Some(raw));
    }

    /// Non-wrapped bodies pass through and have no payment state.
    #[test]
    fn list_messages_plain_body_passthrough() {
        let plain = "plain body text";
        let split = super::split_message_body(plain);
        assert_eq!(split.inner_body, plain);
        assert!(split.payment.is_none());
        assert!(split.raw_payment_envelope.is_none());
    }

    /// Wrapped body with payment: null must not crash.
    #[test]
    fn list_messages_missing_payment_no_crash() {
        let raw = r#"{"message": "the content", "payment": null}"#;
        let split = super::split_message_body(raw);
        assert_eq!(split.inner_body, "the content");
        assert!(split.payment.is_none(), "payment is none when null");
        assert!(split.raw_payment_envelope.is_none());
    }

    fn payment_client(
        wallet: ArcWallet,
        originator: Option<&str>,
    ) -> crate::MessageBoxClient<ArcWallet> {
        crate::MessageBoxClient::new(
            HOST.to_string(),
            wallet,
            originator.map(str::to_owned),
            bsv::services::overlay_tools::Network::Mainnet,
        )
    }

    fn wallet_output(sender_identity_key: &str, output_index: u32) -> serde_json::Value {
        serde_json::json!({
            "outputIndex": output_index,
            "protocol": "wallet payment",
            "paymentRemittance": {
                "derivationPrefix": "BAU=",
                "derivationSuffix": "Bgc=",
                "senderIdentityKey": sender_identity_key,
            },
        })
    }

    fn basket_output(output_index: u32) -> serde_json::Value {
        serde_json::json!({
            "outputIndex": output_index,
            "protocol": "basket insertion",
            "insertionRemittance": {
                "basket": "  Received Tokens  ",
                "customInstructions": "keep metadata",
                "tags": ["  Paid ", "Invoice-42"],
            },
        })
    }

    fn payment_value(outputs: Vec<serde_json::Value>) -> serde_json::Value {
        serde_json::json!({
            "tx": [1, 2, 3, 4],
            "description": "Recipient payment",
            "outputs": outputs,
        })
    }

    fn payment_envelope(message: serde_json::Value, payment: serde_json::Value) -> String {
        serde_json::json!({
            "futureOuterField": {"must": "survive"},
            "message": message,
            "payment": payment,
        })
        .to_string()
    }

    #[tokio::test]
    async fn detailed_list_skip_retains_exact_envelope_and_legacy_restores_it() {
        let wallet = ArcWallet::internalize_answering(true);
        let sender = wallet.identity_hex().await;
        let client = payment_client(wallet.clone(), None);
        let raw = payment_envelope(
            serde_json::json!("inner message"),
            payment_value(vec![wallet_output(&sender, 0)]),
        );

        let processed = client.process_listed_body(&raw, &sender, false, None).await;
        assert_eq!(processed.inner_body, "inner message");
        assert_eq!(
            processed.payment_outcome,
            crate::ListMessagePaymentOutcome::Skipped
        );
        assert_eq!(
            processed.raw_payment_envelope.as_deref(),
            Some(raw.as_str())
        );
        assert!(wallet.internalize_observations().is_empty());

        let legacy = super::into_legacy_peer_message(crate::PaymentAwarePeerMessage {
            message: PeerMessage {
                message_id: "m1".into(),
                sender,
                recipient: "recipient".into(),
                message_box: "inbox".into(),
                body: processed.inner_body,
            },
            payment_outcome: processed.payment_outcome,
            raw_payment_envelope: processed.raw_payment_envelope,
        });
        assert_eq!(legacy.body, raw, "legacy callers must keep retry data");
    }

    #[tokio::test]
    async fn detailed_list_distinguishes_wallet_failure_and_decline() {
        for (wallet, expected) in [
            (
                ArcWallet::failing_internalize(),
                crate::ListMessagePaymentOutcome::Failed,
            ),
            (
                ArcWallet::internalize_answering(false),
                crate::ListMessagePaymentOutcome::Declined,
            ),
        ] {
            let sender = wallet.identity_hex().await;
            let raw = payment_envelope(
                serde_json::json!("inner"),
                payment_value(vec![wallet_output(&sender, 0)]),
            );
            let client = payment_client(wallet.clone(), None);
            let processed = client.process_listed_body(&raw, &sender, true, None).await;
            assert_eq!(processed.payment_outcome, expected);
            assert_eq!(processed.inner_body, "inner");
            assert_eq!(
                processed.raw_payment_envelope.as_deref(),
                Some(raw.as_str())
            );
            assert_eq!(wallet.internalize_observations().len(), 1);
        }
    }

    #[tokio::test]
    async fn malformed_unknown_and_mixed_payments_are_atomic_and_unprocessable() {
        let wallet = ArcWallet::internalize_answering(true);
        let sender = wallet.identity_hex().await;
        let malformed_payment = serde_json::json!("not an object");
        let missing_remittance = payment_value(vec![serde_json::json!({
            "outputIndex": 0,
            "protocol": "wallet payment"
        })]);
        let missing_protocol = payment_value(vec![serde_json::json!({
            "outputIndex": 0,
            "paymentRemittance": {
                "derivationPrefix": "BAU=",
                "derivationSuffix": "Bgc=",
                "senderIdentityKey": sender,
            }
        })]);
        let missing_output_index = payment_value(vec![serde_json::json!({
            "protocol": "wallet payment",
            "paymentRemittance": {
                "derivationPrefix": "BAU=",
                "derivationSuffix": "Bgc=",
                "senderIdentityKey": sender,
            }
        })]);
        let bad_base64 = payment_value(vec![serde_json::json!({
            "outputIndex": 0,
            "protocol": "wallet payment",
            "paymentRemittance": {
                "derivationPrefix": "not base64!",
                "derivationSuffix": "Bgc=",
                "senderIdentityKey": sender,
            }
        })]);
        let bad_key = payment_value(vec![serde_json::json!({
            "outputIndex": 0,
            "protocol": "wallet payment",
            "paymentRemittance": {
                "derivationPrefix": "BAU=",
                "derivationSuffix": "Bgc=",
                "senderIdentityKey": "04deadbeef",
            }
        })]);
        let bad_basket = payment_value(vec![serde_json::json!({
            "outputIndex": 0,
            "protocol": "basket insertion",
            "insertionRemittance": {"basket": "   "}
        })]);
        let conflicting_remittances = payment_value(vec![serde_json::json!({
            "outputIndex": 0,
            "protocol": "basket insertion",
            "paymentRemittance": {
                "derivationPrefix": "BAU=",
                "derivationSuffix": "Bgc=",
                "senderIdentityKey": sender,
            },
            "insertionRemittance": {"basket": "tokens"}
        })]);
        let unknown = payment_value(vec![serde_json::json!({
            "outputIndex": 0,
            "protocol": "future payment"
        })]);
        let mixed_invalid = payment_value(vec![
            wallet_output(&sender, 0),
            serde_json::json!({"outputIndex": 1, "protocol": "future payment"}),
        ]);
        let client = payment_client(wallet.clone(), None);

        for payment in [
            malformed_payment,
            missing_remittance,
            missing_protocol,
            missing_output_index,
            bad_base64,
            bad_key,
            bad_basket,
            conflicting_remittances,
            unknown,
            mixed_invalid,
        ] {
            let raw = payment_envelope(serde_json::json!("inner"), payment);
            let processed = client.process_listed_body(&raw, &sender, true, None).await;
            assert_eq!(
                processed.payment_outcome,
                crate::ListMessagePaymentOutcome::Unprocessable
            );
            assert_eq!(
                processed.raw_payment_envelope.as_deref(),
                Some(raw.as_str())
            );
        }
        assert!(
            wallet.internalize_observations().is_empty(),
            "no supported subset may be partially internalized"
        );
    }

    #[tokio::test]
    async fn wallet_basket_and_mixed_outputs_use_one_atomic_call() {
        for outputs in [
            vec![wallet_output("KEY", 0)],
            vec![basket_output(0)],
            vec![wallet_output("KEY", 0), basket_output(1)],
        ] {
            let wallet = ArcWallet::internalize_answering(true);
            let sender = wallet.identity_hex().await;
            let expected_output_count = outputs.len();
            let outputs = outputs
                .into_iter()
                .map(|mut output| {
                    if output["protocol"] == "wallet payment" {
                        output["paymentRemittance"]["senderIdentityKey"] =
                            serde_json::json!(sender.clone());
                    }
                    output
                })
                .collect();
            let raw = payment_envelope(serde_json::json!("inner"), payment_value(outputs));
            let client = payment_client(wallet.clone(), Some("app.example"));
            let processed = client
                .process_listed_body(&raw, &sender, true, client.originator())
                .await;
            assert_eq!(
                processed.payment_outcome,
                crate::ListMessagePaymentOutcome::Internalized
            );
            assert!(processed.raw_payment_envelope.is_none());

            let observations = wallet.internalize_observations();
            assert_eq!(observations.len(), 1, "exactly one wallet call per payment");
            assert_eq!(observations[0].1.as_deref(), Some("app.example"));
            assert_eq!(observations[0].0.outputs.len(), expected_output_count);
            for output in &observations[0].0.outputs {
                if let InternalizeOutput::BasketInsertion { insertion, .. } = output {
                    assert_eq!(insertion.basket, "received tokens");
                    assert_eq!(insertion.tags, vec!["paid", "invoice-42"]);
                    assert_eq!(
                        insertion.custom_instructions.as_deref(),
                        Some("keep metadata")
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn mixed_output_call_contains_both_protocols() {
        let wallet = ArcWallet::internalize_answering(true);
        let sender = wallet.identity_hex().await;
        let raw = payment_envelope(
            serde_json::json!("inner"),
            payment_value(vec![wallet_output(&sender, 4), basket_output(9)]),
        );
        let client = payment_client(wallet.clone(), None);
        let processed = client.process_listed_body(&raw, &sender, true, None).await;
        assert_eq!(
            processed.payment_outcome,
            crate::ListMessagePaymentOutcome::Internalized
        );
        let observations = wallet.internalize_observations();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].0.outputs.len(), 2);
        assert!(matches!(
            observations[0].0.outputs[0],
            InternalizeOutput::WalletPayment {
                output_index: 4,
                ..
            }
        ));
        assert!(matches!(
            observations[0].0.outputs[1],
            InternalizeOutput::BasketInsertion {
                output_index: 9,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn encrypted_inner_decrypts_while_skipped_raw_envelope_survives() {
        let sender_wallet = ArcWallet::new();
        let receiver_wallet = ArcWallet::internalize_answering(true);
        let sender = sender_wallet.identity_hex().await;
        let receiver = receiver_wallet.identity_hex().await;
        let encrypted =
            crate::encryption::encrypt_body(&sender_wallet, "authenticated inner", &receiver, None)
                .await
                .expect("encrypt inner");
        let raw = payment_envelope(
            serde_json::json!(encrypted),
            payment_value(vec![wallet_output(&sender, 0)]),
        );
        let client = payment_client(receiver_wallet.clone(), None);

        let processed = client.process_listed_body(&raw, &sender, false, None).await;
        assert_eq!(processed.inner_body, "authenticated inner");
        assert!(processed.authenticated_decrypt);
        assert_eq!(
            processed.payment_outcome,
            crate::ListMessagePaymentOutcome::Skipped
        );
        assert_eq!(
            processed.raw_payment_envelope.as_deref(),
            Some(raw.as_str())
        );
        assert!(receiver_wallet.internalize_observations().is_empty());
    }

    #[tokio::test]
    async fn legacy_body_stays_inner_for_no_payment_and_success() {
        let wallet = ArcWallet::internalize_answering(true);
        let sender = wallet.identity_hex().await;
        let client = payment_client(wallet, None);

        let no_payment = client
            .process_listed_body("plain inner", &sender, true, None)
            .await;
        assert_eq!(
            no_payment.payment_outcome,
            crate::ListMessagePaymentOutcome::NoPayment
        );
        assert_eq!(no_payment.inner_body, "plain inner");
        assert!(no_payment.raw_payment_envelope.is_none());

        let raw = payment_envelope(
            serde_json::json!("paid inner"),
            payment_value(vec![wallet_output(&sender, 0)]),
        );
        let paid = client.process_listed_body(&raw, &sender, true, None).await;
        assert_eq!(
            paid.payment_outcome,
            crate::ListMessagePaymentOutcome::Internalized
        );
        assert_eq!(paid.inner_body, "paid inner");
        assert!(paid.raw_payment_envelope.is_none());
    }

    #[tokio::test]
    async fn oversized_outer_body_is_bounded_unprocessable_for_detailed_and_legacy() {
        let wallet = ArcWallet::internalize_answering(true);
        let client = payment_client(wallet.clone(), None);
        let raw = "x".repeat(super::MAX_LIST_MESSAGE_BODY_BYTES + 1);

        for accept_payments in [false, true] {
            let processed = client
                .process_listed_body(&raw, "not-used-for-bounded-marker", accept_payments, None)
                .await;
            assert_eq!(
                processed.payment_outcome,
                crate::ListMessagePaymentOutcome::Unprocessable
            );
            assert_eq!(processed.inner_body, super::OVERSIZED_MESSAGE_BODY);
            assert!(processed.raw_payment_envelope.is_none());
            assert!(processed.inner_body.len() < 100);
        }
        assert!(wallet.internalize_observations().is_empty());

        let legacy = super::into_legacy_peer_message(crate::PaymentAwarePeerMessage {
            message: PeerMessage {
                message_id: "oversized".into(),
                sender: "sender".into(),
                recipient: "recipient".into(),
                message_box: "inbox".into(),
                body: super::OVERSIZED_MESSAGE_BODY.into(),
            },
            payment_outcome: crate::ListMessagePaymentOutcome::Unprocessable,
            raw_payment_envelope: None,
        });
        assert_eq!(legacy.body, super::OVERSIZED_MESSAGE_BODY);

        let legacy_lite = super::into_legacy_server_message(crate::PaymentAwareServerPeerMessage {
            message: crate::ServerPeerMessage {
                message_id: "oversized".into(),
                body: super::OVERSIZED_MESSAGE_BODY.into(),
                sender: "sender".into(),
                created_at: String::new(),
                updated_at: String::new(),
                acknowledged: None,
                authenticated_decrypt: false,
            },
            payment_outcome: crate::ListMessagePaymentOutcome::Unprocessable,
            raw_payment_envelope: None,
        });
        assert_eq!(legacy_lite.body, super::OVERSIZED_MESSAGE_BODY);
        assert!(!legacy_lite.authenticated_decrypt);
    }

    #[tokio::test]
    async fn oversized_derivation_fields_fail_before_wallet_internalization() {
        use base64::{engine::general_purpose::STANDARD, Engine};

        let wallet = ArcWallet::internalize_answering(true);
        let sender = wallet.identity_hex().await;
        let client = payment_client(wallet.clone(), None);
        let too_many_decoded_bytes =
            STANDARD.encode(vec![7_u8; crate::peer_pay::MAX_DERIVATION_BYTES + 1]);
        assert!(too_many_decoded_bytes.len() <= crate::peer_pay::MAX_DERIVATION_BASE64_BYTES);

        for (prefix, suffix) in [
            (
                "A".repeat(crate::peer_pay::MAX_DERIVATION_BASE64_BYTES + 1),
                "Bgc=".to_string(),
            ),
            ("BAU=".to_string(), too_many_decoded_bytes.clone()),
            (too_many_decoded_bytes, "Bgc=".to_string()),
        ] {
            let payment = payment_value(vec![serde_json::json!({
                "outputIndex": 0,
                "protocol": "wallet payment",
                "paymentRemittance": {
                    "derivationPrefix": prefix,
                    "derivationSuffix": suffix,
                    "senderIdentityKey": sender,
                }
            })]);
            let raw = payment_envelope(serde_json::json!("inner"), payment);
            let processed = client.process_listed_body(&raw, &sender, true, None).await;
            assert_eq!(
                processed.payment_outcome,
                crate::ListMessagePaymentOutcome::Unprocessable
            );
            assert_eq!(processed.inner_body, "inner");
            assert_eq!(
                processed.raw_payment_envelope.as_deref(),
                Some(raw.as_str())
            );
        }
        assert!(wallet.internalize_observations().is_empty());
    }

    #[test]
    fn payment_limits_reject_before_wallet_call() {
        let key = PrivateKey::from_random()
            .expect("key")
            .to_public_key()
            .to_der_hex();
        let base = wallet_output(&key, 0);
        for payment in [
            serde_json::json!({"tx": [], "outputs": [base.clone()]}),
            serde_json::json!({
                "tx": vec![0_u8; crate::peer_pay::MAX_PAYMENT_TX_BYTES + 1],
                "outputs": [base.clone()]
            }),
            serde_json::json!({
                "tx": [1],
                "description": " padded ",
                "outputs": [base.clone()]
            }),
            serde_json::json!({
                "tx": [1],
                "description": "x".repeat(crate::peer_pay::MAX_PAYMENT_DESCRIPTION_BYTES + 1),
                "outputs": [base.clone()]
            }),
            serde_json::json!({
                "tx": [1],
                "description": "é".repeat(26),
                "outputs": [base.clone()]
            }),
            serde_json::json!({
                "tx": [1],
                "description": "control\u{0007}",
                "outputs": [base.clone()]
            }),
            serde_json::json!({
                "tx": [1],
                "outputs": [{
                    "outputIndex": 0,
                    "protocol": "basket insertion",
                    "insertionRemittance": {
                        "basket": "tokens",
                        "customInstructions": "x".repeat(crate::peer_pay::MAX_CUSTOM_INSTRUCTIONS_BYTES + 1)
                    }
                }]
            }),
            serde_json::json!({
                "tx": [1],
                "outputs": [{
                    "outputIndex": 0,
                    "protocol": "basket insertion",
                    "insertionRemittance": {
                        "basket": "tokens",
                        "tags": ["x".repeat(crate::peer_pay::MAX_BASKET_FIELD_BYTES + 1)]
                    }
                }]
            }),
            serde_json::json!({
                "tx": [1],
                "outputs": vec![base.clone(); crate::peer_pay::MAX_PAYMENT_OUTPUTS + 1]
            }),
            serde_json::json!({
                "tx": [1],
                "outputs": [base.clone(), base.clone()]
            }),
        ] {
            assert!(super::build_internalize_args_from_value(&payment).is_err());
        }
    }

    /// `dedup_messages` deduplicates by message_id — first occurrence wins.
    #[test]
    fn test_list_messages_dedup_by_id() {
        use super::dedup_messages;
        use bsv::remittance::types::PeerMessage;

        let msg_a = PeerMessage {
            message_id: "id-1".to_string(),
            sender: "03sender".to_string(),
            recipient: "03me".to_string(),
            message_box: "inbox".to_string(),
            body: "first".to_string(),
        };
        let msg_a_dup = PeerMessage {
            message_id: "id-1".to_string(), // same id — should be deduplicated
            sender: "03sender".to_string(),
            recipient: "03me".to_string(),
            message_box: "inbox".to_string(),
            body: "duplicate".to_string(), // different body — first-seen wins
        };
        let msg_b = PeerMessage {
            message_id: "id-2".to_string(),
            sender: "03sender".to_string(),
            recipient: "03me".to_string(),
            message_box: "inbox".to_string(),
            body: "second".to_string(),
        };

        // Two hosts: host1 has [msg_a, msg_b], host2 has [msg_a_dup]
        let results = vec![vec![msg_a.clone(), msg_b.clone()], vec![msg_a_dup]];
        let deduped = dedup_messages(results);

        assert_eq!(deduped.len(), 2, "must deduplicate to 2 unique messages");
        // First-seen wins: id-1 body must be "first", not "duplicate"
        let first = deduped.iter().find(|m| m.message_id == "id-1").unwrap();
        assert_eq!(first.body, "first", "first-seen must win on deduplication");
    }

    /// HMAC message ID must be deterministic — same inputs produce same output.
    #[tokio::test]
    async fn test_message_id_deterministic() {
        let wallet = ArcWallet::new();
        let other = ArcWallet::new();
        let other_pk = other
            .get_public_key(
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
            .to_der_hex();

        let id1 = generate_message_id(&wallet, "same body", &other_pk, None)
            .await
            .expect("first call");
        let id2 = generate_message_id(&wallet, "same body", &other_pk, None)
            .await
            .expect("second call");

        assert_eq!(id1, id2, "same inputs must produce the same HMAC");
    }

    // -----------------------------------------------------------------------
    // Relay answers, driven through a scripted transport
    // -----------------------------------------------------------------------

    use crate::transport::scripted::ScriptedTransport;
    use serde_json::json;

    const HOST: &str = "https://relay.example";

    fn scripted_client(relay: &Arc<ScriptedTransport>) -> crate::MessageBoxClient<ArcWallet> {
        payment_client(ArcWallet::new(), None).with_transport(relay.clone())
    }

    fn ack_not_found() -> serde_json::Value {
        json!({"status":"error","code":"ERR_INVALID_ACKNOWLEDGMENT","description":"Message not found!"})
    }

    /// The relay persists after it pushes, so an ack can beat the row. The
    /// client retries that one answer and succeeds once the row is visible.
    #[tokio::test]
    async fn ack_is_retried_while_the_row_is_not_yet_visible() {
        let relay = ScriptedTransport::new();
        relay.push(400, &[], ack_not_found());
        relay.push(200, &[], json!({"status":"success"}));
        let client = scripted_client(&relay);

        client
            .acknowledge_message_on_host(HOST, &["m1".to_string()], super::ACK_GRACE)
            .await
            .expect("the second ack lands");
        let sent = relay.sent();
        assert_eq!(sent.len(), 2);
        for request in sent {
            assert_eq!(request.url, format!("{HOST}/acknowledgeMessage"));
            assert_eq!(request.method, "POST");
            assert_eq!(request.body, Some(json!({"messageIds": ["m1"]})));
        }
    }

    /// Past the grace the relay's own refusal reaches the caller, code intact.
    #[tokio::test(start_paused = true)]
    async fn ack_grace_ends_with_the_relay_code() {
        let relay = ScriptedTransport::new();
        for _ in 0..100 {
            relay.push(400, &[], ack_not_found());
        }
        let client = scripted_client(&relay);
        let started = tokio::time::Instant::now();

        let err = client
            .acknowledge_message_on_host(HOST, &["m1".to_string()], super::ACK_GRACE)
            .await
            .expect_err("the row never appears");
        assert!(
            matches!(&err, MessageBoxError::Relay(r) if r.status == 400 && r.code == "ERR_INVALID_ACKNOWLEDGMENT"),
            "{err:?}"
        );
        assert!(err.to_string().contains("ERR_INVALID_ACKNOWLEDGMENT"));
        assert!(started.elapsed() >= std::time::Duration::from_secs(5));
        assert!(relay.sent().len() < 100, "the grace is bounded");
    }

    const RECIPIENT: &str = "02abababababababababababababababababababababababababababababababab";

    /// A refusal on the socket fails every pending live send; each then goes
    /// over HTTP with the id it already emitted, so a receiver that got the
    /// live push dedups the second copy.
    #[tokio::test]
    async fn refused_live_sends_fall_back_with_their_own_ids() {
        use crate::websocket::{lock_waiters, LiveSendAck, PendingAcks};

        let waiters = PendingAcks::default();
        let room_id = format!("{RECIPIENT}-inbox");
        let pending = [
            ("id-a", LiveSendAck::register(&waiters, "id-a", &room_id)),
            ("id-b", LiveSendAck::register(&waiters, "id-b", &room_id)),
        ];
        lock_waiters(&waiters).route(
            "messageFailed",
            &json!({"reason": "Could not verify delivery permission"}),
        );

        let relay = ScriptedTransport::new();
        for id in ["id-a", "id-b"] {
            relay.push(
                200,
                &[],
                json!({"status":"success","message":"sent","results":[{"recipient":RECIPIENT,"messageId":id}]}),
            );
        }
        let client = scripted_client(&relay);
        for (id, ack) in pending {
            let outcome = ack.wait(std::time::Duration::from_secs(1)).await;
            assert!(outcome.is_err(), "the refusal reached {id}");
            let mode = client
                .finish_live_send(
                    outcome,
                    HOST,
                    Some(HOST),
                    RECIPIENT,
                    "inbox",
                    "hello",
                    true,
                    false,
                    id.to_string(),
                    client.rate_limit_deadline(),
                )
                .await
                .expect("HTTP fallback");
            assert!(!mode.is_live());
            assert_eq!(mode.message_id(), id);
        }
        let ids: Vec<_> = relay
            .sent()
            .into_iter()
            .map(|r| r.body.unwrap()["message"]["messageId"].clone())
            .collect();
        assert_eq!(ids, [json!("id-a"), json!("id-b")]);
    }

    /// A pinned client refuses an answer proven by any other key before it
    /// reads the body; the pin ignores case and whitespace. Unpinned, the
    /// client takes whoever answers.
    #[tokio::test]
    async fn a_pinned_client_refuses_other_relays() {
        use crate::transport::scripted::RELAY_KEY;
        const IMPOSTOR: &str = "02eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let accepted = |id: &str| json!({"status":"success","message":"sent","results":[{"recipient":RECIPIENT,"messageId":id}]});

        let relay = ScriptedTransport::new();
        relay.push_from(IMPOSTOR, 200, &[], accepted("forged"));
        relay.push(200, &[], accepted("id-1"));
        let pinned = payment_client(ArcWallet::new(), None)
            .with_expected_relay_key(format!(" {} ", RELAY_KEY.to_ascii_uppercase()))
            .with_transport(relay.clone());
        let err = pinned
            .send_message_to_host(
                HOST,
                RECIPIENT,
                "inbox",
                "hi",
                true,
                false,
                Some("id-1"),
                None,
            )
            .await
            .expect_err("an impostor's answer is refused");
        assert!(
            matches!(&err, MessageBoxError::RelayIdentityMismatch(m) if m.observed.as_deref() == Some(IMPOSTOR)),
            "{err:?}"
        );
        let id = pinned
            .send_message_to_host(
                HOST,
                RECIPIENT,
                "inbox",
                "hi",
                true,
                false,
                Some("id-1"),
                None,
            )
            .await
            .expect("the pinned relay's answer is used");
        assert_eq!(id, "id-1");

        let relay = ScriptedTransport::new();
        relay.push_from(IMPOSTOR, 200, &[], accepted("id-2"));
        let unpinned = scripted_client(&relay);
        let id = unpinned
            .send_message_to_host(
                HOST,
                RECIPIENT,
                "inbox",
                "hi",
                true,
                false,
                Some("id-2"),
                None,
            )
            .await
            .expect("an unpinned client trusts whoever answers");
        assert_eq!(id, "id-2");
    }

    /// A pinned client sends nothing to another host: a call that names one,
    /// even a host that only begins with the pinned one, is refused before
    /// any request. Its own host spelled another way is its own host.
    #[tokio::test]
    async fn a_pinned_client_sends_nothing_to_another_host() {
        use crate::transport::scripted::RELAY_KEY;
        let relay = ScriptedTransport::new();
        relay.push(200, &[], json!({"status":"success","messages":[]}));
        let pinned = payment_client(ArcWallet::new(), None)
            .with_expected_relay_key(RELAY_KEY)
            .with_transport(relay.clone());
        pinned.init_once.set(()).expect("skip the advertisement");

        for other in [
            "https://other.example",
            "https://relay.example.evil",
            "http://relay.example",
            "https://relay.example:8443",
        ] {
            let err = pinned
                .list_messages("inbox", false, Some(other))
                .await
                .expect_err("another host");
            assert!(
                matches!(&err, MessageBoxError::RelayHostRefused(r) if r.requested.starts_with(other)),
                "{other}: {err:?}"
            );
        }
        assert!(relay.sent().is_empty(), "{:?}", relay.sent());

        pinned
            .list_messages("inbox", false, Some("HTTPS://Relay.Example:443"))
            .await
            .expect("the pinned host");
        assert_eq!(relay.sent().len(), 1);
    }

    /// Build an overlay `LookupResolver` with a custom `LookupFacilitator` that
    /// counts every lookup query without hitting the network (bsv-sdk 0.8.1
    /// rejects loopback tracker URLs on non-Local networks via SSRF checks).
    fn counting_lookup_resolver() -> (
        bsv::services::overlay_tools::Network,
        bsv::services::overlay_tools::LookupResolver,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        struct CountingFacilitator(Arc<std::sync::atomic::AtomicUsize>);

        #[async_trait::async_trait]
        impl bsv::services::overlay_tools::LookupFacilitator for CountingFacilitator {
            async fn lookup(
                &self,
                _host: &str,
                _question: &bsv::services::overlay_tools::LookupQuestion,
                _timeout_ms: u64,
            ) -> Result<bsv::services::overlay_tools::LookupAnswer, bsv::services::ServicesError>
            {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(bsv::services::overlay_tools::LookupAnswer::OutputList { outputs: vec![] })
            }
        }

        let lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let network = bsv::services::overlay_tools::Network::Custom(vec![
            "https://tracker.example".to_string(),
        ]);
        let resolver = crate::host_resolution::build_lookup_resolver(&network)
            .with_facilitator(Arc::new(CountingFacilitator(lookups.clone())));
        (network, resolver, lookups)
    }

    /// An ack's ids are in flight until the relay answers, so a subscription
    /// drops a copy instead of re-acking it; only then are they acknowledged.
    #[tokio::test]
    async fn an_acks_ids_are_in_flight_until_the_relay_answers() {
        use crate::client::{AckLedger, AckState};
        use crate::transport::{scripted::RELAY_KEY, HttpTransport, RelayResponse};
        #[derive(Default)]
        struct Observer {
            ledger: std::sync::OnceLock<Arc<std::sync::Mutex<AckLedger>>>,
            state_in_flight: std::sync::Mutex<Option<AckState>>,
        }
        #[async_trait::async_trait]
        impl HttpTransport for Observer {
            async fn fetch(
                &self,
                _url: &str,
                _method: &str,
                _body: Option<Vec<u8>>,
                _headers: Option<std::collections::HashMap<String, String>>,
            ) -> Result<RelayResponse, MessageBoxError> {
                let ledger = self.ledger.get().expect("ledger wired");
                *self.state_in_flight.lock().unwrap() =
                    Some(crate::client::lock_ids(ledger).state("id-1"));
                Ok(RelayResponse {
                    status: 200,
                    headers: Default::default(),
                    body: br#"{"status":"success"}"#.to_vec(),
                    server_identity_key: Some(RELAY_KEY.to_string()),
                })
            }
        }
        let relay = Arc::new(Observer::default());
        let client = pinned_client(relay.clone());
        let _ = relay.ledger.set(client.acked_ids.clone());

        client
            .acknowledge_message(vec!["id-1".to_string()], Some(HOST))
            .await
            .expect("ack");
        assert_eq!(
            *relay.state_in_flight.lock().unwrap(),
            Some(AckState::InFlight)
        );
        assert_eq!(
            crate::client::lock_ids(&client.acked_ids).state("id-1"),
            AckState::Acked
        );
    }

    /// An ack whose caller gives up still records its ids, so a later copy
    /// of the row is acknowledged rather than left on the relay.
    #[tokio::test]
    async fn a_cancelled_ack_still_records_its_ids() {
        use crate::client::AckState;
        use crate::transport::{HttpTransport, RelayResponse};
        struct Silent;
        #[async_trait::async_trait]
        impl HttpTransport for Silent {
            async fn fetch(
                &self,
                _url: &str,
                _method: &str,
                _body: Option<Vec<u8>>,
                _headers: Option<std::collections::HashMap<String, String>>,
            ) -> Result<RelayResponse, MessageBoxError> {
                std::future::pending().await
            }
        }
        let client = pinned_client(Arc::new(Silent));

        let ack = client.acknowledge_message(vec!["id-1".to_string()], Some(HOST));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), ack)
                .await
                .is_err(),
            "the relay never answers"
        );
        assert_eq!(
            crate::client::lock_ids(&client.acked_ids).state("id-1"),
            AckState::Acked
        );
    }

    /// An ack of ids that were all acknowledged before makes one attempt: a
    /// subscription may have deleted the row since, so not found is not
    /// retried.
    #[tokio::test]
    async fn an_ack_of_acknowledged_ids_makes_one_attempt() {
        let relay = ScriptedTransport::new();
        relay.push(
            400,
            &[],
            json!({"status":"error","code":"ERR_INVALID_ACKNOWLEDGMENT","description":"Message not found!"}),
        );
        let client = pinned_client(relay.clone());
        drop(crate::client::AckInFlight::begin(
            &client.acked_ids,
            &["id-1".to_string()],
        ));

        let error = client
            .acknowledge_message(vec!["id-1".to_string()], Some(HOST))
            .await
            .expect_err("not found");
        assert!(
            matches!(&error, MessageBoxError::Relay(r) if r.status == 400 && r.code == "ERR_INVALID_ACKNOWLEDGMENT"),
            "{error:?}"
        );
        assert_eq!(relay.sent().len(), 1);
    }

    fn pinned_client(
        relay: Arc<dyn crate::transport::HttpTransport>,
    ) -> crate::MessageBoxClient<ArcWallet> {
        let client = crate::MessageBoxClient::new(
            HOST.to_string(),
            ArcWallet::new(),
            None,
            bsv::services::overlay_tools::Network::Local,
        )
        .with_expected_relay_key(crate::transport::scripted::RELAY_KEY)
        .with_transport(relay);
        client.init_once.set(()).expect("skip the advertisement");
        client
    }

    /// A re-ack of a row that is already gone costs one request: it is not
    /// retried through the persistence grace.
    #[tokio::test]
    async fn a_reack_of_a_row_already_gone_is_one_request() {
        let relay = ScriptedTransport::new();
        relay.push(
            400,
            &[],
            json!({"status":"error","code":"ERR_INVALID_ACKNOWLEDGMENT","description":"Message not found!"}),
        );
        let client = crate::MessageBoxClient::new(
            HOST.to_string(),
            ArcWallet::new(),
            None,
            bsv::services::overlay_tools::Network::Local,
        )
        .with_transport(relay.clone());

        super::reacknowledge_on_host(&client.http, HOST, "id-1".to_string()).await;
        assert_eq!(relay.sent().len(), 1);
    }

    /// A pinned client never asks the overlay for a host: its send, list and
    /// ack go to its own host alone. An unpinned client on the same tracker
    /// does ask it.
    #[tokio::test]
    async fn a_pinned_client_never_asks_the_overlay_for_a_host() {
        use crate::transport::scripted::RELAY_KEY;
        use std::sync::atomic::Ordering::SeqCst;
        let (network, resolver, lookups) = counting_lookup_resolver();
        let relay = ScriptedTransport::new();
        relay.push(
            200,
            &[],
            json!({"status":"success","message":"sent","results":[{"recipient":RECIPIENT,"messageId":"id-1"}]}),
        );
        relay.push(200, &[], json!({"status":"success","messages":[]}));
        relay.push(200, &[], json!({"status":"success"}));
        let pinned =
            crate::MessageBoxClient::new(HOST.to_string(), ArcWallet::new(), None, network)
                .with_expected_relay_key(RELAY_KEY)
                .with_transport(relay.clone())
                .with_lookup_resolver(resolver);
        pinned.init_once.set(()).expect("skip the advertisement");

        pinned
            .send_message(RECIPIENT, "inbox", "hi", true, false, Some("id-1"), None)
            .await
            .expect("send");
        pinned
            .list_messages("inbox", false, None)
            .await
            .expect("list");
        pinned
            .acknowledge_message(vec!["id-1".to_string()], None)
            .await
            .expect("ack");
        assert_eq!(
            crate::client::lock_ids(&pinned.acked_ids).state("id-1"),
            crate::client::AckState::Acked,
            "an acknowledged id is remembered, so a later copy is acked, not delivered"
        );
        assert_eq!(
            lookups.load(SeqCst),
            0,
            "the pinned client asked the overlay"
        );
        let urls: Vec<String> = relay.sent().into_iter().map(|r| r.url).collect();
        assert_eq!(
            urls,
            [
                format!("{HOST}/sendMessage"),
                format!("{HOST}/listMessages"),
                format!("{HOST}/acknowledgeMessage"),
            ]
        );

        let (unpinned_network, unpinned_resolver, unpinned_lookups) = counting_lookup_resolver();
        let unpinned = crate::MessageBoxClient::new(
            HOST.to_string(),
            ArcWallet::new(),
            None,
            unpinned_network,
        )
        .with_lookup_resolver(unpinned_resolver);
        unpinned
            .resolve_host_for_recipient(RECIPIENT)
            .await
            .expect("its own host when the overlay has none");
        assert!(
            unpinned_lookups.load(SeqCst) > 0,
            "the tracker saw no lookup"
        );
    }

    /// A pinned client refuses a call naming another host before any work
    /// for it: no overlay lookup, no advertisement, no request, and the
    /// one-time init still unrun.
    #[tokio::test]
    async fn a_pinned_client_refuses_another_host_before_it_initializes() {
        use crate::transport::scripted::RELAY_KEY;
        use crate::types::{SendListParams, SetPermissionParams};
        use std::sync::atomic::Ordering::SeqCst;
        const OTHER: Option<&str> = Some("https://other.example");
        let (network, resolver, lookups) = counting_lookup_resolver();
        let relay = ScriptedTransport::new();
        let pinned =
            crate::MessageBoxClient::new(HOST.to_string(), ArcWallet::new(), None, network)
                .with_expected_relay_key(RELAY_KEY)
                .with_transport(relay.clone())
                .with_lookup_resolver(resolver);
        let list = SendListParams {
            recipients: vec![RECIPIENT.to_string()],
            message_box: "inbox".to_string(),
            body: "hi".to_string(),
            skip_encryption: None,
        };
        let permission = SetPermissionParams {
            message_box: "inbox".to_string(),
            sender: None,
            recipient_fee: 0,
        };

        let calls: Vec<(&str, Result<(), MessageBoxError>)> = vec![
            (
                "send_message",
                pinned
                    .send_message(RECIPIENT, "inbox", "hi", false, true, None, OTHER)
                    .await
                    .map(drop),
            ),
            (
                "send_notification",
                pinned
                    .send_notification(RECIPIENT, "hi", OTHER)
                    .await
                    .map(drop),
            ),
            (
                "send_message_to_recipients",
                pinned
                    .send_message_to_recipients(&list, OTHER)
                    .await
                    .map(drop),
            ),
            (
                "get_message_box_quote_multi",
                pinned
                    .get_message_box_quote_multi(&[RECIPIENT], "inbox", OTHER)
                    .await
                    .map(drop),
            ),
            (
                "get_message_box_quote",
                pinned
                    .get_message_box_quote(RECIPIENT, "inbox", OTHER)
                    .await
                    .map(drop),
            ),
            (
                "list_messages_lite",
                pinned.list_messages_lite("inbox", OTHER).await.map(drop),
            ),
            (
                "list_messages",
                pinned.list_messages("inbox", false, OTHER).await.map(drop),
            ),
            (
                "acknowledge_message",
                pinned
                    .acknowledge_message(vec!["id-1".to_string()], OTHER)
                    .await,
            ),
            (
                "register_device",
                pinned
                    .register_device("token", None, None, OTHER)
                    .await
                    .map(drop),
            ),
            (
                "list_registered_devices",
                pinned.list_registered_devices(OTHER).await.map(drop),
            ),
            (
                "set_message_box_permission",
                pinned.set_message_box_permission(permission, OTHER).await,
            ),
            (
                "get_message_box_permission",
                pinned
                    .get_message_box_permission(RECIPIENT, "inbox", None, OTHER)
                    .await
                    .map(drop),
            ),
            (
                "list_message_box_permissions",
                pinned
                    .list_message_box_permissions(None, None, None, OTHER)
                    .await
                    .map(drop),
            ),
            ("leave_room", pinned.leave_room("inbox", OTHER).await),
        ];
        for (call, result) in calls {
            assert!(
                matches!(result, Err(MessageBoxError::RelayHostRefused(_))),
                "{call}: {result:?}"
            );
        }
        assert_eq!(lookups.load(SeqCst), 0, "a refused call asked the overlay");
        assert!(relay.sent().is_empty(), "{:?}", relay.sent());
        assert!(
            pinned.init_once.get().is_none(),
            "a refused call ran the init"
        );
    }

    fn rate_limited(retry_after: u64) -> serde_json::Value {
        json!({"status":"error","reason":"rate_limited","description":"verified identity rate limit exceeded","tier":"uncertified","retry_after":retry_after})
    }

    fn accepted(id: &str) -> serde_json::Value {
        json!({"status":"success","message":"sent","results":[{"recipient":RECIPIENT,"messageId":id}]})
    }

    fn sent_ids(relay: &ScriptedTransport) -> Vec<serde_json::Value> {
        relay
            .sent()
            .into_iter()
            .map(|r| r.body.unwrap()["message"]["messageId"].clone())
            .collect()
    }

    /// A rate-limited send waits the relay's `retry_after` and is resent with
    /// the same id. A wait longer than the client's limit is `RateLimited`,
    /// and the relay stays held: the next send waits without a request.
    #[tokio::test(start_paused = true)]
    async fn a_rate_limited_send_waits_and_keeps_its_id() {
        let s = std::time::Duration::from_secs;
        let relay = ScriptedTransport::new();
        relay.push(429, &[("x-bsv-retry-after", "3")], rate_limited(3));
        relay.push(200, &[], accepted("id-1"));
        let client = scripted_client(&relay).with_rate_limit_wait(s(10));
        let send = |id: &'static str| {
            client.send_message_to_host(HOST, RECIPIENT, "inbox", "hi", true, false, Some(id), None)
        };

        let started = tokio::time::Instant::now();
        assert_eq!(send("id-1").await.expect("resent"), "id-1");
        assert!(started.elapsed() >= s(3));
        assert_eq!(sent_ids(&relay), [json!("id-1"), json!("id-1")]);

        relay.push(429, &[], rate_limited(30));
        let err = send("id-2").await.expect_err("past the wait");
        assert!(
            matches!(&err, MessageBoxError::RateLimited(r) if r.retry_after == s(30)),
            "{err:?}"
        );
        let err = send("id-3").await.expect_err("still held");
        assert!(matches!(err, MessageBoxError::RateLimited(_)), "{err:?}");
        assert_eq!(relay.sent().len(), 3, "a held relay gets no request");
    }

    /// A live send the relay refused for its rate limit holds the relay, so
    /// its HTTP fallback waits out `retry_after` instead of being refused too.
    #[tokio::test(start_paused = true)]
    async fn a_rate_limited_live_send_waits_before_its_http_fallback() {
        let relay = ScriptedTransport::new();
        relay.push(200, &[], accepted("id-a"));
        let client = scripted_client(&relay);
        let refused = MessageBoxError::rate_limited(std::time::Duration::from_secs(4), None);

        let started = tokio::time::Instant::now();
        let mode = client
            .finish_live_send(
                Err(refused),
                HOST,
                Some(HOST),
                RECIPIENT,
                "inbox",
                "hello",
                true,
                false,
                "id-a".to_string(),
                client.rate_limit_deadline(),
            )
            .await
            .expect("HTTP fallback");
        assert_eq!(mode.message_id(), "id-a");
        assert!(started.elapsed() >= std::time::Duration::from_secs(4));
        assert_eq!(sent_ids(&relay), [json!("id-a")]);
    }

    /// Only the not-yet-visible answer is retried; any other refusal is final.
    #[tokio::test(start_paused = true)]
    async fn ack_does_not_retry_other_refusals() {
        let relay = ScriptedTransport::new();
        relay.push(
            400,
            &[],
            json!({"status":"error","code":"ERR_INVALID_MESSAGE_ID","description":"bad id"}),
        );
        let client = scripted_client(&relay);

        let err = client
            .acknowledge_message_on_host(HOST, &["m1".to_string()], super::ACK_GRACE)
            .await
            .expect_err("refused");
        assert!(
            matches!(&err, MessageBoxError::Relay(r) if r.code == "ERR_INVALID_MESSAGE_ID"),
            "{err:?}"
        );
        assert_eq!(relay.sent().len(), 1);
    }

    /// When every host fails a fanned-out list or ack, the call returns the
    /// first host's own refusal, not a summary of the failures.
    #[tokio::test]
    async fn a_call_every_host_refuses_returns_the_first_hosts_refusal() {
        let hosts = [HOST.to_string(), "https://other.example".to_string()];
        let codes = ["ERR_ONE", "ERR_TWO"];
        let relay = ScriptedTransport::new();
        let client = scripted_client(&relay);
        let refuse_both = || {
            for code in codes {
                relay.push(
                    400,
                    &[],
                    json!({"status":"error","code":code,"description":"refused"}),
                );
            }
        };
        // Answers go out in request order: HOST's is the one its request took.
        let hosts_code = |from: usize| {
            let at = relay.sent()[from..]
                .iter()
                .position(|r| r.url.starts_with(HOST))
                .expect("HOST was asked");
            codes[at]
        };
        let code_of = |err: MessageBoxError| match err {
            MessageBoxError::Relay(r) => r.code,
            other => panic!("{other:?}"),
        };

        refuse_both();
        let err = client
            .list_messages_detailed_on_hosts(
                &hosts,
                "inbox",
                false,
                &ListMessagesOptions::default(),
            )
            .await
            .expect_err("every host refused the list");
        assert_eq!(code_of(err), hosts_code(0));

        refuse_both();
        let err = client
            .acknowledge_message_on_hosts(&hosts, &["m1".to_string()], super::ACK_GRACE)
            .await
            .expect_err("every host refused the ack");
        assert_eq!(code_of(err), hosts_code(2));
    }

    /// The relay refuses a sender the recipient has not whitelisted with
    /// `ERR_DELIVERY_BLOCKED`; a payment request says why instead. Any other
    /// refusal keeps the relay's own code.
    #[tokio::test]
    async fn a_blocked_payment_request_names_the_whitelist() {
        let recipient = ArcWallet::new()
            .get_public_key(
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
            .to_der_hex();
        let relay = ScriptedTransport::new();
        relay.push(
            403,
            &[],
            json!({"status":"error","code":"ERR_DELIVERY_BLOCKED","description":"Blocked recipients: x"}),
        );

        relay.push(403, &[], json!({"error":"not_certified"}));
        let client = scripted_client(&relay);
        let request = || client.request_payment_to_host(&recipient, 1000, "rent", u64::MAX, HOST);

        let err = request().await.expect_err("blocked");
        assert!(
            matches!(&err, MessageBoxError::Validation(why) if why.contains("whitelist")),
            "{err:?}"
        );
        let err = request().await.expect_err("not certified");
        assert!(
            matches!(&err, MessageBoxError::Relay(r) if r.code == "not_certified"),
            "{err:?}"
        );
    }

    #[derive(Clone)]
    struct PayingWallet {
        inner: ArcWallet,
        create_calls: Arc<std::sync::Mutex<usize>>,
        decrypt_originators: Arc<std::sync::Mutex<Vec<Option<String>>>>,
        tamper_first_output_sats: bool,
    }

    impl PayingWallet {
        fn new() -> Self {
            Self {
                inner: ArcWallet::new(),
                create_calls: Arc::new(std::sync::Mutex::new(0)),
                decrypt_originators: Arc::new(std::sync::Mutex::new(Vec::new())),
                tamper_first_output_sats: false,
            }
        }

        fn create_call_count(&self) -> usize {
            *self.create_calls.lock().expect("create_calls")
        }

        fn decrypt_originators(&self) -> Vec<Option<String>> {
            self.decrypt_originators
                .lock()
                .expect("decrypt_originators")
                .clone()
        }
    }

    fn build_beef_for_outputs(outputs: &[CreateActionOutput], tamper_first_sats: bool) -> Vec<u8> {
        use bsv::script::LockingScript;
        use bsv::transaction::beef::BEEF_V2;
        use bsv::transaction::{Beef, Transaction, TransactionOutput};

        let mut tx = Transaction::new();
        for (idx, out) in outputs.iter().enumerate() {
            let script = LockingScript::from_binary(out.locking_script.as_deref().unwrap_or(&[]));
            let sats = if tamper_first_sats && idx == 0 {
                out.satoshis.saturating_add(1)
            } else {
                out.satoshis
            };
            tx.outputs.push(TransactionOutput {
                satoshis: Some(sats),
                locking_script: script,
                change: false,
            });
        }
        let raw = tx.to_bytes().expect("tx bytes");
        let mut beef = Beef::new(BEEF_V2);
        beef.merge_raw_tx(&raw, None).expect("merge_raw_tx");
        let mut out = Vec::new();
        beef.to_binary(&mut out).expect("beef binary");
        out
    }

    #[async_trait::async_trait]
    impl WalletInterface for PayingWallet {
        async fn create_action(
            &self,
            args: CreateActionArgs,
            _orig: Option<&str>,
        ) -> Result<CreateActionResult, WalletError> {
            *self.create_calls.lock().expect("create_calls") += 1;
            let outs = args.outputs.as_deref().unwrap_or(&[]);
            let tx_bytes = build_beef_for_outputs(outs, self.tamper_first_output_sats);
            Ok(CreateActionResult {
                txid: Some("00".repeat(32)),
                tx: Some(tx_bytes),
                no_send_change: None,
                send_with_results: None,
                signable_transaction: None,
            })
        }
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
        async fn reveal_counterparty_key_linkage(
            &self,
            args: RevealCounterpartyKeyLinkageArgs,
            orig: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, WalletError> {
            self.inner.reveal_counterparty_key_linkage(args, orig).await
        }
        async fn reveal_specific_key_linkage(
            &self,
            args: RevealSpecificKeyLinkageArgs,
            orig: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, WalletError> {
            self.inner.reveal_specific_key_linkage(args, orig).await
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
            self.decrypt_originators
                .lock()
                .expect("decrypt_originators")
                .push(orig.map(str::to_string));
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
        async fn create_signature(
            &self,
            args: CreateSignatureArgs,
            orig: Option<&str>,
        ) -> Result<CreateSignatureResult, WalletError> {
            self.inner.create_signature(args, orig).await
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
        async fn prove_certificate(
            &self,
            args: ProveCertificateArgs,
            orig: Option<&str>,
        ) -> Result<ProveCertificateResult, WalletError> {
            self.inner.prove_certificate(args, orig).await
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

    #[test]
    fn verify_bound_payment_tx_accepts_valid_and_rejects_tampered_outputs() {
        let out0 = CreateActionOutput {
            locking_script: Some(vec![0x76, 0xa9, 0x14, 0x01, 0x88, 0xac]),
            satoshis: 100,
            output_description: "delivery fee".to_string(),
            basket: None,
            custom_instructions: None,
            tags: None,
        };
        let out1 = CreateActionOutput {
            locking_script: Some(vec![0x76, 0xa9, 0x14, 0x02, 0x88, 0xac]),
            satoshis: 250,
            output_description: "recipient fee".to_string(),
            basket: None,
            custom_instructions: None,
            tags: None,
        };
        let expected = vec![out0.clone(), out1.clone()];
        let valid_beef = build_beef_for_outputs(&expected, false);
        super::verify_bound_payment_tx(&valid_beef, &expected).expect("matching tx accepted");

        // Tampered satoshi value rejected
        let bad_sats = build_beef_for_outputs(&expected, true);
        assert!(super::verify_bound_payment_tx(&bad_sats, &expected).is_err());

        // Reordered outputs rejected
        let reordered = build_beef_for_outputs(&[out1, out0.clone()], false);
        assert!(super::verify_bound_payment_tx(&reordered, &expected).is_err());

        // Missing output rejected
        let short = build_beef_for_outputs(&[out0], false);
        assert!(super::verify_bound_payment_tx(&short, &expected).is_err());
    }

    #[tokio::test]
    async fn send_message_to_host_quotes_target_host_and_emits_canonical_payment() {
        let wallet = PayingWallet::new();
        let recipient = ArcWallet::new().identity_hex().await;
        let server_key = ArcWallet::new().identity_hex().await;
        let relay = ScriptedTransport::new();
        let target_host = "https://target-relay.example";

        // 1. Quote on target_host with both delivery and recipient fees.
        relay.push(
            200,
            &[("x-bsv-auth-identity-key", &server_key)],
            json!({
                "status": "success",
                "quote": {
                    "deliveryFee": 10,
                    "recipientFee": 25
                }
            }),
        );
        // 2. sendMessage response on target_host returning results[].messageId.
        relay.push(
            200,
            &[],
            json!({
                "status": "success",
                "results": [{ "recipient": recipient, "messageId": "msg-paid-1" }]
            }),
        );

        let client = crate::MessageBoxClient::new(
            HOST.to_string(),
            wallet.clone(),
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        )
        .with_transport(relay.clone());

        let msg_id = client
            .send_message_with_options(
                &recipient,
                "premium_inbox",
                "hello paid",
                &crate::types::SendMessageOptions {
                    skip_encryption: true,
                    check_permissions: true,
                    message_id: Some("msg-paid-1".to_string()),
                    maximum_payment: Some(50),
                },
                Some(target_host),
            )
            .await
            .expect("paid send succeeds");

        assert_eq!(msg_id, "msg-paid-1");
        let sent = relay.sent();
        assert_eq!(sent.len(), 2);
        assert!(
            sent[0]
                .url
                .starts_with(&format!("{target_host}/permissions/quote?")),
            "quote must target override/resolved host, got {}",
            sent[0].url
        );
        assert_eq!(sent[1].url, format!("{target_host}/sendMessage"));
        let post_json = sent[1].body.as_ref().expect("sendMessage json");
        let outputs = post_json["payment"]["outputs"]
            .as_array()
            .expect("payment.outputs array");
        assert_eq!(outputs.len(), 2);
        for (idx, out) in outputs.iter().enumerate() {
            assert_eq!(out["outputIndex"], idx);
            assert_eq!(out["protocol"], "wallet payment");
            assert!(out["paymentRemittance"]["derivationPrefix"].is_string());
            assert!(out["paymentRemittance"]["derivationSuffix"].is_string());
            assert!(out["paymentRemittance"]["senderIdentityKey"].is_string());
        }

        // 3. Blocked recipient (-1) and maximum_payment exceeded must fail BEFORE create_action.
        let calls_before = wallet.create_call_count();
        relay.push(
            200,
            &[("x-bsv-auth-identity-key", &server_key)],
            json!({ "status": "success", "quote": { "deliveryFee": 10, "recipientFee": -1 } }),
        );
        let err = client
            .send_message_with_options(
                &recipient,
                "premium_inbox",
                "blocked",
                &crate::types::SendMessageOptions {
                    skip_encryption: true,
                    check_permissions: true,
                    message_id: None,
                    maximum_payment: Some(500),
                },
                Some(target_host),
            )
            .await
            .expect_err("blocked recipient must fail");
        assert!(matches!(err, MessageBoxError::Validation(_)), "{err:?}");
        assert_eq!(wallet.create_call_count(), calls_before);

        relay.push(
            200,
            &[("x-bsv-auth-identity-key", &server_key)],
            json!({ "status": "success", "quote": { "deliveryFee": 10, "recipientFee": 100 } }),
        );
        let err = client
            .send_message_with_options(
                &recipient,
                "premium_inbox",
                "too expensive",
                &crate::types::SendMessageOptions {
                    skip_encryption: true,
                    check_permissions: true,
                    message_id: None,
                    maximum_payment: Some(50),
                },
                Some(target_host),
            )
            .await
            .expect_err("over-budget payment must fail");
        assert!(matches!(err, MessageBoxError::Validation(_)), "{err:?}");
        assert_eq!(wallet.create_call_count(), calls_before);
    }

    #[tokio::test]
    async fn send_message_to_recipients_uses_single_batch_post_and_aggregated_delivery_fee() {
        let wallet = PayingWallet::new();
        let r1 = ArcWallet::new().identity_hex().await;
        let r2 = ArcWallet::new().identity_hex().await;
        let server_key = ArcWallet::new().identity_hex().await;
        let relay = ScriptedTransport::new();

        let client = crate::MessageBoxClient::new(
            HOST.to_string(),
            wallet.clone(),
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        )
        .with_transport(relay.clone());

        // Without skip_encryption: Some(true), batch send must be rejected.
        let err = client
            .send_message_to_recipients(
                &crate::types::SendListParams {
                    recipients: vec![r1.clone(), r2.clone()],
                    message_box: "group_inbox".to_string(),
                    body: "hello".to_string(),
                    skip_encryption: None,
                },
                Some(HOST),
            )
            .await
            .expect_err("batch send requires skip_encryption: Some(true)");
        assert!(matches!(err, MessageBoxError::Validation(_)), "{err:?}");

        // Quote for r1 (delivery 10, recipient 20), quote for r2 (delivery 10, recipient 30),
        // then ONE batch POST /sendMessage.
        relay.push(
            200,
            &[("x-bsv-auth-identity-key", &server_key)],
            json!({ "status": "success", "quote": { "deliveryFee": 10, "recipientFee": 20 } }),
        );
        relay.push(
            200,
            &[("x-bsv-auth-identity-key", &server_key)],
            json!({ "status": "success", "quote": { "deliveryFee": 10, "recipientFee": 30 } }),
        );
        relay.push(
            200,
            &[],
            json!({
                "status": "success",
                "results": [
                    { "recipient": r1, "messageId": "batch-1" },
                    { "recipient": r2, "messageId": "batch-2" }
                ]
            }),
        );

        let res = client
            .send_message_to_recipients(
                &crate::types::SendListParams {
                    recipients: vec![r1.clone(), r2.clone()],
                    message_box: "group_inbox".to_string(),
                    body: "hello group".to_string(),
                    skip_encryption: Some(true),
                },
                Some(HOST),
            )
            .await
            .expect("batch send succeeds");

        assert_eq!(res.sent.len(), 2);
        assert!(res.blocked.is_empty());
        assert!(res.failed.is_empty());

        let sent = relay.sent();
        let posts: Vec<_> = sent
            .iter()
            .filter(|r| r.url.ends_with("/sendMessage"))
            .collect();
        assert_eq!(posts.len(), 1, "must issue ONE batch POST /sendMessage");
        let post_json = posts[0].body.as_ref().expect("batch body json");
        assert_eq!(
            post_json["message"]["recipients"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(
            post_json["message"]["messageId"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(post_json["message"]["body"], "hello group");
        // 1 aggregated delivery fee output (index 0) + 2 recipient fee outputs (indices 1, 2)
        let pay_outputs = post_json["payment"]["outputs"]
            .as_array()
            .expect("batch payment outputs");
        assert_eq!(pay_outputs.len(), 3);
        assert_eq!(pay_outputs[0]["outputIndex"], 0);
        assert_eq!(pay_outputs[1]["outputIndex"], 1);
        assert_eq!(pay_outputs[2]["outputIndex"], 2);
    }

    #[tokio::test]
    async fn list_messages_pagination_follows_has_more_and_enforces_limits() {
        let relay = ScriptedTransport::new();
        let client = scripted_client(&relay);

        // Conflicting offset and skip must fail validation before hitting transport.
        let err = client
            .list_messages_lite_with_options(
                "inbox",
                &ListMessagesOptions {
                    offset: Some(1),
                    skip: Some(2),
                    ..Default::default()
                },
                Some(HOST),
            )
            .await
            .expect_err("offset != skip rejected");
        assert!(matches!(err, MessageBoxError::Validation(_)), "{err:?}");
        assert!(relay.sent().is_empty());

        // Page 1 (hasMore: true, nextOffset: 2) + Page 2 (hasMore: false)
        relay.push(
            200,
            &[],
            json!({
                "status": "success",
                "messages": [
                    { "messageId": "m1", "body": "a", "sender": "02aa", "created_at": "2026-01-01T00:00:01Z" },
                    { "messageId": "m2", "body": "b", "sender": "02aa", "created_at": "2026-01-01T00:00:02Z" }
                ],
                "hasMore": true,
                "nextOffset": 2
            }),
        );
        relay.push(
            200,
            &[],
            json!({
                "status": "success",
                "messages": [
                    { "messageId": "m3", "body": "c", "sender": "02aa", "created_at": "2026-01-01T00:00:03Z" }
                ],
                "hasMore": false
            }),
        );

        let msgs = client
            .list_messages_lite_with_options("inbox", &ListMessagesOptions::default(), Some(HOST))
            .await
            .expect("multi-page list succeeds");
        assert_eq!(msgs.len(), 3);
        let sent = relay.sent();
        assert_eq!(sent.len(), 2);
        let page2_req = sent[1].body.as_ref().expect("page 2 req");
        assert_eq!(page2_req["offset"], 2);

        // max_pages cap enforced when hasMore remains true.
        relay.push(
            200,
            &[],
            json!({
                "status": "success",
                "messages": [
                    { "messageId": "m4", "body": "d", "sender": "02aa", "created_at": "2026-01-01T00:00:04Z" }
                ],
                "hasMore": true,
                "nextOffset": 1
            }),
        );
        let err = client
            .list_messages_lite_with_options(
                "inbox",
                &ListMessagesOptions {
                    max_pages: Some(1),
                    ..Default::default()
                },
                Some(HOST),
            )
            .await
            .expect_err("max_pages exceeded");
        assert!(matches!(err, MessageBoxError::Validation(_)), "{err:?}");
    }

    #[tokio::test]
    async fn list_messages_lite_forwards_originator_to_decrypt() {
        let sender_wallet = ArcWallet::new();
        let recipient_wallet = PayingWallet::new();
        let sender_key = sender_wallet.identity_hex().await;
        let recipient_key = recipient_wallet.inner.identity_hex().await;

        let ciphertext =
            crate::encryption::encrypt_body(&sender_wallet, "secret payload", &recipient_key, None)
                .await
                .expect("encrypt_body");

        let relay = ScriptedTransport::new();
        relay.push(
            200,
            &[],
            json!({
                "status": "success",
                "messages": [{
                    "messageId": "enc-1",
                    "body": ciphertext,
                    "sender": sender_key,
                    "created_at": "2026-01-01T00:00:00Z"
                }]
            }),
        );

        let client = crate::MessageBoxClient::new(
            HOST.to_string(),
            recipient_wallet.clone(),
            Some("app.example.com".to_string()),
            bsv::services::overlay_tools::Network::Mainnet,
        )
        .with_transport(relay);

        let msgs = client
            .list_messages_lite("inbox", Some(HOST))
            .await
            .expect("list_messages_lite");
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].body, "secret payload");
        assert_eq!(
            recipient_wallet.decrypt_originators(),
            vec![Some("app.example.com".to_string())]
        );
    }

    /// P0-2: quote parse/transport errors must never be treated as sendable 0-fee recipients,
    /// and missing delivery-agent keys must fail closed rather than substituting another key.
    #[tokio::test]
    async fn batch_send_excludes_errored_quotes_and_requires_valid_host_agent_key() {
        let r1 = ArcWallet::new().identity_hex().await;
        let r2 = ArcWallet::new().identity_hex().await;
        let relay = ScriptedTransport::new();
        // r1 quote returns malformed JSON -> parse_error; r2 quote returns 200 with deliveryFee=10
        // but missing x-bsv-auth-identity-key header.
        relay.push(200, &[], json!({"unexpected": true}));
        relay.push(
            200,
            &[],
            json!({"status": "success", "quote": {"deliveryFee": 10, "recipientFee": 0}}),
        );
        let client = scripted_client(&relay);
        let res = client
            .send_message_to_recipients(
                &crate::types::SendListParams {
                    recipients: vec![r1.clone(), r2.clone()],
                    message_box: "inbox".to_string(),
                    body: "hello".to_string(),
                    skip_encryption: Some(true),
                },
                Some(HOST),
            )
            .await
            .expect("returns structured result");

        assert!(res.sent.is_empty(), "neither recipient should be sent");
        assert_eq!(res.status, "error");
        // Only the 2 quote GET requests should have been issued (no POST /sendMessage).
        assert_eq!(relay.sent().len(), 2);
        assert!(res.failed.iter().any(|f| f.recipient == r1));
        assert!(res.failed.iter().any(|f| f.recipient == r2));
    }

    /// P0-6: non-advancing pagination (`hasMore: true` with `nextOffset == offset` or empty page)
    /// must fail validation rather than looping forever.
    #[tokio::test]
    async fn pagination_rejects_non_advancing_offset() {
        let relay = ScriptedTransport::new();
        relay.push(
            200,
            &[],
            json!({
                "status": "success",
                "messages": [],
                "hasMore": true,
                "nextOffset": 0
            }),
        );
        let client = scripted_client(&relay);
        let err = client
            .list_messages_lite_with_options("inbox", &ListMessagesOptions::default(), Some(HOST))
            .await
            .expect_err("non-advancing offset must fail");
        assert!(matches!(err, MessageBoxError::Validation(_)), "{err:?}");
        assert_eq!(relay.sent().len(), 1);
    }

    /// P1-5: multi-host listing must sort newest-first BEFORE applying `options.limit`.
    #[tokio::test]
    async fn multi_host_list_sorts_before_truncating_to_limit() {
        let relay = ScriptedTransport::new();
        // Host A returns older message first; Host B returns newer message second.
        relay.push(
            200,
            &[],
            json!({
                "status": "success",
                "messages": [{
                    "messageId": "old-a",
                    "body": "from a",
                    "sender": "02aa",
                    "created_at": "2026-01-01T00:00:01Z"
                }]
            }),
        );
        relay.push(
            200,
            &[],
            json!({
                "status": "success",
                "messages": [{
                    "messageId": "new-b",
                    "body": "from b",
                    "sender": "02bb",
                    "created_at": "2026-01-02T00:00:01Z"
                }]
            }),
        );
        let client = scripted_client(&relay);
        let hosts = vec![HOST.to_string(), "https://other.example".to_string()];
        let opts = ListMessagesOptions {
            limit: Some(1),
            ..Default::default()
        };
        let msgs = client
            .list_messages_detailed_on_hosts(&hosts, "inbox", false, &opts)
            .await
            .expect("multi-host list");
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].message.message_id, "new-b");
    }

    /// P1-6: refusing an ack on a foreign host must not poison `acked_ids`.
    #[tokio::test]
    async fn refused_ack_does_not_poison_acked_ids() {
        let relay = ScriptedTransport::new();
        let client = pinned_client(relay.clone());
        let err = client
            .acknowledge_message(
                vec!["never-acked".to_string()],
                Some("https://other.example"),
            )
            .await
            .expect_err("foreign host refused");
        assert!(matches!(err, MessageBoxError::RelayHostRefused(_)));
        assert_eq!(
            crate::client::lock_ids(&client.acked_ids).state("never-acked"),
            crate::client::AckState::Unacked
        );
    }

    /// P1-8: outbound message bodies exceeding MAX_MESSAGE_BODY_BYTES fail before transport.
    #[tokio::test]
    async fn oversized_outbound_message_rejected_before_transport() {
        let relay = ScriptedTransport::new();
        let client = scripted_client(&relay);
        let huge = "a".repeat(super::MAX_MESSAGE_BODY_BYTES + 1);
        let err = client
            .send_message_to_host(HOST, RECIPIENT, "inbox", &huge, true, false, None, None)
            .await
            .expect_err("oversized body rejected");
        assert!(matches!(err, MessageBoxError::Validation(_)), "{err:?}");
        assert!(relay.sent().is_empty());
    }

    /// P1-1: `reacknowledge_batch_on_host` bisects batches when the relay returns
    /// `400 ERR_INVALID_ACKNOWLEDGMENT`, isolating a single stale/unknown ID so
    /// healthy sibling IDs are still acknowledged cleanly.
    #[tokio::test]
    async fn reacknowledge_batch_bisects_single_stale_id_without_poisoning_siblings() {
        use crate::transport::{HttpTransport, RelayResponse};
        use async_trait::async_trait;
        use std::collections::HashMap;
        use std::sync::Mutex;

        struct StaleRejectTransport {
            acked: Mutex<Vec<String>>,
        }

        #[async_trait]
        impl HttpTransport for StaleRejectTransport {
            async fn fetch(
                &self,
                _url: &str,
                _method: &str,
                body: Option<Vec<u8>>,
                _headers: Option<HashMap<String, String>>,
            ) -> Result<RelayResponse, MessageBoxError> {
                let parsed: serde_json::Value =
                    serde_json::from_slice(&body.unwrap_or_default()).expect("json body");
                let ids: Vec<String> = parsed["messageIds"]
                    .as_array()
                    .expect("messageIds")
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                if ids.iter().any(|id| id == "stale-id") {
                    return Ok(RelayResponse {
                        status: 400,
                        headers: HashMap::new(),
                        body: serde_json::to_vec(&json!({
                            "status": "error",
                            "code": "ERR_INVALID_ACKNOWLEDGMENT",
                            "description": "unknown id"
                        }))
                        .unwrap(),
                        server_identity_key: Some(
                            crate::transport::scripted::RELAY_KEY.to_string(),
                        ),
                    });
                }
                self.acked.lock().unwrap().extend(ids);
                Ok(RelayResponse {
                    status: 200,
                    headers: HashMap::new(),
                    body: serde_json::to_vec(&json!({"status": "success"})).unwrap(),
                    server_identity_key: Some(crate::transport::scripted::RELAY_KEY.to_string()),
                })
            }
        }

        let transport = Arc::new(StaleRejectTransport {
            acked: Mutex::new(Vec::new()),
        });
        let client = crate::MessageBoxClient::new(
            HOST.to_string(),
            ArcWallet::new(),
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        )
        .with_transport(transport.clone());

        let ids = vec![
            "good-1".to_string(),
            "stale-id".to_string(),
            "good-2".to_string(),
            "good-3".to_string(),
        ];
        super::reacknowledge_batch_on_host(&client.http, HOST, &ids).await;

        let mut acked = transport.acked.lock().unwrap().clone();
        acked.sort();
        assert_eq!(acked, vec!["good-1", "good-2", "good-3"]);
    }

    /// P1-8: quote transport/status errors land in `failed` (never `blocked`),
    /// `recipientFee < 0` lands in `blocked` (never duplicated in `failed`),
    /// partial server `results` mark omitted recipients as `failed`, and
    /// conflicting `x-bsv-auth-identity-key` values for the same host fail closed.
    #[tokio::test]
    async fn multi_recipient_quote_errors_omitted_results_and_conflicting_agent_keys() {
        let r1 = ArcWallet::new().identity_hex().await;
        let r2 = ArcWallet::new().identity_hex().await;
        let agent_a = "02cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let agent_b = "03dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

        // 1. One recipient returns HTTP 500 on quote, the other is blocked (recipientFee: -1).
        let relay1 = ScriptedTransport::new();
        relay1.push(500, &[], json!({"status":"error","description":"boom"}));
        relay1.push(
            200,
            &[("x-bsv-auth-identity-key", agent_a)],
            json!({"quote":{"deliveryFee":0,"recipientFee":-1}}),
        );
        let client1 = scripted_client(&relay1);
        let res1 = client1
            .send_message_to_recipients(
                &crate::types::SendListParams {
                    recipients: vec![r1.clone(), r2.clone()],
                    message_box: "inbox".to_string(),
                    body: "hi".to_string(),
                    skip_encryption: Some(true),
                },
                Some(HOST),
            )
            .await
            .expect("structured result");
        assert_eq!(res1.blocked, vec![r2.clone()]);
        assert_eq!(res1.failed.len(), 1);
        assert_eq!(res1.failed[0].recipient, r1);
        assert!(res1.sent.is_empty());

        // 2. Both recipients are sendable (0 fee), but server omits r2 from `results`.
        let relay2 = ScriptedTransport::new();
        relay2.push(
            200,
            &[("x-bsv-auth-identity-key", agent_a)],
            json!({"quote":{"deliveryFee":0,"recipientFee":0}}),
        );
        relay2.push(
            200,
            &[("x-bsv-auth-identity-key", agent_a)],
            json!({"quote":{"deliveryFee":0,"recipientFee":0}}),
        );
        relay2.push(
            200,
            &[],
            json!({"status":"success","results":[{"recipient":r1,"messageId":"m-1"}]}),
        );
        let client2 = scripted_client(&relay2);
        let res2 = client2
            .send_message_to_recipients(
                &crate::types::SendListParams {
                    recipients: vec![r1.clone(), r2.clone()],
                    message_box: "inbox".to_string(),
                    body: "hi".to_string(),
                    skip_encryption: Some(true),
                },
                Some(HOST),
            )
            .await
            .expect("partial result");
        assert_eq!(res2.sent.len(), 1);
        assert_eq!(res2.sent[0].recipient, r1);
        assert_eq!(res2.failed.len(), 1);
        assert_eq!(res2.failed[0].recipient, r2);
        assert_eq!(res2.status, "partial");

        // 3. Conflicting `x-bsv-auth-identity-key` values for the same host fail closed.
        let relay3 = ScriptedTransport::new();
        relay3.push(
            200,
            &[("x-bsv-auth-identity-key", agent_a)],
            json!({"quote":{"deliveryFee":0,"recipientFee":0}}),
        );
        relay3.push(
            200,
            &[("x-bsv-auth-identity-key", agent_b)],
            json!({"quote":{"deliveryFee":0,"recipientFee":0}}),
        );
        let client3 = scripted_client(&relay3);
        let err3 = client3
            .get_message_box_quote_multi(&[r1.as_str(), r2.as_str()], "inbox", Some(HOST))
            .await
            .expect_err("conflicting agent keys for same host must fail");
        assert!(
            matches!(err3, MessageBoxError::RelayIdentityMismatch(_)),
            "{err3:?}"
        );
    }

    /// P1-3: an explicit empty `results: []` array in HTTP 200 `/sendMessage`
    /// batch response MUST mark every recipient failed (`status == "error"`),
    /// never fabricate delivery confirmations.
    #[tokio::test]
    async fn batch_send_rejects_empty_results_array_as_error() {
        let r1 = ArcWallet::new().identity_hex().await;
        let r2 = ArcWallet::new().identity_hex().await;
        let agent = "02cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

        let relay = ScriptedTransport::new();
        relay.push(
            200,
            &[("x-bsv-auth-identity-key", agent)],
            json!({"quote": {"deliveryFee": 0, "recipientFee": 0}}),
        );
        relay.push(
            200,
            &[("x-bsv-auth-identity-key", agent)],
            json!({"quote": {"deliveryFee": 0, "recipientFee": 0}}),
        );
        relay.push(200, &[], json!({"status": "success", "results": []}));

        let client = scripted_client(&relay);
        let res = client
            .send_message_to_recipients(
                &crate::types::SendListParams {
                    recipients: vec![r1.clone(), r2.clone()],
                    message_box: "inbox".to_string(),
                    body: "hello".to_string(),
                    skip_encryption: Some(true),
                },
                Some(HOST),
            )
            .await
            .expect("returns structured SendListResult");

        assert_eq!(res.status, "error");
        assert!(
            res.sent.is_empty(),
            "empty results array must not fabricate sent entries: {:?}",
            res.sent
        );
        assert_eq!(res.failed.len(), 2);
        assert!(res.failed.iter().any(|f| f.recipient == r1));
        assert!(res.failed.iter().any(|f| f.recipient == r2));
    }
}
