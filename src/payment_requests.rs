//! Payment Request System — Rust parity with TypeScript PeerPayClient.
//!
//! Implements the three-mailbox payment request flow:
//! - `payment_requests` — incoming payment requests
//! - `payment_request_responses` — responses to sent requests
//! - `payment_inbox` — actual payments (existing PeerPay)
//!
//! HMAC-based request proofs tie each request to the sender's identity,
//! preventing replay and ensuring directionality.

use std::collections::HashSet;
use std::sync::Arc;

use bsv::auth::utils::create_nonce;
use bsv::primitives::public_key::PublicKey;
use bsv::remittance::types::PeerMessage;
use bsv::wallet::interfaces::{CreateHmacArgs, VerifyHmacArgs, WalletInterface};
use bsv::wallet::types::{Counterparty, CounterpartyType, Protocol};

use crate::client::MessageBoxClient;
use crate::error::MessageBoxError;
use crate::peer_pay::MAX_BSV_SATOSHIS;
use crate::types::{
    IncomingPaymentRequest, ListMessagesOptions, PaymentRequestLimits, PaymentRequestMessage,
    PaymentRequestResponse, PaymentRequestResult, PAYMENT_REQUESTS_MESSAGEBOX,
    PAYMENT_REQUEST_RESPONSES_MESSAGEBOX,
};

const MAX_PAYMENT_REQUEST_DESCRIPTION_BYTES: usize = 2_000;
const MAX_PAYMENT_REQUEST_ID_BYTES: usize = 256;
const MAX_PAYMENT_REQUEST_NOTE_BYTES: usize = 1_000;
const LIVE_PAYMENT_REQUEST_QUEUE_CAPACITY: usize = 128;
const LIVE_PAYMENT_REQUEST_TRACKED_IDS: usize = 4_096;

/// Build the protocol for payment request auth HMACs.
fn payment_request_auth_protocol() -> Protocol {
    Protocol {
        security_level: 2,
        protocol: "payment request auth".to_string(),
    }
}

/// Convert a hex string to raw bytes.
fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, MessageBoxError> {
    hex::decode(hex).map_err(|e| MessageBoxError::Auth(format!("hex decode: {e}")))
}

/// Convert raw bytes to lowercase hex string.
fn bytes_to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn has_control_chars(value: &str) -> bool {
    value
        .chars()
        .any(|c| matches!(c, '\u{0000}'..='\u{001f}' | '\u{007f}'..='\u{009f}'))
}

fn is_valid_request_id(request_id: &str) -> bool {
    !request_id.trim().is_empty()
        && request_id.len() <= MAX_PAYMENT_REQUEST_ID_BYTES
        && !has_control_chars(request_id)
}

fn validate_request_description(description: &str) -> Result<(), MessageBoxError> {
    let trimmed = description.trim();
    if trimmed.is_empty()
        || description.len() > MAX_PAYMENT_REQUEST_DESCRIPTION_BYTES
        || has_control_chars(description)
    {
        return Err(MessageBoxError::Validation(format!(
            "Payment request description must be non-empty, <= {MAX_PAYMENT_REQUEST_DESCRIPTION_BYTES} bytes, and contain no control characters"
        )));
    }
    Ok(())
}

fn validate_optional_note(note: Option<&str>) -> Result<(), MessageBoxError> {
    if let Some(n) = note {
        if n.len() > MAX_PAYMENT_REQUEST_NOTE_BYTES || has_control_chars(n) {
            return Err(MessageBoxError::Validation(format!(
                "Payment request note must be <= {MAX_PAYMENT_REQUEST_NOTE_BYTES} bytes and contain no control characters"
            )));
        }
    }
    Ok(())
}

impl<W: WalletInterface + Clone + 'static + Send + Sync> MessageBoxClient<W> {
    // -----------------------------------------------------------------------
    // Sending payment requests
    // -----------------------------------------------------------------------

    /// Send a payment request to `recipient` for `amount` satoshis.
    ///
    /// Generates a unique request ID and HMAC proof tying the request to the
    /// sender's identity. Returns the request ID and proof (needed for
    /// cancellation).
    ///
    /// Matches TS `PeerPayClient.requestPayment()`.
    pub async fn request_payment(
        &self,
        recipient: &str,
        amount: u64,
        description: &str,
        expires_at: u64,
    ) -> Result<PaymentRequestResult, MessageBoxError> {
        self.request_payment_inner(recipient, amount, description, expires_at, None)
            .await
    }

    /// Send a payment request through one explicitly selected MessageBox host.
    ///
    /// Unlike [`Self::request_payment`], this does not resolve the recipient's
    /// advertised host. This is intended for deployments that pin a particular
    /// relay and must fail closed instead of silently routing through another
    /// advertised MessageBox host.
    pub async fn request_payment_to_host(
        &self,
        recipient: &str,
        amount: u64,
        description: &str,
        expires_at: u64,
        host: &str,
    ) -> Result<PaymentRequestResult, MessageBoxError> {
        self.request_payment_inner(recipient, amount, description, expires_at, Some(host))
            .await
    }

    async fn request_payment_inner(
        &self,
        recipient: &str,
        amount: u64,
        description: &str,
        expires_at: u64,
        host_override: Option<&str>,
    ) -> Result<PaymentRequestResult, MessageBoxError> {
        // A pinned client refuses another host before anything else.
        self.relay_host(host_override)?;
        let recipient = recipient.trim().to_ascii_lowercase();
        if amount == 0 || amount > MAX_BSV_SATOSHIS {
            return Err(MessageBoxError::Validation(format!(
                "Payment request amount must be between 1 and {MAX_BSV_SATOSHIS} satoshis"
            )));
        }
        validate_request_description(description)?;
        if expires_at <= current_time_ms() {
            return Err(MessageBoxError::Validation(
                "Payment request expires_at must be in the future".to_string(),
            ));
        }

        // Generate unique request ID
        let request_id = create_nonce(self.wallet())
            .await
            .map_err(|e| MessageBoxError::Auth(format!("create_nonce request_id: {e}")))?;

        let sender_identity_key = self.get_identity_key().await?;

        // Create HMAC proof: data = requestId + normalized recipient (as UTF-8 bytes)
        let proof_data = format!("{request_id}{recipient}");
        let hmac_result = self
            .wallet()
            .create_hmac(
                CreateHmacArgs {
                    data: proof_data.as_bytes().to_vec(),
                    protocol_id: payment_request_auth_protocol(),
                    key_id: request_id.clone(),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Other,
                        public_key: Some(PublicKey::from_string(&recipient).map_err(|e| {
                            MessageBoxError::Auth(format!("invalid recipient key: {e}"))
                        })?),
                    },
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: None,
                },
                self.originator(),
            )
            .await
            .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

        if hmac_result.hmac.len() != 32 {
            return Err(MessageBoxError::Wallet(format!(
                "create_hmac returned {} bytes, expected 32",
                hmac_result.hmac.len()
            )));
        }

        let request_proof = bytes_to_hex(&hmac_result.hmac);

        let message = PaymentRequestMessage {
            request_id: request_id.clone(),
            sender_identity_key,
            request_proof: request_proof.clone(),
            amount: Some(amount),
            description: Some(description.to_string()),
            expires_at: Some(expires_at),
            cancelled: None,
        };

        let body = serde_json::to_string(&message)?;

        match self
            .send_message(
                &recipient,
                PAYMENT_REQUESTS_MESSAGEBOX,
                &body,
                false,
                false,
                None,
                host_override,
            )
            .await
        {
            Ok(_) => {}
            Err(MessageBoxError::Relay(err)) if err.code == "ERR_DELIVERY_BLOCKED" => {
                return Err(MessageBoxError::Validation(
                    "Payment request blocked — you are not on the recipient's whitelist."
                        .to_string(),
                ));
            }
            Err(e) => return Err(e),
        }

        Ok(PaymentRequestResult {
            request_id,
            request_proof,
        })
    }

    /// Cancel a previously sent payment request.
    ///
    /// Requires the original `request_id` and `request_proof` returned from
    /// `request_payment()`. Sends a cancellation message to the recipient's
    /// `payment_requests` inbox.
    ///
    /// Matches TS `PeerPayClient.cancelPaymentRequest()`.
    pub async fn cancel_payment_request(
        &self,
        recipient: &str,
        request_id: &str,
        request_proof: &str,
        host_override: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        // A pinned client refuses another host before anything else.
        self.relay_host(host_override)?;
        let recipient = recipient.trim().to_ascii_lowercase();
        if !is_valid_request_id(request_id) {
            return Err(MessageBoxError::Validation(
                "cancel_payment_request requires a non-empty request_id without control characters"
                    .to_string(),
            ));
        }
        if !is_valid_proof_hex(request_proof) {
            return Err(MessageBoxError::Validation(
                "cancel_payment_request requires a 64-character lowercase hex request_proof"
                    .to_string(),
            ));
        }
        let sender_identity_key = self.get_identity_key().await?;

        let message = PaymentRequestMessage {
            request_id: request_id.to_string(),
            sender_identity_key,
            request_proof: request_proof.to_string(),
            amount: None,
            description: None,
            expires_at: None,
            cancelled: Some(true),
        };

        let body = serde_json::to_string(&message)?;
        self.send_message(
            &recipient,
            PAYMENT_REQUESTS_MESSAGEBOX,
            &body,
            false,
            false,
            None,
            host_override,
        )
        .await?;

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Receiving and processing payment requests
    // -----------------------------------------------------------------------

    /// List active incoming payment requests with automatic filtering.
    ///
    /// Performs multi-stage filtering matching TS `listIncomingPaymentRequests`:
    /// 1. Parse and validate all messages (bounded pagination)
    /// 2. Collect and verify cancellations scoped by `(sender, request_id)` (HMAC proof check)
    /// 3. Filter: expired, cancelled, out-of-range, invalid proof
    /// 4. Auto-acknowledge filtered messages
    ///
    /// Transient wallet errors during HMAC verification leave the affected
    /// request or cancellation unacknowledged so it can be re-evaluated on a
    /// subsequent poll instead of being permanently deleted.
    ///
    /// Returns only valid, active, in-range requests.
    pub async fn list_incoming_payment_requests(
        &self,
        host_override: Option<&str>,
        limits: Option<PaymentRequestLimits>,
    ) -> Result<Vec<IncomingPaymentRequest>, MessageBoxError> {
        let limits = limits.unwrap_or_default();
        let my_identity_key = self.get_identity_key().await?;

        let messages = self
            .list_messages_with_options(
                PAYMENT_REQUESTS_MESSAGEBOX,
                false,
                &ListMessagesOptions::for_incoming_payments(),
                host_override,
            )
            .await?;

        // Stage 1: Parse all messages and enforce senderIdentityKey == envelope sender
        let mut parsed: Vec<(PeerMessage, PaymentRequestMessage)> = Vec::new();
        let mut malformed_ids: Vec<String> = Vec::new();

        for msg in &messages {
            match serde_json::from_str::<PaymentRequestMessage>(&msg.body) {
                Ok(body)
                    if is_valid_payment_request(&body)
                        && body.sender_identity_key.eq_ignore_ascii_case(&msg.sender) =>
                {
                    parsed.push((msg.clone(), body));
                }
                _ => {
                    malformed_ids.push(msg.message_id.clone());
                }
            }
        }

        // Stage 2: Collect verified cancellations keyed by (sender_lower, request_id)
        // so one sender can never overwrite or mask another sender's cancellation.
        let mut cancelled_requests: HashSet<(String, String)> = HashSet::new();
        let mut unverified_cancellations: HashSet<(String, String)> = HashSet::new();
        let mut cancellation_ids: Vec<String> = Vec::new();

        for (msg, body) in &parsed {
            if body.cancelled == Some(true) {
                match verify_payment_request_proof(
                    self.wallet(),
                    self.originator(),
                    &my_identity_key,
                    &msg.sender,
                    &body.request_id,
                    &body.request_proof,
                )
                .await
                {
                    ProofVerification::Valid => {
                        cancelled_requests
                            .insert((msg.sender.to_ascii_lowercase(), body.request_id.clone()));
                        cancellation_ids.push(msg.message_id.clone());
                    }
                    ProofVerification::Invalid => {
                        malformed_ids.push(msg.message_id.clone());
                    }
                    ProofVerification::WalletError(err) => {
                        tracing::warn!(
                            message_id = %msg.message_id,
                            request_id = %body.request_id,
                            error = %err,
                            "transient wallet error verifying payment request cancellation proof; leaving unacknowledged"
                        );
                        unverified_cancellations
                            .insert((msg.sender.to_ascii_lowercase(), body.request_id.clone()));
                    }
                }
            }
        }

        // Stage 3: Filter active requests
        let now_ms = current_time_ms();

        let mut result: Vec<IncomingPaymentRequest> = Vec::new();
        let mut seen_requests: HashSet<(String, String)> = HashSet::new();
        let mut expired_ids: Vec<String> = Vec::new();
        let mut cancelled_original_ids: Vec<String> = Vec::new();
        let mut out_of_range_ids: Vec<String> = Vec::new();
        let mut duplicate_ids: Vec<String> = Vec::new();

        for (msg, body) in &parsed {
            // Skip cancellation messages themselves
            if body.cancelled == Some(true) {
                continue;
            }

            let amount = match body.amount {
                Some(a) if a > 0 && a <= MAX_BSV_SATOSHIS => a,
                _ => {
                    malformed_ids.push(msg.message_id.clone());
                    continue;
                }
            };
            let description = match &body.description {
                Some(d) if validate_request_description(d).is_ok() => d.clone(),
                _ => {
                    malformed_ids.push(msg.message_id.clone());
                    continue;
                }
            };
            let expires_at = match body.expires_at {
                Some(e) => e,
                None => {
                    malformed_ids.push(msg.message_id.clone());
                    continue;
                }
            };

            // Check expiry
            if expires_at <= now_ms {
                expired_ids.push(msg.message_id.clone());
                continue;
            }

            // Check cancellation scoped to (sender, request_id)
            let request_key = (msg.sender.to_ascii_lowercase(), body.request_id.clone());
            if cancelled_requests.contains(&request_key) {
                cancelled_original_ids.push(msg.message_id.clone());
                continue;
            }
            if unverified_cancellations.contains(&request_key) {
                // A cancellation for this request could not be verified due to a
                // transient wallet error; defer both messages to a future poll.
                continue;
            }

            // Check range
            if amount < limits.min_amount || amount > limits.max_amount {
                out_of_range_ids.push(msg.message_id.clone());
                continue;
            }

            // Verify HMAC proof
            match verify_payment_request_proof(
                self.wallet(),
                self.originator(),
                &my_identity_key,
                &msg.sender,
                &body.request_id,
                &body.request_proof,
            )
            .await
            {
                ProofVerification::Valid => {}
                ProofVerification::Invalid => {
                    malformed_ids.push(msg.message_id.clone());
                    continue;
                }
                ProofVerification::WalletError(err) => {
                    tracing::warn!(
                        message_id = %msg.message_id,
                        request_id = %body.request_id,
                        error = %err,
                        "transient wallet error verifying payment request proof; leaving unacknowledged"
                    );
                    continue;
                }
            }

            // Deduplicate by (sender, request_id) — keep first verified copy, ack duplicates
            if !seen_requests.insert(request_key) {
                duplicate_ids.push(msg.message_id.clone());
                continue;
            }

            result.push(IncomingPaymentRequest {
                message_id: msg.message_id.clone(),
                sender: msg.sender.clone(),
                request_id: body.request_id.clone(),
                amount,
                description,
                expires_at,
            });
        }

        // Stage 4: Acknowledge filtered messages
        let mut ack_ids: Vec<String> = Vec::new();
        ack_ids.extend(expired_ids);
        ack_ids.extend(cancelled_original_ids);
        ack_ids.extend(cancellation_ids);
        ack_ids.extend(out_of_range_ids);
        ack_ids.extend(malformed_ids);
        ack_ids.extend(duplicate_ids);

        if !ack_ids.is_empty() {
            // Best-effort acknowledge — don't fail the listing
            let _ = self.acknowledge_message(ack_ids, host_override).await;
        }

        Ok(result)
    }

    /// Re-fetch and verify an active incoming payment request before fulfilling
    /// or declining it, refusing expired, cancelled, forged, or already-acked requests.
    async fn resolve_fresh_payment_request(
        &self,
        request: &IncomingPaymentRequest,
        host_override: Option<&str>,
    ) -> Result<IncomingPaymentRequest, MessageBoxError> {
        if request.message_id.trim().is_empty() {
            return Err(MessageBoxError::Validation(
                "payment request message_id must not be empty".to_string(),
            ));
        }
        let active = self
            .list_incoming_payment_requests(
                host_override,
                Some(PaymentRequestLimits {
                    min_amount: 1,
                    max_amount: MAX_BSV_SATOSHIS,
                }),
            )
            .await?;

        let fresh = active
            .into_iter()
            .find(|r| {
                r.message_id == request.message_id
                    && r.request_id == request.request_id
                    && r.sender.eq_ignore_ascii_case(&request.sender)
            })
            .ok_or_else(|| {
                MessageBoxError::Validation(format!(
                    "payment request {} is no longer active (missing, expired, or cancelled)",
                    request.request_id
                ))
            })?;

        if fresh.amount != request.amount {
            return Err(MessageBoxError::Validation(format!(
                "payment request {} amount mismatch: expected {} sats, relay has {} sats",
                request.request_id, request.amount, fresh.amount
            )));
        }

        Ok(fresh)
    }

    /// Fulfill a payment request — re-verify live inbox state, send payment, and notify the requester.
    ///
    /// 1. Verifies the request is still active, uncancelled, unexpired, and authentic
    /// 2. Sends the requested amount via PeerPay (honoring `host_override`)
    /// 3. Sends a "paid" response to the requester's response inbox
    /// 4. Acknowledges the original request
    ///
    /// If step 2 (payment) succeeds but step 3 (response) or step 4 (ack) fails,
    /// returns [`MessageBoxError::PartialCompletion`] with stage
    /// [`crate::error::PartialCompletionStage::PaidButResponseFailed`] or
    /// [`crate::error::PartialCompletionStage::PaidButAckFailed`]. Retrying
    /// within the same [`MessageBoxClient`] instance skips the already-completed
    /// payment (and already-sent response) rather than double-paying.
    /// Cross-restart idempotency is not persisted by this client; callers that
    /// persist retry state across process restarts MUST record `message_id` on
    /// `PartialCompletion` and only resume the failed post-payment step.
    ///
    /// Matches TS `PeerPayClient.fulfillPaymentRequest()`.
    pub async fn fulfill_payment_request(
        &self,
        request: &IncomingPaymentRequest,
        note: Option<&str>,
        host_override: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        // A pinned client refuses another host before it pays: refused only
        // at the response, the caller would see an error after paying, and a
        // retry would pay again.
        self.relay_host(host_override)?;
        validate_optional_note(note)?;
        let note_owned = note.map(str::to_string);
        let payment_cache_key = format!("fulfill:{}", request.message_id);
        self.fulfill_payment_request_with(
            request,
            note_owned.as_deref(),
            || async {
                self.resolve_fresh_payment_request(request, host_override)
                    .await
            },
            |sender, amount| async move {
                self.send_payment_with_token_cache(
                    &payment_cache_key,
                    &sender,
                    amount,
                    host_override,
                )
                .await
                .map(Some)
            },
            |sender, body| async move {
                self.send_message(
                    &sender,
                    PAYMENT_REQUEST_RESPONSES_MESSAGEBOX,
                    &body,
                    false,
                    false,
                    None,
                    host_override,
                )
                .await
                .map(|_| ())
            },
            |message_id| async move {
                self.acknowledge_message(vec![message_id], host_override)
                    .await
            },
        )
        .await
    }

    async fn fulfill_payment_request_with<F, FFut, P, PFut, R, RFut, A, AFut>(
        &self,
        request: &IncomingPaymentRequest,
        note: Option<&str>,
        resolve_fresh: F,
        send_payment: P,
        send_response: R,
        acknowledge: A,
    ) -> Result<(), MessageBoxError>
    where
        F: FnOnce() -> FFut,
        FFut: std::future::Future<Output = Result<IncomingPaymentRequest, MessageBoxError>>,
        P: FnOnce(String, u64) -> PFut,
        PFut: std::future::Future<Output = Result<Option<String>, MessageBoxError>>,
        R: FnOnce(String, String) -> RFut,
        RFut: std::future::Future<Output = Result<(), MessageBoxError>>,
        A: FnOnce(String) -> AFut,
        AFut: std::future::Future<Output = Result<(), MessageBoxError>>,
    {
        let _guard = crate::peer_pay::PaymentMutationGuard::acquire(
            &self.active_payment_mutations,
            &request.message_id,
            "fulfill_payment_request",
        )?;

        let already_paid =
            crate::client::lock_ids(&self.paid_payment_requests).contains(&request.message_id);
        let already_responded = crate::client::lock_ids(&self.paid_payment_request_responses)
            .contains(&request.message_id);

        // Step 1: If not already paid in-process, re-verify live inbox state and pay.
        let (sender, request_id, amount, message_id, payment_message_id) = if already_paid {
            (
                request.sender.clone(),
                request.request_id.clone(),
                request.amount,
                request.message_id.clone(),
                None,
            )
        } else {
            let fresh = resolve_fresh().await?;
            let payment_msg_id = send_payment(fresh.sender.clone(), fresh.amount).await?;
            crate::client::lock_ids(&self.paid_payment_requests).insert(fresh.message_id.clone());
            (
                fresh.sender,
                fresh.request_id,
                fresh.amount,
                fresh.message_id,
                payment_msg_id,
            )
        };

        // Step 2: Send "paid" response (skipped on retry if already sent in-process).
        if !already_responded {
            let mut response = PaymentRequestResponse {
                request_id,
                status: "paid".to_string(),
                amount_paid: Some(amount),
                note: None,
                message_id: None,
                sender: None,
            };
            if let Some(n) = note {
                response.note = Some(n.to_string());
            }

            let body = serde_json::to_string(&response)?;
            if let Err(err) = send_response(sender, body).await {
                return Err(MessageBoxError::partial_completion(
                    crate::error::PartialCompletionStage::PaidButResponseFailed,
                    message_id,
                    payment_message_id,
                    err.to_string(),
                ));
            }
            crate::client::lock_ids(&self.paid_payment_request_responses)
                .insert(message_id.clone());
        }

        // Step 3: Acknowledge original request.
        if let Err(err) = acknowledge(message_id.clone()).await {
            return Err(MessageBoxError::partial_completion(
                crate::error::PartialCompletionStage::PaidButAckFailed,
                message_id,
                payment_message_id,
                err.to_string(),
            ));
        }

        Ok(())
    }

    /// Decline a payment request — re-verify active state and notify the requester without sending payment.
    ///
    /// Matches TS `PeerPayClient.declinePaymentRequest()`.
    pub async fn decline_payment_request(
        &self,
        request: &IncomingPaymentRequest,
        note: Option<&str>,
        host_override: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        // A pinned client refuses another host before anything else.
        self.relay_host(host_override)?;
        validate_optional_note(note)?;
        let _guard = crate::peer_pay::PaymentMutationGuard::acquire(
            &self.active_payment_mutations,
            &request.message_id,
            "decline_payment_request",
        )?;

        let fresh = self
            .resolve_fresh_payment_request(request, host_override)
            .await?;

        let mut response = PaymentRequestResponse {
            request_id: fresh.request_id.clone(),
            status: "declined".to_string(),
            amount_paid: None,
            note: None,
            message_id: None,
            sender: None,
        };
        if let Some(n) = note {
            response.note = Some(n.to_string());
        }

        let body = serde_json::to_string(&response)?;
        self.send_message(
            &fresh.sender,
            PAYMENT_REQUEST_RESPONSES_MESSAGEBOX,
            &body,
            false,
            false,
            None,
            host_override,
        )
        .await?;

        // Acknowledge original request
        self.acknowledge_message(vec![fresh.message_id], host_override)
            .await?;

        Ok(())
    }

    /// Listen for live payment requests via WebSocket using default amount limits.
    ///
    /// Wraps `listen_for_live_messages` on the `payment_requests` inbox with a
    /// bounded verification queue (`128` pending messages). Every incoming
    /// message is verified in FIFO order before invoking `on_request`:
    /// - Verified cancellations suppress matching `(sender, request_id)` requests
    /// - `senderIdentityKey` must match the authenticated envelope `sender`
    /// - `amount` must be within `limits.min_amount..=limits.max_amount` and `<= MAX_BSV_SATOSHIS`
    /// - `expiresAt` must be in the future
    /// - `requestProof` must pass `wallet.verify_hmac(...)` under `[2, "payment request auth"]`
    /// - Duplicates per `(sender, request_id)` are dropped via a bounded deduplication set
    ///
    /// Matches TS `PeerPayClient.listenForLivePaymentRequests()`.
    pub async fn listen_for_live_payment_requests(
        &self,
        on_request: Arc<dyn Fn(IncomingPaymentRequest) + Send + Sync>,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        self.listen_for_live_payment_requests_with_limits(
            on_request,
            PaymentRequestLimits::default(),
            override_host,
        )
        .await
    }

    /// Listen for live payment requests via WebSocket with explicit `limits`.
    pub async fn listen_for_live_payment_requests_with_limits(
        &self,
        on_request: Arc<dyn Fn(IncomingPaymentRequest) + Send + Sync>,
        limits: PaymentRequestLimits,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        let effective_host = self.relay_host(override_host)?.to_string();
        let my_identity_key = self.get_identity_key().await?;
        let room_id = format!("{my_identity_key}-{PAYMENT_REQUESTS_MESSAGEBOX}");
        let wallet = self.wallet().clone();
        let originator = self.originator().map(str::to_string);

        let (tx, mut rx) =
            tokio::sync::mpsc::channel::<PeerMessage>(LIVE_PAYMENT_REQUEST_QUEUE_CAPACITY);
        let handle = tokio::spawn(async move {
            let mut seen_requests =
                crate::client::BoundedIdSet::new(LIVE_PAYMENT_REQUEST_TRACKED_IDS);
            let mut cancelled_requests =
                crate::client::BoundedIdSet::new(LIVE_PAYMENT_REQUEST_TRACKED_IDS);
            while let Some(msg) = rx.recv().await {
                if let Some(verified) = verify_live_payment_request_stateful(
                    &wallet,
                    originator.as_deref(),
                    &my_identity_key,
                    &limits,
                    &mut seen_requests,
                    &mut cancelled_requests,
                    msg,
                )
                .await
                {
                    if let Err(payload) =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            on_request(verified)
                        }))
                    {
                        tracing::error!(
                            panic = crate::websocket::format_panic_payload(payload.as_ref()),
                            "live payment request callback panicked"
                        );
                    }
                }
            }
        });

        let wrapper: Arc<dyn Fn(PeerMessage) + Send + Sync> = Arc::new(move |msg: PeerMessage| {
            if let Err(err) = tx.try_send(msg) {
                tracing::warn!(
                    error = %err,
                    "dropping live payment request because verification queue is full or closed"
                );
            }
        });

        if let Err(err) = self
            .listen_for_live_messages(PAYMENT_REQUESTS_MESSAGEBOX, wrapper, override_host)
            .await
        {
            handle.abort();
            return Err(err);
        }

        self.register_live_request_task(effective_host, room_id, handle);
        Ok(())
    }

    /// List responses to payment requests we've sent.
    ///
    /// Returns all valid parsed responses from the `payment_request_responses` inbox
    /// with envelope `message_id` and `sender` populated so callers can
    /// acknowledge responses after handling them.
    /// Unparseable or invalid responses are silently skipped (safeParse behavior).
    ///
    /// Matches TS `PeerPayClient.listPaymentRequestResponses()`.
    pub async fn list_payment_request_responses(
        &self,
        host_override: Option<&str>,
    ) -> Result<Vec<PaymentRequestResponse>, MessageBoxError> {
        let messages = self
            .list_messages_with_options(
                PAYMENT_REQUEST_RESPONSES_MESSAGEBOX,
                false,
                &ListMessagesOptions::for_incoming_payments(),
                host_override,
            )
            .await?;

        let responses = messages
            .into_iter()
            .filter_map(|msg| {
                let mut resp = serde_json::from_str::<PaymentRequestResponse>(&msg.body).ok()?;
                if !is_valid_payment_request_response(&resp) {
                    return None;
                }
                resp.message_id = Some(msg.message_id);
                resp.sender = Some(msg.sender);
                Some(resp)
            })
            .collect();

        Ok(responses)
    }

    /// Listen for live payment request responses via WebSocket.
    ///
    /// Wraps `listen_for_live_messages` on the `payment_request_responses` inbox,
    /// validating each response and populating `message_id` and `sender` from
    /// the envelope. Unparseable or invalid messages are silently skipped.
    ///
    /// Matches TS `PeerPayClient.listenForLivePaymentRequestResponses()`.
    pub async fn listen_for_live_payment_request_responses(
        &self,
        on_response: Arc<dyn Fn(PaymentRequestResponse) + Send + Sync>,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        let wrapper: Arc<dyn Fn(PeerMessage) + Send + Sync> = Arc::new(move |msg: PeerMessage| {
            if let Ok(mut response) = serde_json::from_str::<PaymentRequestResponse>(&msg.body) {
                if !is_valid_payment_request_response(&response) {
                    return;
                }
                response.message_id = Some(msg.message_id);
                response.sender = Some(msg.sender);
                on_response(response);
            }
        });

        self.listen_for_live_messages(PAYMENT_REQUEST_RESPONSES_MESSAGEBOX, wrapper, override_host)
            .await
    }

    // -----------------------------------------------------------------------
    // Permission helpers
    // -----------------------------------------------------------------------

    /// Allow payment requests from a specific identity key.
    ///
    /// Sets recipient_fee to 0 (always allow) for the `payment_requests` inbox.
    ///
    /// Matches TS `PeerPayClient.allowPaymentRequestsFrom()`.
    pub async fn allow_payment_requests_from(
        &self,
        identity_key: &str,
        host_override: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        self.set_message_box_permission(
            crate::types::SetPermissionParams {
                message_box: PAYMENT_REQUESTS_MESSAGEBOX.to_string(),
                sender: Some(identity_key.to_string()),
                recipient_fee: 0,
            },
            host_override,
        )
        .await
    }

    /// Block payment requests from a specific identity key.
    ///
    /// Sets recipient_fee to -1 (blocked) for the `payment_requests` inbox.
    ///
    /// Matches TS `PeerPayClient.blockPaymentRequestsFrom()`.
    pub async fn block_payment_requests_from(
        &self,
        identity_key: &str,
        host_override: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        self.set_message_box_permission(
            crate::types::SetPermissionParams {
                message_box: PAYMENT_REQUESTS_MESSAGEBOX.to_string(),
                sender: Some(identity_key.to_string()),
                recipient_fee: -1,
            },
            host_override,
        )
        .await
    }

    /// List payment request permissions.
    ///
    /// Returns a list of `(identity_key, allowed)` pairs for the
    /// `payment_requests` inbox.
    ///
    /// Matches TS `PeerPayClient.listPaymentRequestPermissions()`.
    pub async fn list_payment_request_permissions(
        &self,
        host_override: Option<&str>,
    ) -> Result<Vec<(String, bool)>, MessageBoxError> {
        let permissions = self
            .list_message_box_permissions(
                Some(PAYMENT_REQUESTS_MESSAGEBOX),
                None,
                None,
                host_override,
            )
            .await?;

        let result = permissions
            .into_iter()
            .filter_map(|p| {
                let allowed = p.status() != "blocked";
                p.sender
                    .filter(|s| !s.is_empty())
                    .map(|sender| (sender, allowed))
            })
            .collect();

        Ok(result)
    }
}

fn current_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn is_valid_proof_hex(proof: &str) -> bool {
    proof.len() == 64
        && proof
            .as_bytes()
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// Constant-time comparison helper for 32-byte HMAC / digest values.
#[allow(dead_code)]
pub(crate) fn ct_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn is_valid_payment_request_response(resp: &PaymentRequestResponse) -> bool {
    if !is_valid_request_id(&resp.request_id) {
        return false;
    }
    if validate_optional_note(resp.note.as_deref()).is_err() {
        return false;
    }
    match resp.status.as_str() {
        "paid" => resp
            .amount_paid
            .is_some_and(|a| a > 0 && a <= MAX_BSV_SATOSHIS),
        "declined" => resp.amount_paid.is_none(),
        _ => false,
    }
}

/// Outcome of verifying a payment request (or cancellation) HMAC proof.
///
/// Separates cryptographically invalid/malformed proofs (safe to auto-acknowledge
/// and drop) from transient wallet backend errors (must NOT auto-acknowledge).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ProofVerification {
    Valid,
    Invalid,
    WalletError(String),
}

async fn verify_payment_request_proof<W: WalletInterface>(
    wallet: &W,
    originator: Option<&str>,
    my_identity_key: &str,
    sender: &str,
    request_id: &str,
    request_proof: &str,
) -> ProofVerification {
    if !is_valid_proof_hex(request_proof) {
        return ProofVerification::Invalid;
    }
    let Ok(proof_bytes) = hex_to_bytes(request_proof) else {
        return ProofVerification::Invalid;
    };
    if proof_bytes.len() != 32 {
        return ProofVerification::Invalid;
    }
    let normalized_my_key = my_identity_key.trim().to_ascii_lowercase();
    let normalized_sender = sender.trim().to_ascii_lowercase();
    let Ok(sender_pk) = PublicKey::from_string(&normalized_sender) else {
        return ProofVerification::Invalid;
    };
    let proof_data = format!("{request_id}{normalized_my_key}");
    match wallet
        .verify_hmac(
            VerifyHmacArgs {
                data: proof_data.as_bytes().to_vec(),
                hmac: proof_bytes,
                protocol_id: payment_request_auth_protocol(),
                key_id: request_id.to_string(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(sender_pk),
                },
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            originator,
        )
        .await
    {
        Ok(r) if r.valid => ProofVerification::Valid,
        Ok(_) | Err(bsv::wallet::error::WalletError::InvalidHmac) => ProofVerification::Invalid,
        Err(e) => ProofVerification::WalletError(e.to_string()),
    }
}

async fn verify_live_payment_request_stateful<W: WalletInterface>(
    wallet: &W,
    originator: Option<&str>,
    my_identity_key: &str,
    limits: &PaymentRequestLimits,
    seen_requests: &mut crate::client::BoundedIdSet,
    cancelled_requests: &mut crate::client::BoundedIdSet,
    msg: PeerMessage,
) -> Option<IncomingPaymentRequest> {
    let body = serde_json::from_str::<PaymentRequestMessage>(&msg.body).ok()?;
    if !is_valid_payment_request(&body) {
        return None;
    }
    if !body.sender_identity_key.eq_ignore_ascii_case(&msg.sender) {
        return None;
    }
    let scoped_key = format!("{}:{}", msg.sender.to_ascii_lowercase(), body.request_id);
    if body.cancelled == Some(true) {
        match verify_payment_request_proof(
            wallet,
            originator,
            my_identity_key,
            &msg.sender,
            &body.request_id,
            &body.request_proof,
        )
        .await
        {
            ProofVerification::Valid => {
                cancelled_requests.insert(scoped_key);
            }
            ProofVerification::Invalid => {}
            ProofVerification::WalletError(err) => {
                tracing::warn!(
                    message_id = %msg.message_id,
                    request_id = %body.request_id,
                    error = %err,
                    "transient wallet error verifying live payment request cancellation proof"
                );
            }
        }
        return None;
    }
    if cancelled_requests.contains(&scoped_key) {
        return None;
    }
    let amount = body.amount.filter(|&a| {
        a > 0 && a <= MAX_BSV_SATOSHIS && a >= limits.min_amount && a <= limits.max_amount
    })?;
    let description = body
        .description
        .filter(|d| validate_request_description(d).is_ok())?;
    let expires_at = body.expires_at?;
    if expires_at <= current_time_ms() {
        return None;
    }
    match verify_payment_request_proof(
        wallet,
        originator,
        my_identity_key,
        &msg.sender,
        &body.request_id,
        &body.request_proof,
    )
    .await
    {
        ProofVerification::Valid => {}
        ProofVerification::Invalid => return None,
        ProofVerification::WalletError(err) => {
            tracing::warn!(
                message_id = %msg.message_id,
                request_id = %body.request_id,
                error = %err,
                "transient wallet error verifying live payment request proof; skipping live delivery"
            );
            return None;
        }
    }
    if !seen_requests.insert(scoped_key) {
        return None;
    }
    Some(IncomingPaymentRequest {
        message_id: msg.message_id,
        sender: msg.sender,
        request_id: body.request_id,
        amount,
        description,
        expires_at,
    })
}

/// Validate and cryptographically verify a single live payment request message
/// before dispatching it to `on_request`.
#[cfg(test)]
pub(crate) async fn verify_live_payment_request<W: WalletInterface>(
    wallet: &W,
    originator: Option<&str>,
    my_identity_key: &str,
    msg: PeerMessage,
) -> Option<IncomingPaymentRequest> {
    let mut seen = crate::client::BoundedIdSet::new(16);
    let mut cancelled = crate::client::BoundedIdSet::new(16);
    verify_live_payment_request_stateful(
        wallet,
        originator,
        my_identity_key,
        &PaymentRequestLimits::default(),
        &mut seen,
        &mut cancelled,
        msg,
    )
    .await
}

/// Validate that a PaymentRequestMessage has the required fields.
///
/// Matches TS `isValidPaymentRequestMessage()`:
/// - Must have `requestId`, `senderIdentityKey`, `requestProof` (non-empty bounded strings without control characters)
/// - Must be either a cancellation (`cancelled: true`) or have `amount`, `description`, `expiresAt`
fn is_valid_payment_request(msg: &PaymentRequestMessage) -> bool {
    if !is_valid_request_id(&msg.request_id)
        || msg.sender_identity_key.is_empty()
        || msg.request_proof.is_empty()
    {
        return false;
    }

    if msg.cancelled == Some(true) {
        return true;
    }

    msg.amount.is_some() && msg.description.is_some() && msg.expires_at.is_some()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use bsv::primitives::private_key::PrivateKey;
    use bsv::wallet::interfaces::GetPublicKeyArgs;
    use bsv::wallet::proto_wallet::ProtoWallet;

    #[test]
    fn payment_request_message_serializes_camel_case() {
        let msg = PaymentRequestMessage {
            request_id: "req-123".to_string(),
            sender_identity_key: "03abc".to_string(),
            request_proof: "deadbeef".to_string(),
            amount: Some(5000),
            description: Some("test payment".to_string()),
            expires_at: Some(1700000000000),
            cancelled: None,
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"requestId\""));
        assert!(json.contains("\"senderIdentityKey\""));
        assert!(json.contains("\"requestProof\""));
        assert!(json.contains("\"expiresAt\""));
        assert!(!json.contains("request_id"));
        assert!(!json.contains("sender_identity_key"));
        assert!(!json.contains("cancelled"));
    }

    #[test]
    fn cancellation_message_serializes_correctly() {
        let msg = PaymentRequestMessage {
            request_id: "req-456".to_string(),
            sender_identity_key: "03def".to_string(),
            request_proof: "cafebabe".to_string(),
            amount: None,
            description: None,
            expires_at: None,
            cancelled: Some(true),
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"cancelled\":true"));
        assert!(!json.contains("amount"));
        assert!(!json.contains("description"));
        assert!(!json.contains("expiresAt"));
    }

    #[test]
    fn payment_request_response_round_trip() {
        let resp = PaymentRequestResponse {
            request_id: "req-789".to_string(),
            status: "paid".to_string(),
            note: Some("done".to_string()),
            amount_paid: Some(5000),
            message_id: None,
            sender: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(!json.contains("messageId"));
        assert!(!json.contains("sender"));
        let back: PaymentRequestResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(back.request_id, "req-789");
        assert_eq!(back.status, "paid");
        assert_eq!(back.amount_paid, Some(5000));
        assert_eq!(back.note, Some("done".to_string()));
        assert_eq!(back.message_id, None);
        assert_eq!(back.sender, None);
    }

    #[test]
    fn declined_response_omits_amount_paid() {
        let resp = PaymentRequestResponse {
            request_id: "req-abc".to_string(),
            status: "declined".to_string(),
            note: None,
            amount_paid: None,
            message_id: None,
            sender: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(!json.contains("amountPaid"));
        assert!(!json.contains("note"));
    }

    #[test]
    fn is_valid_payment_request_validates_correctly() {
        // Valid new request
        let valid = PaymentRequestMessage {
            request_id: "r1".to_string(),
            sender_identity_key: "03abc".to_string(),
            request_proof: "proof".to_string(),
            amount: Some(1000),
            description: Some("test".to_string()),
            expires_at: Some(999999),
            cancelled: None,
        };
        assert!(is_valid_payment_request(&valid));

        // Valid cancellation
        let cancel = PaymentRequestMessage {
            request_id: "r2".to_string(),
            sender_identity_key: "03def".to_string(),
            request_proof: "proof".to_string(),
            amount: None,
            description: None,
            expires_at: None,
            cancelled: Some(true),
        };
        assert!(is_valid_payment_request(&cancel));

        // Invalid: missing request_id
        let bad = PaymentRequestMessage {
            request_id: "".to_string(),
            sender_identity_key: "03abc".to_string(),
            request_proof: "proof".to_string(),
            amount: Some(1000),
            description: Some("test".to_string()),
            expires_at: Some(999999),
            cancelled: None,
        };
        assert!(!is_valid_payment_request(&bad));

        // Invalid: not cancelled but missing amount
        let bad2 = PaymentRequestMessage {
            request_id: "r3".to_string(),
            sender_identity_key: "03abc".to_string(),
            request_proof: "proof".to_string(),
            amount: None,
            description: Some("test".to_string()),
            expires_at: Some(999999),
            cancelled: None,
        };
        assert!(!is_valid_payment_request(&bad2));
    }

    #[test]
    fn payment_request_limits_default() {
        let limits = PaymentRequestLimits::default();
        assert_eq!(limits.min_amount, 1000);
        assert_eq!(limits.max_amount, 10_000_000);
    }

    async fn identity_hex(wallet: &ProtoWallet) -> String {
        wallet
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
            .expect("identity key")
            .public_key
            .to_der_hex()
    }

    /// P1-1: Live payment request verification rejects forged HMACs, mismatched
    /// senderIdentityKey, expired requests, zero amounts, and cancellations,
    /// while admitting cryptographically valid requests.
    #[tokio::test]
    async fn verify_live_payment_request_enforces_hmac_sender_and_expiry() {
        let sender_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let recipient_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let sender_key = identity_hex(&sender_wallet).await;
        let recipient_key = identity_hex(&recipient_wallet).await;
        let request_id = "req-live-1".to_string();
        let proof_data = format!("{request_id}{recipient_key}");
        let valid_hmac = sender_wallet
            .create_hmac(
                CreateHmacArgs {
                    data: proof_data.as_bytes().to_vec(),
                    protocol_id: payment_request_auth_protocol(),
                    key_id: request_id.clone(),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Other,
                        public_key: Some(PublicKey::from_string(&recipient_key).unwrap()),
                    },
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: None,
                },
                None,
            )
            .await
            .unwrap();
        let valid_proof = bytes_to_hex(&valid_hmac.hmac);
        let future_ms = current_time_ms() + 600_000;

        let make_msg = |body: PaymentRequestMessage, envelope_sender: &str| PeerMessage {
            message_id: "m-live-1".to_string(),
            sender: envelope_sender.to_string(),
            recipient: recipient_key.clone(),
            message_box: PAYMENT_REQUESTS_MESSAGEBOX.to_string(),
            body: serde_json::to_string(&body).unwrap(),
        };

        // 1. Valid request is admitted
        let good = verify_live_payment_request(
            &recipient_wallet,
            None,
            &recipient_key,
            make_msg(
                PaymentRequestMessage {
                    request_id: request_id.clone(),
                    sender_identity_key: sender_key.clone(),
                    request_proof: valid_proof.clone(),
                    amount: Some(2500),
                    description: Some("coffee".to_string()),
                    expires_at: Some(future_ms),
                    cancelled: None,
                },
                &sender_key,
            ),
        )
        .await;
        let admitted = good.expect("valid request should pass live verification");
        assert_eq!(admitted.request_id, request_id);
        assert_eq!(admitted.amount, 2500);

        // 2. Forged HMAC proof is rejected
        let forged_proof = "00".repeat(32);
        assert!(verify_live_payment_request(
            &recipient_wallet,
            None,
            &recipient_key,
            make_msg(
                PaymentRequestMessage {
                    request_id: request_id.clone(),
                    sender_identity_key: sender_key.clone(),
                    request_proof: forged_proof,
                    amount: Some(2500),
                    description: Some("forged".to_string()),
                    expires_at: Some(future_ms),
                    cancelled: None,
                },
                &sender_key,
            ),
        )
        .await
        .is_none());

        // 3. Mismatched body.senderIdentityKey vs envelope sender is rejected
        assert!(verify_live_payment_request(
            &recipient_wallet,
            None,
            &recipient_key,
            make_msg(
                PaymentRequestMessage {
                    request_id: request_id.clone(),
                    sender_identity_key: recipient_key.clone(),
                    request_proof: valid_proof.clone(),
                    amount: Some(2500),
                    description: Some("spoofed sender".to_string()),
                    expires_at: Some(future_ms),
                    cancelled: None,
                },
                &sender_key,
            ),
        )
        .await
        .is_none());

        // 4. Expired request is rejected
        assert!(verify_live_payment_request(
            &recipient_wallet,
            None,
            &recipient_key,
            make_msg(
                PaymentRequestMessage {
                    request_id: request_id.clone(),
                    sender_identity_key: sender_key.clone(),
                    request_proof: valid_proof.clone(),
                    amount: Some(2500),
                    description: Some("expired".to_string()),
                    expires_at: Some(1),
                    cancelled: None,
                },
                &sender_key,
            ),
        )
        .await
        .is_none());

        // 5. Zero amount is rejected
        assert!(verify_live_payment_request(
            &recipient_wallet,
            None,
            &recipient_key,
            make_msg(
                PaymentRequestMessage {
                    request_id: request_id.clone(),
                    sender_identity_key: sender_key.clone(),
                    request_proof: valid_proof.clone(),
                    amount: Some(0),
                    description: Some("zero".to_string()),
                    expires_at: Some(future_ms),
                    cancelled: None,
                },
                &sender_key,
            ),
        )
        .await
        .is_none());

        // 6. Out-of-range amount (below default min_amount=1000) is rejected in live path
        assert!(verify_live_payment_request(
            &recipient_wallet,
            None,
            &recipient_key,
            make_msg(
                PaymentRequestMessage {
                    request_id: request_id.clone(),
                    sender_identity_key: sender_key.clone(),
                    request_proof: valid_proof.clone(),
                    amount: Some(500),
                    description: Some("below min".to_string()),
                    expires_at: Some(future_ms),
                    cancelled: None,
                },
                &sender_key,
            ),
        )
        .await
        .is_none());

        // 7. Stateful live verification deduplicates repeats and honors verified cancellations
        let mut seen = crate::client::BoundedIdSet::new(16);
        let mut cancelled = crate::client::BoundedIdSet::new(16);
        let valid_live = make_msg(
            PaymentRequestMessage {
                request_id: request_id.clone(),
                sender_identity_key: sender_key.clone(),
                request_proof: valid_proof.clone(),
                amount: Some(2500),
                description: Some("first".to_string()),
                expires_at: Some(future_ms),
                cancelled: None,
            },
            &sender_key,
        );
        assert!(verify_live_payment_request_stateful(
            &recipient_wallet,
            None,
            &recipient_key,
            &PaymentRequestLimits::default(),
            &mut seen,
            &mut cancelled,
            valid_live.clone(),
        )
        .await
        .is_some());
        assert!(
            verify_live_payment_request_stateful(
                &recipient_wallet,
                None,
                &recipient_key,
                &PaymentRequestLimits::default(),
                &mut seen,
                &mut cancelled,
                valid_live,
            )
            .await
            .is_none(),
            "duplicate live request must be suppressed"
        );
    }

    #[test]
    fn payment_request_response_validation_rejects_malformed_variants() {
        assert!(is_valid_payment_request_response(&PaymentRequestResponse {
            request_id: "req-1".into(),
            status: "paid".into(),
            note: Some("ok".into()),
            amount_paid: Some(1500),
            message_id: None,
            sender: None,
        }));
        assert!(is_valid_payment_request_response(&PaymentRequestResponse {
            request_id: "req-1".into(),
            status: "declined".into(),
            note: None,
            amount_paid: None,
            message_id: None,
            sender: None,
        }));
        // Unknown status
        assert!(!is_valid_payment_request_response(
            &PaymentRequestResponse {
                request_id: "req-1".into(),
                status: "forged".into(),
                note: None,
                amount_paid: Some(1500),
                message_id: None,
                sender: None,
            }
        ));
        // Paid with zero or missing amount
        assert!(!is_valid_payment_request_response(
            &PaymentRequestResponse {
                request_id: "req-1".into(),
                status: "paid".into(),
                note: None,
                amount_paid: Some(0),
                message_id: None,
                sender: None,
            }
        ));
        assert!(!is_valid_payment_request_response(
            &PaymentRequestResponse {
                request_id: "req-1".into(),
                status: "paid".into(),
                note: None,
                amount_paid: None,
                message_id: None,
                sender: None,
            }
        ));
        // Declined carrying amountPaid
        assert!(!is_valid_payment_request_response(
            &PaymentRequestResponse {
                request_id: "req-1".into(),
                status: "declined".into(),
                note: None,
                amount_paid: Some(100),
                message_id: None,
                sender: None,
            }
        ));
        // Control characters in note
        assert!(!is_valid_payment_request_response(
            &PaymentRequestResponse {
                request_id: "req-1".into(),
                status: "declined".into(),
                note: Some("bad\x07note".into()),
                amount_paid: None,
                message_id: None,
                sender: None,
            }
        ));
    }

    #[test]
    fn proof_hex_enforces_lowercase_64_chars_and_ct_eq_works() {
        let lower = "ab".repeat(32);
        let upper = "AB".repeat(32);
        assert!(is_valid_proof_hex(&lower));
        assert!(!is_valid_proof_hex(&upper));
        assert!(!is_valid_proof_hex("ab"));
        assert!(ct_bytes_eq(&[1, 2, 3], &[1, 2, 3]));
        assert!(!ct_bytes_eq(&[1, 2, 3], &[1, 2, 4]));
    }

    /// P1-4: `request_payment_inner` normalizes uppercase/whitespace-padded
    /// `recipient` keys before computing the HMAC proof so the receiver verifies
    /// the proof cleanly.
    #[tokio::test]
    async fn request_payment_normalizes_uppercase_padded_recipient_for_hmac_parity() {
        let sender_key_priv = PrivateKey::from_random().expect("sender key");
        let receiver_key_priv = PrivateKey::from_random().expect("receiver key");
        let sender_key = sender_key_priv.to_public_key().to_der_hex();
        let receiver_key = receiver_key_priv.to_public_key().to_der_hex();
        let sender_wallet = Arc::new(ProtoWallet::new(sender_key_priv));
        let receiver_wallet = Arc::new(ProtoWallet::new(receiver_key_priv));
        let padded_upper = format!("  {}  ", receiver_key.to_ascii_uppercase());

        let relay = crate::transport::scripted::ScriptedTransport::new();
        relay.push(
            200,
            &[],
            serde_json::json!({
                "status": "success",
                "message": "sent",
                "results": [{"recipient": receiver_key, "messageId": "req-msg-1"}]
            }),
        );
        let client = MessageBoxClient::new(
            "https://relay.example".to_string(),
            sender_wallet,
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        )
        .with_transport(relay.clone());

        let future_ms = current_time_ms() + 60_000;
        let res = client
            .request_payment_to_host(
                &padded_upper,
                2500,
                "invoice",
                future_ms,
                "https://relay.example",
            )
            .await
            .expect("request_payment_to_host");

        let sent = relay.sent();
        assert_eq!(sent.len(), 1);
        let wire_body = sent[0]
            .body
            .as_ref()
            .expect("request body")
            .get("message")
            .and_then(|m| m.get("body"))
            .and_then(|b| b.as_str())
            .expect("message body string");
        let decrypted_body =
            crate::encryption::decrypt_body(&receiver_wallet, wire_body, &sender_key, None)
                .await
                .expect("decrypt payment request body");
        let parsed: PaymentRequestMessage =
            serde_json::from_str(&decrypted_body).expect("parse msg");
        assert_eq!(parsed.request_id, res.request_id);
        assert_eq!(parsed.request_proof, res.request_proof);

        assert_eq!(
            verify_payment_request_proof(
                &receiver_wallet,
                None,
                &receiver_key,
                &sender_key,
                &parsed.request_id,
                &parsed.request_proof,
            )
            .await,
            ProofVerification::Valid,
            "receiver must verify HMAC proof created from uppercase/padded recipient"
        );
    }

    /// P0-6: `fulfill_payment_request` surfaces `PartialCompletion` when response
    /// or ack fails after payment, and in-process retries skip already-completed
    /// steps instead of double-paying.
    #[tokio::test]
    async fn fulfill_payment_request_partial_completion_and_in_process_retry_idempotency() {
        use crate::error::PartialCompletionStage;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sender_priv = PrivateKey::from_random().expect("key");
        let sender_key = sender_priv.to_public_key().to_der_hex();
        let wallet = Arc::new(ProtoWallet::new(sender_priv));
        let client = MessageBoxClient::new(
            "https://relay.example".to_string(),
            wallet,
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        );

        let request = IncomingPaymentRequest {
            message_id: "req-msg-42".to_string(),
            sender: sender_key,
            request_id: "req-42".to_string(),
            amount: 5000,
            description: "coffee".to_string(),
            expires_at: current_time_ms() + 60_000,
        };

        let pay_calls = Arc::new(AtomicUsize::new(0));
        let resp_calls = Arc::new(AtomicUsize::new(0));
        let ack_calls = Arc::new(AtomicUsize::new(0));

        // Attempt 1: payment succeeds, "paid" response fails -> PaidButResponseFailed.
        let (p1, r1, a1) = (pay_calls.clone(), resp_calls.clone(), ack_calls.clone());
        let req1 = request.clone();
        let err1 = client
            .fulfill_payment_request_with(
                &request,
                Some("thanks"),
                move || async move { Ok(req1) },
                move |_, _| async move {
                    p1.fetch_add(1, Ordering::SeqCst);
                    Ok(Some("pay-msg-99".to_string()))
                },
                move |_, _| async move {
                    r1.fetch_add(1, Ordering::SeqCst);
                    Err(MessageBoxError::Http(503, "unavailable".to_string()))
                },
                move |_| async move {
                    a1.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
            .await
            .expect_err("attempt 1 must return PartialCompletion");
        match err1 {
            MessageBoxError::PartialCompletion(pc) => {
                assert_eq!(pc.stage, PartialCompletionStage::PaidButResponseFailed);
                assert_eq!(pc.identifier, "req-msg-42");
                assert_eq!(pc.payment_message_id.as_deref(), Some("pay-msg-99"));
            }
            other => panic!("expected PartialCompletion, got {other:?}"),
        }
        assert_eq!(pay_calls.load(Ordering::SeqCst), 1);
        assert_eq!(resp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ack_calls.load(Ordering::SeqCst), 0);

        // Attempt 2: payment MUST be skipped, response succeeds, ack fails -> PaidButAckFailed.
        let (p2, r2, a2) = (pay_calls.clone(), resp_calls.clone(), ack_calls.clone());
        let req2 = request.clone();
        let err2 = client
            .fulfill_payment_request_with(
                &request,
                Some("thanks"),
                move || async move { Ok(req2) },
                move |_, _| async move {
                    p2.fetch_add(1, Ordering::SeqCst);
                    Ok(Some("pay-msg-duplicate".to_string()))
                },
                move |_, _| async move {
                    r2.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                move |_| async move {
                    a2.fetch_add(1, Ordering::SeqCst);
                    Err(MessageBoxError::Http(502, "bad gateway".to_string()))
                },
            )
            .await
            .expect_err("attempt 2 must return PartialCompletion");
        match err2 {
            MessageBoxError::PartialCompletion(pc) => {
                assert_eq!(pc.stage, PartialCompletionStage::PaidButAckFailed);
                assert_eq!(pc.identifier, "req-msg-42");
            }
            other => panic!("expected PartialCompletion, got {other:?}"),
        }
        assert_eq!(
            pay_calls.load(Ordering::SeqCst),
            1,
            "retry MUST NOT double-pay"
        );
        assert_eq!(resp_calls.load(Ordering::SeqCst), 2);
        assert_eq!(ack_calls.load(Ordering::SeqCst), 1);

        // Attempt 3: payment AND response MUST be skipped, ack succeeds -> Ok(()).
        let (p3, r3, a3) = (pay_calls.clone(), resp_calls.clone(), ack_calls.clone());
        let req3 = request.clone();
        client
            .fulfill_payment_request_with(
                &request,
                Some("thanks"),
                move || async move { Ok(req3) },
                move |_, _| async move {
                    p3.fetch_add(1, Ordering::SeqCst);
                    Ok(None)
                },
                move |_, _| async move {
                    r3.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                move |_| async move {
                    a3.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
            .await
            .expect("attempt 3 completes ack");
        assert_eq!(pay_calls.load(Ordering::SeqCst), 1);
        assert_eq!(resp_calls.load(Ordering::SeqCst), 2);
        assert_eq!(ack_calls.load(Ordering::SeqCst), 2);
    }

    #[derive(Clone)]
    struct FlakyHmacWallet {
        inner: Arc<ProtoWallet>,
        fail_verify_hmac: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl WalletInterface for FlakyHmacWallet {
        async fn create_action(
            &self,
            args: bsv::wallet::interfaces::CreateActionArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::CreateActionResult, bsv::wallet::error::WalletError>
        {
            self.inner.create_action(args, orig).await
        }
        async fn sign_action(
            &self,
            args: bsv::wallet::interfaces::SignActionArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::SignActionResult, bsv::wallet::error::WalletError>
        {
            self.inner.sign_action(args, orig).await
        }
        async fn abort_action(
            &self,
            args: bsv::wallet::interfaces::AbortActionArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::AbortActionResult, bsv::wallet::error::WalletError>
        {
            self.inner.abort_action(args, orig).await
        }
        async fn list_actions(
            &self,
            args: bsv::wallet::interfaces::ListActionsArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::ListActionsResult, bsv::wallet::error::WalletError>
        {
            self.inner.list_actions(args, orig).await
        }
        async fn internalize_action(
            &self,
            args: bsv::wallet::interfaces::InternalizeActionArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::InternalizeActionResult, bsv::wallet::error::WalletError>
        {
            self.inner.internalize_action(args, orig).await
        }
        async fn list_outputs(
            &self,
            args: bsv::wallet::interfaces::ListOutputsArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::ListOutputsResult, bsv::wallet::error::WalletError>
        {
            self.inner.list_outputs(args, orig).await
        }
        async fn relinquish_output(
            &self,
            args: bsv::wallet::interfaces::RelinquishOutputArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::RelinquishOutputResult, bsv::wallet::error::WalletError>
        {
            self.inner.relinquish_output(args, orig).await
        }
        async fn get_public_key(
            &self,
            args: bsv::wallet::interfaces::GetPublicKeyArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::GetPublicKeyResult, bsv::wallet::error::WalletError>
        {
            self.inner.get_public_key(args, orig).await
        }
        async fn reveal_counterparty_key_linkage(
            &self,
            args: bsv::wallet::interfaces::RevealCounterpartyKeyLinkageArgs,
            orig: Option<&str>,
        ) -> Result<
            bsv::wallet::interfaces::RevealCounterpartyKeyLinkageResult,
            bsv::wallet::error::WalletError,
        > {
            self.inner.reveal_counterparty_key_linkage(args, orig).await
        }
        async fn reveal_specific_key_linkage(
            &self,
            args: bsv::wallet::interfaces::RevealSpecificKeyLinkageArgs,
            orig: Option<&str>,
        ) -> Result<
            bsv::wallet::interfaces::RevealSpecificKeyLinkageResult,
            bsv::wallet::error::WalletError,
        > {
            self.inner.reveal_specific_key_linkage(args, orig).await
        }
        async fn encrypt(
            &self,
            args: bsv::wallet::interfaces::EncryptArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::EncryptResult, bsv::wallet::error::WalletError>
        {
            self.inner.encrypt(args, orig).await
        }
        async fn decrypt(
            &self,
            args: bsv::wallet::interfaces::DecryptArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::DecryptResult, bsv::wallet::error::WalletError>
        {
            self.inner.decrypt(args, orig).await
        }
        async fn create_hmac(
            &self,
            args: CreateHmacArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::CreateHmacResult, bsv::wallet::error::WalletError>
        {
            self.inner.create_hmac(args, orig).await
        }
        async fn verify_hmac(
            &self,
            args: VerifyHmacArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::VerifyHmacResult, bsv::wallet::error::WalletError>
        {
            if self
                .fail_verify_hmac
                .load(std::sync::atomic::Ordering::Acquire)
            {
                return Err(bsv::wallet::error::WalletError::Internal(
                    "transient wallet lock timeout".to_string(),
                ));
            }
            self.inner.verify_hmac(args, orig).await
        }
        async fn create_signature(
            &self,
            args: bsv::wallet::interfaces::CreateSignatureArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::CreateSignatureResult, bsv::wallet::error::WalletError>
        {
            self.inner.create_signature(args, orig).await
        }
        async fn verify_signature(
            &self,
            args: bsv::wallet::interfaces::VerifySignatureArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::VerifySignatureResult, bsv::wallet::error::WalletError>
        {
            self.inner.verify_signature(args, orig).await
        }
        async fn acquire_certificate(
            &self,
            args: bsv::wallet::interfaces::AcquireCertificateArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::Certificate, bsv::wallet::error::WalletError> {
            self.inner.acquire_certificate(args, orig).await
        }
        async fn list_certificates(
            &self,
            args: bsv::wallet::interfaces::ListCertificatesArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::ListCertificatesResult, bsv::wallet::error::WalletError>
        {
            self.inner.list_certificates(args, orig).await
        }
        async fn prove_certificate(
            &self,
            args: bsv::wallet::interfaces::ProveCertificateArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::ProveCertificateResult, bsv::wallet::error::WalletError>
        {
            self.inner.prove_certificate(args, orig).await
        }
        async fn relinquish_certificate(
            &self,
            args: bsv::wallet::interfaces::RelinquishCertificateArgs,
            orig: Option<&str>,
        ) -> Result<
            bsv::wallet::interfaces::RelinquishCertificateResult,
            bsv::wallet::error::WalletError,
        > {
            self.inner.relinquish_certificate(args, orig).await
        }
        async fn discover_by_identity_key(
            &self,
            args: bsv::wallet::interfaces::DiscoverByIdentityKeyArgs,
            orig: Option<&str>,
        ) -> Result<
            bsv::wallet::interfaces::DiscoverCertificatesResult,
            bsv::wallet::error::WalletError,
        > {
            self.inner.discover_by_identity_key(args, orig).await
        }
        async fn discover_by_attributes(
            &self,
            args: bsv::wallet::interfaces::DiscoverByAttributesArgs,
            orig: Option<&str>,
        ) -> Result<
            bsv::wallet::interfaces::DiscoverCertificatesResult,
            bsv::wallet::error::WalletError,
        > {
            self.inner.discover_by_attributes(args, orig).await
        }
        async fn is_authenticated(
            &self,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::AuthenticatedResult, bsv::wallet::error::WalletError>
        {
            self.inner.is_authenticated(orig).await
        }
        async fn wait_for_authentication(
            &self,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::AuthenticatedResult, bsv::wallet::error::WalletError>
        {
            self.inner.wait_for_authentication(orig).await
        }
        async fn get_height(
            &self,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::GetHeightResult, bsv::wallet::error::WalletError>
        {
            self.inner.get_height(orig).await
        }
        async fn get_header_for_height(
            &self,
            args: bsv::wallet::interfaces::GetHeaderArgs,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::GetHeaderResult, bsv::wallet::error::WalletError>
        {
            self.inner.get_header_for_height(args, orig).await
        }
        async fn get_network(
            &self,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::GetNetworkResult, bsv::wallet::error::WalletError>
        {
            self.inner.get_network(orig).await
        }
        async fn get_version(
            &self,
            orig: Option<&str>,
        ) -> Result<bsv::wallet::interfaces::GetVersionResult, bsv::wallet::error::WalletError>
        {
            self.inner.get_version(orig).await
        }
    }

    /// P1-2: Transient `wallet.verify_hmac` errors MUST NOT permanently
    /// acknowledge/delete valid payment requests or cancellations, whereas
    /// cryptographically invalid proofs ARE acknowledged.
    #[tokio::test]
    async fn list_incoming_payment_requests_does_not_ack_on_transient_wallet_error() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let sender_wallet = ProtoWallet::new(PrivateKey::from_random().expect("sender key"));
        let receiver_priv = PrivateKey::from_random().expect("receiver key");
        let sender_key = identity_hex(&sender_wallet).await;
        let receiver_inner = Arc::new(ProtoWallet::new(receiver_priv));
        let receiver_key = identity_hex(&receiver_inner).await;

        let fail_flag = Arc::new(AtomicBool::new(true));
        let flaky_wallet = FlakyHmacWallet {
            inner: receiver_inner,
            fail_verify_hmac: fail_flag.clone(),
        };

        let make_proof = |req_id: &str| {
            let sw = &sender_wallet;
            let rk = receiver_key.clone();
            let rid = req_id.to_string();
            async move {
                let data = format!("{rid}{rk}");
                let hmac = sw
                    .create_hmac(
                        CreateHmacArgs {
                            data: data.as_bytes().to_vec(),
                            protocol_id: payment_request_auth_protocol(),
                            key_id: rid,
                            counterparty: Counterparty {
                                counterparty_type: CounterpartyType::Other,
                                public_key: Some(PublicKey::from_string(&rk).expect("rk")),
                            },
                            privileged: false,
                            privileged_reason: None,
                            seek_permission: None,
                        },
                        None,
                    )
                    .await
                    .expect("create_hmac");
                bytes_to_hex(&hmac.hmac)
            }
        };

        let future_ms = current_time_ms() + 600_000;
        let proof_active = make_proof("req-active").await;
        let proof_cancel = make_proof("req-cancelled").await;

        let active_body = serde_json::to_string(&PaymentRequestMessage {
            request_id: "req-active".to_string(),
            sender_identity_key: sender_key.clone(),
            request_proof: proof_active,
            amount: Some(5000),
            description: Some("valid invoice".to_string()),
            expires_at: Some(future_ms),
            cancelled: None,
        })
        .expect("serialize active");
        let cancel_orig_body = serde_json::to_string(&PaymentRequestMessage {
            request_id: "req-cancelled".to_string(),
            sender_identity_key: sender_key.clone(),
            request_proof: proof_cancel.clone(),
            amount: Some(4000),
            description: Some("cancelled invoice".to_string()),
            expires_at: Some(future_ms),
            cancelled: None,
        })
        .expect("serialize cancelled orig");
        let cancel_msg_body = serde_json::to_string(&PaymentRequestMessage {
            request_id: "req-cancelled".to_string(),
            sender_identity_key: sender_key.clone(),
            request_proof: proof_cancel,
            amount: None,
            description: None,
            expires_at: None,
            cancelled: Some(true),
        })
        .expect("serialize cancel");
        let forged_body = serde_json::to_string(&PaymentRequestMessage {
            request_id: "req-forged".to_string(),
            sender_identity_key: sender_key.clone(),
            request_proof: "00".repeat(32),
            amount: Some(3000),
            description: Some("forged".to_string()),
            expires_at: Some(future_ms),
            cancelled: None,
        })
        .expect("serialize forged");

        let relay = crate::transport::scripted::ScriptedTransport::new();
        let list_payload = serde_json::json!({
            "status": "success",
            "messages": [
                { "messageId": "m-active", "sender": sender_key, "body": active_body },
                { "messageId": "m-cancel-orig", "sender": sender_key, "body": cancel_orig_body },
                { "messageId": "m-cancel-tomb", "sender": sender_key, "body": cancel_msg_body },
                { "messageId": "m-forged", "sender": sender_key, "body": forged_body }
            ]
        });

        // Poll 1: wallet returns transient Err -> ZERO messages acknowledged!
        relay.push(200, &[], list_payload.clone());
        let client = MessageBoxClient::new(
            "https://relay.example".to_string(),
            flaky_wallet,
            None,
            bsv::services::overlay_tools::Network::Local,
        )
        .with_transport(relay.clone());

        let listed_during_outage = client
            .list_incoming_payment_requests(Some("https://relay.example"), None)
            .await
            .expect("list succeeds during transient wallet error");
        assert!(
            listed_during_outage.is_empty(),
            "unverified requests must not be surfaced while wallet errors"
        );
        let sent_after_poll1 = relay.sent();
        assert_eq!(
            sent_after_poll1.len(),
            1,
            "transient wallet error MUST NOT trigger /acknowledgeMessage; requests: {sent_after_poll1:?}"
        );
        assert!(sent_after_poll1[0].url.ends_with("/listMessages"));

        // Poll 2: wallet recovers -> valid request is returned, cancelled pair + forged are acked.
        fail_flag.store(false, Ordering::Release);
        relay.push(200, &[], list_payload);
        relay.push(200, &[], serde_json::json!({ "status": "success" }));

        let listed_after_recovery = client
            .list_incoming_payment_requests(Some("https://relay.example"), None)
            .await
            .expect("list succeeds after recovery");
        assert_eq!(listed_after_recovery.len(), 1);
        assert_eq!(listed_after_recovery[0].request_id, "req-active");

        let sent_after_poll2 = relay.sent();
        assert_eq!(sent_after_poll2.len(), 3);
        assert!(sent_after_poll2[2].url.ends_with("/acknowledgeMessage"));
        let acked: Vec<String> = sent_after_poll2[2]
            .body
            .as_ref()
            .expect("ack body")
            .get("messageIds")
            .and_then(|v| v.as_array())
            .expect("messageIds")
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        assert!(acked.contains(&"m-forged".to_string()));
        assert!(acked.contains(&"m-cancel-orig".to_string()));
        assert!(acked.contains(&"m-cancel-tomb".to_string()));
        assert!(!acked.contains(&"m-active".to_string()));
    }

    /// P2-4 & P2-6: `cancel_payment_request` normalizes recipient keys and
    /// rejects control characters in `request_id` consistently with
    /// `is_valid_payment_request` and `is_valid_payment_request_response`.
    #[tokio::test]
    async fn cancel_payment_request_normalizes_recipient_and_rejects_control_chars() {
        let sender_priv = PrivateKey::from_random().expect("sender key");
        let receiver_priv = PrivateKey::from_random().expect("receiver key");
        let receiver_key = receiver_priv.to_public_key().to_der_hex();
        let wallet = Arc::new(ProtoWallet::new(sender_priv));
        let relay = crate::transport::scripted::ScriptedTransport::new();
        relay.push(
            200,
            &[],
            serde_json::json!({
                "status": "success",
                "results": [{"recipient": receiver_key, "messageId": "cancel-1"}]
            }),
        );
        let client = MessageBoxClient::new(
            "https://relay.example".to_string(),
            wallet,
            None,
            bsv::services::overlay_tools::Network::Local,
        )
        .with_transport(relay.clone());

        let valid_proof = "ab".repeat(32);
        let err = client
            .cancel_payment_request(
                &receiver_key,
                "bad\x07id",
                &valid_proof,
                Some("https://relay.example"),
            )
            .await
            .expect_err("control char request_id must be rejected");
        assert!(matches!(err, MessageBoxError::Validation(_)));
        assert!(!is_valid_payment_request(&PaymentRequestMessage {
            request_id: "bad\x07id".to_string(),
            sender_identity_key: receiver_key.clone(),
            request_proof: valid_proof.clone(),
            amount: Some(1000),
            description: Some("ok".to_string()),
            expires_at: Some(999_999),
            cancelled: None,
        }));

        let padded_upper = format!("  {}  ", receiver_key.to_ascii_uppercase());
        client
            .cancel_payment_request(
                &padded_upper,
                "req-cancel-ok",
                &valid_proof,
                Some("https://relay.example"),
            )
            .await
            .expect("normalized cancel succeeds");
        let sent = relay.sent();
        assert_eq!(sent.len(), 1);
        let wire_recipient = sent[0]
            .body
            .as_ref()
            .and_then(|b| b.get("message"))
            .and_then(|m| m.get("recipient"))
            .and_then(|r| r.as_str())
            .expect("wire recipient");
        assert_eq!(wire_recipient, receiver_key);
    }
}
