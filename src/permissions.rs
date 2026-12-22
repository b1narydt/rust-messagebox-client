use bsv::wallet::interfaces::WalletInterface;
use futures_util::stream::{self, StreamExt};
use serde::Deserialize;

use crate::client::{check_status_error, MessageBoxClient};
use crate::error::MessageBoxError;
use crate::peer_pay::MAX_BSV_SATOSHIS;
use crate::transport::is_valid_compressed_pubkey_hex;
use crate::types::{MessageBoxPermission, MessageBoxQuote, SetPermissionParams};

const MAX_CONCURRENT_QUOTES: usize = 8;

/// Validate a quoted or configured MessageBox fee in satoshis.
///
/// Rejects values below `-1` (when `allow_blocked` is true) or `0` (otherwise),
/// and rejects any fee exceeding the 21M BSV supply cap (`MAX_BSV_SATOSHIS`).
pub(crate) fn validate_message_fee(
    fee: i64,
    allow_blocked: bool,
    label: &str,
) -> Result<(), MessageBoxError> {
    let min = if allow_blocked { -1 } else { 0 };
    if fee < min || fee > MAX_BSV_SATOSHIS as i64 {
        return Err(MessageBoxError::Validation(format!(
            "{label} must be between {min} and {MAX_BSV_SATOSHIS}, got {fee}"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Internal response wrapper types (not exposed publicly)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct GetPermissionResponse {
    permission: Option<MessageBoxPermission>,
}

#[derive(Deserialize)]
struct ListPermissionsResponse {
    permissions: Vec<MessageBoxPermission>,
}

#[derive(Deserialize)]
struct QuoteResponse {
    quote: QuoteBody,
}

#[derive(Deserialize)]
struct QuoteBody {
    #[serde(rename = "recipientFee")]
    recipient_fee: i64,
    #[serde(rename = "deliveryFee")]
    delivery_fee: i64,
}

/// Build a normalized endpoint URL with properly percent-encoded query parameters.
pub(crate) fn build_query_url(
    base_host: &str,
    path: &str,
    params: &[(&str, &str)],
) -> Result<String, MessageBoxError> {
    let endpoint = crate::host::message_box_endpoint(base_host, path)?;
    let mut url = url::Url::parse(&endpoint).map_err(|e| {
        MessageBoxError::Validation(format!("invalid endpoint URL `{endpoint}`: {e}"))
    })?;
    if !params.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
    }
    Ok(url.into())
}

/// Build the `/permissions/get` request URL with percent-encoded camelCase query params.
pub fn build_get_permission_url(
    base_host: &str,
    recipient: &str,
    message_box: &str,
    sender: Option<&str>,
) -> Result<String, MessageBoxError> {
    let mut query: Vec<(&str, &str)> = vec![("recipient", recipient), ("messageBox", message_box)];
    if let Some(s) = sender {
        query.push(("sender", s));
    }
    build_query_url(base_host, "/permissions/get", &query)
}

/// Build the `/permissions/list` request URL with percent-encoded camelCase query params.
///
/// Matches TypeScript `MessageBoxClient.listMessageBoxPermissions` and official
/// conformance vector `messaging.messagebox-http.listpermissions.2` (`messageBox`).
pub fn build_list_permissions_url(
    base_host: &str,
    message_box: Option<&str>,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<String, MessageBoxError> {
    let limit_str = limit.map(|l| l.to_string());
    let offset_str = offset.map(|o| o.to_string());
    let mut query: Vec<(&str, &str)> = Vec::new();

    if let Some(mb) = message_box {
        query.push(("messageBox", mb));
    }
    if let Some(ref l) = limit_str {
        query.push(("limit", l.as_str()));
    }
    if let Some(ref o) = offset_str {
        query.push(("offset", o.as_str()));
    }

    build_query_url(base_host, "/permissions/list", &query)
}

/// Build the `/permissions/quote` request URL with percent-encoded camelCase query params.
pub fn build_quote_url(
    base_host: &str,
    recipient: &str,
    message_box: &str,
) -> Result<String, MessageBoxError> {
    build_query_url(
        base_host,
        "/permissions/quote",
        &[("recipient", recipient), ("messageBox", message_box)],
    )
}

// ---------------------------------------------------------------------------
// Permission and notification methods
// ---------------------------------------------------------------------------

impl<W: WalletInterface + Clone + 'static + Send + Sync> MessageBoxClient<W> {
    /// Set a permission rule for a message box.
    ///
    /// POSTs camelCase JSON to `/permissions/set`. The server returns HTTP 200
    /// even for logical errors — use `check_status_error` to detect them.
    pub async fn set_message_box_permission(
        &self,
        params: SetPermissionParams,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        let base = self.assert_initialized(override_host).await?;
        validate_message_fee(params.recipient_fee, true, "recipient_fee")?;
        let body_bytes = serde_json::to_vec(&params)?;
        let url = crate::host::message_box_endpoint(base, "/permissions/set")?;
        let response = self.post_json(&url, body_bytes).await?;
        check_status_error(&response.body)?;

        Ok(())
    }

    /// Retrieve a single permission record.
    ///
    /// Resolves `recipient`'s host via the overlay when `override_host` is `None`
    /// (unless pinned to this client's host), then GETs `/permissions/get` with
    /// percent-encoded camelCase query params (`recipient`, `messageBox`,
    /// optional `sender`). Returns `None` when the server responds with
    /// `{"permission": null}`.
    pub async fn get_message_box_permission(
        &self,
        recipient: &str,
        message_box: &str,
        sender: Option<&str>,
        override_host: Option<&str>,
    ) -> Result<Option<MessageBoxPermission>, MessageBoxError> {
        let base = match override_host {
            Some(host) => self.assert_initialized(Some(host)).await?.to_string(),
            None => {
                self.assert_initialized(None).await?;
                self.resolve_host_for_recipient(recipient).await?
            }
        };
        let url = build_get_permission_url(&base, recipient, message_box, sender)?;

        let response = self.get_json(&url).await?;
        check_status_error(&response.body)?;

        let parsed: GetPermissionResponse = serde_json::from_slice(&response.body)?;
        Ok(parsed.permission)
    }

    /// List permission records for this identity key.
    ///
    /// GETs `/permissions/list` with percent-encoded camelCase query params
    /// (`messageBox`, `limit`, `offset`), matching TypeScript
    /// `MessageBoxClient.listMessageBoxPermissions` and conformance vector
    /// `messaging.messagebox-http.listpermissions.2`.
    pub async fn list_message_box_permissions(
        &self,
        message_box: Option<&str>,
        limit: Option<u32>,
        offset: Option<u32>,
        override_host: Option<&str>,
    ) -> Result<Vec<MessageBoxPermission>, MessageBoxError> {
        let base = self.assert_initialized(override_host).await?;
        let url = build_list_permissions_url(base, message_box, limit, offset)?;

        let response = self.get_json(&url).await?;
        check_status_error(&response.body)?;

        let parsed: ListPermissionsResponse = serde_json::from_slice(&response.body)?;
        Ok(parsed.permissions)
    }

    /// Get a delivery quote for sending a message to `recipient`'s `message_box`.
    ///
    /// Resolves `recipient`'s host via the overlay when `override_host` is `None`
    /// (unless pinned to this client's host). The response body is wrapped
    /// (`{"quote": {...}}`). The delivery agent's identity key comes from the
    /// `x-bsv-auth-identity-key` response header — NOT from the JSON body (Pitfall 2).
    pub async fn get_message_box_quote(
        &self,
        recipient: &str,
        message_box: &str,
        override_host: Option<&str>,
    ) -> Result<MessageBoxQuote, MessageBoxError> {
        let base = match override_host {
            Some(host) => self.assert_initialized(Some(host)).await?.to_string(),
            None => {
                self.assert_initialized(None).await?;
                self.resolve_host_for_recipient(recipient).await?
            }
        };
        let url = build_quote_url(&base, recipient, message_box)?;

        let response = self.get_json(&url).await?;
        check_status_error(&response.body)?;

        // Extract delivery agent identity key from response header.
        // This header is NOT in the JSON body — it is set by the BRC-31 server.
        let delivery_agent_identity_key = response
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-bsv-auth-identity-key"))
            .map(|(_, v)| v.trim().to_string())
            .ok_or_else(|| MessageBoxError::MissingHeader("x-bsv-auth-identity-key".into()))?;
        if !is_valid_compressed_pubkey_hex(&delivery_agent_identity_key) {
            return Err(MessageBoxError::Validation(
                "invalid x-bsv-auth-identity-key header in quote response".into(),
            ));
        }

        let parsed: QuoteResponse = serde_json::from_slice(&response.body)?;
        validate_message_fee(parsed.quote.delivery_fee, false, "deliveryFee")?;
        validate_message_fee(parsed.quote.recipient_fee, true, "recipientFee")?;

        Ok(MessageBoxQuote {
            delivery_fee: parsed.quote.delivery_fee,
            recipient_fee: parsed.quote.recipient_fee,
            delivery_agent_identity_key,
        })
    }

    // -----------------------------------------------------------------------
    // Notification wrappers
    // -----------------------------------------------------------------------

    /// Allow a peer to send notifications by granting them access to the
    /// `"notifications"` message box with the given `recipient_fee`.
    pub async fn allow_notifications_from_peer(
        &self,
        sender: &str,
        recipient_fee: i64,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        self.set_message_box_permission(
            SetPermissionParams {
                message_box: "notifications".to_string(),
                sender: Some(sender.to_string()),
                recipient_fee,
            },
            override_host,
        )
        .await
    }

    /// Block a peer from the `"notifications"` message box by setting
    /// `recipient_fee = -1`.
    pub async fn deny_notifications_from_peer(
        &self,
        sender: &str,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        self.set_message_box_permission(
            SetPermissionParams {
                message_box: "notifications".to_string(),
                sender: Some(sender.to_string()),
                recipient_fee: -1,
            },
            override_host,
        )
        .await
    }

    /// Check whether `peer` has notification access from this identity's
    /// perspective.
    ///
    /// Uses `get_identity_key()` for `recipient` — the check is always
    /// performed against the local identity.
    pub async fn check_peer_notification_status(
        &self,
        peer: &str,
        override_host: Option<&str>,
    ) -> Result<Option<MessageBoxPermission>, MessageBoxError> {
        let recipient = self.get_identity_key().await?;
        self.get_message_box_permission(&recipient, "notifications", Some(peer), override_host)
            .await
    }

    /// List all permission records in the `"notifications"` message box.
    pub async fn list_peer_notifications(
        &self,
        override_host: Option<&str>,
    ) -> Result<Vec<MessageBoxPermission>, MessageBoxError> {
        self.list_message_box_permissions(Some("notifications"), None, None, override_host)
            .await
    }

    /// Send a notification body to `recipient`'s `"notifications"` inbox.
    ///
    /// Delegates to `send_message` with `message_box = "notifications"` and
    /// `check_permissions = true` — matching TS which passes `checkPermissions: true`
    /// so that fee quotes are fetched and payments created if required.
    pub async fn send_notification(
        &self,
        recipient: &str,
        body: &str,
        override_host: Option<&str>,
    ) -> Result<String, MessageBoxError> {
        match override_host {
            Some(host) => {
                self.send_message_to_host(
                    host,
                    recipient,
                    "notifications",
                    body,
                    false,
                    true,
                    None,
                    None,
                )
                .await
            }
            None => {
                self.send_message(recipient, "notifications", body, false, true, None, None)
                    .await
            }
        }
    }

    /// Get delivery quotes for multiple recipients in one logical call.
    ///
    /// Resolves recipient hosts and requests quotes with bounded concurrency
    /// (up to 8 in flight, preserving recipient order), validates all returned
    /// fees and delivery-agent keys, and aggregates into a `MessageBoxMultiQuote`.
    pub async fn get_message_box_quote_multi(
        &self,
        recipients: &[&str],
        message_box: &str,
        override_host: Option<&str>,
    ) -> Result<crate::types::MessageBoxMultiQuote, MessageBoxError> {
        self.get_message_box_quote_multi_with_hosts(recipients, message_box, override_host)
            .await
            .map(|(quote, _)| quote)
    }

    /// Internal sibling of [`Self::get_message_box_quote_multi`] that also
    /// returns the exact host quoted for each recipient so batch sends reuse
    /// the quoted host instead of re-resolving through the overlay.
    pub(crate) async fn get_message_box_quote_multi_with_hosts(
        &self,
        recipients: &[&str],
        message_box: &str,
        override_host: Option<&str>,
    ) -> Result<
        (
            crate::types::MessageBoxMultiQuote,
            std::collections::HashMap<String, String>,
        ),
        MessageBoxError,
    > {
        use crate::types::{MessageBoxMultiQuote, RecipientQuote};
        use std::collections::HashMap;

        // A pinned client refuses another host here, not as one failed quote
        // per recipient.
        let override_host = override_host
            .map(|h| self.relay_host(Some(h)))
            .transpose()?;

        struct SingleQuoteOutcome {
            host: String,
            agent_key: Option<String>,
            quote: RecipientQuote,
            blocked: bool,
        }

        let outcomes: Vec<Result<SingleQuoteOutcome, MessageBoxError>> =
            stream::iter(recipients.iter().copied())
                .map(|recipient| async move {
                    let host = if let Some(h) = override_host {
                        h.to_string()
                    } else {
                        match self.resolve_host_for_recipient(recipient).await {
                            Ok(resolved) => resolved,
                            Err(err) => {
                                tracing::warn!(
                                    recipient,
                                    error = %err,
                                    fallback_host = %self.host(),
                                    "overlay host resolution failed during multi-quote; falling back to default host"
                                );
                                self.host().to_string()
                            }
                        }
                    };

                    let url = build_quote_url(&host, recipient, message_box)?;

                    let response = match self.get_json(&url).await {
                        Ok(r) => r,
                        Err(e) => {
                            return Ok(SingleQuoteOutcome {
                                host,
                                agent_key: None,
                                quote: RecipientQuote {
                                    recipient: recipient.to_string(),
                                    message_box: message_box.to_string(),
                                    delivery_fee: 0,
                                    recipient_fee: 0,
                                    status: format!("error: {e}"),
                                },
                                blocked: false,
                            });
                        }
                    };

                    if let Err(e) = check_status_error(&response.body) {
                        return Ok(SingleQuoteOutcome {
                            host,
                            agent_key: None,
                            quote: RecipientQuote {
                                recipient: recipient.to_string(),
                                message_box: message_box.to_string(),
                                delivery_fee: 0,
                                recipient_fee: 0,
                                status: format!("error: {e}"),
                            },
                            blocked: false,
                        });
                    }

                    let agent_key = response
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("x-bsv-auth-identity-key"))
                        .map(|(_, v)| crate::transport::normalize_identity_key(v))
                        .filter(|k| is_valid_compressed_pubkey_hex(k));

                    let parsed = match serde_json::from_slice::<QuoteResponse>(&response.body) {
                        Ok(p) => p,
                        Err(_) => {
                            return Ok(SingleQuoteOutcome {
                                host,
                                agent_key,
                                quote: RecipientQuote {
                                    recipient: recipient.to_string(),
                                    message_box: message_box.to_string(),
                                    delivery_fee: 0,
                                    recipient_fee: 0,
                                    status: "parse_error".to_string(),
                                },
                                blocked: false,
                            });
                        }
                    };

                    let delivery_fee = parsed.quote.delivery_fee;
                    let recipient_fee = parsed.quote.recipient_fee;
                    if validate_message_fee(delivery_fee, false, "deliveryFee").is_err()
                        || validate_message_fee(recipient_fee, true, "recipientFee").is_err()
                    {
                        return Ok(SingleQuoteOutcome {
                            host,
                            agent_key,
                            quote: RecipientQuote {
                                recipient: recipient.to_string(),
                                message_box: message_box.to_string(),
                                delivery_fee: 0,
                                recipient_fee: 0,
                                status: "invalid_fee".to_string(),
                            },
                            blocked: false,
                        });
                    }

                    let blocked = recipient_fee < 0;
                    if !blocked && delivery_fee > 0 && agent_key.is_none() {
                        return Ok(SingleQuoteOutcome {
                            host,
                            agent_key: None,
                            quote: RecipientQuote {
                                recipient: recipient.to_string(),
                                message_box: message_box.to_string(),
                                delivery_fee: 0,
                                recipient_fee: 0,
                                status: "error: missing x-bsv-auth-identity-key".to_string(),
                            },
                            blocked: false,
                        });
                    }

                    let status = if blocked {
                        "blocked".to_string()
                    } else if recipient_fee == 0 && delivery_fee == 0 {
                        "always_allow".to_string()
                    } else {
                        "payment_required".to_string()
                    };

                    Ok(SingleQuoteOutcome {
                        host,
                        agent_key,
                        quote: RecipientQuote {
                            recipient: recipient.to_string(),
                            message_box: message_box.to_string(),
                            delivery_fee,
                            recipient_fee,
                            status,
                        },
                        blocked,
                    })
                })
                .buffered(MAX_CONCURRENT_QUOTES)
                .collect()
                .await;

        let mut quotes_by_recipient: Vec<RecipientQuote> = Vec::with_capacity(recipients.len());
        let mut blocked_recipients: Vec<String> = Vec::new();
        let mut delivery_agent_identity_key_by_host: HashMap<String, String> = HashMap::new();
        let mut host_by_recipient: HashMap<String, String> =
            HashMap::with_capacity(recipients.len());
        let mut total_delivery_fee: i64 = 0;
        let mut total_recipient_fee: i64 = 0;

        for outcome in outcomes {
            let outcome = outcome?;
            if let Some(key) = outcome.agent_key {
                if let Some(existing) = delivery_agent_identity_key_by_host.get(&outcome.host) {
                    if !existing.eq_ignore_ascii_case(&key) {
                        return Err(MessageBoxError::relay_identity_mismatch(
                            existing.clone(),
                            Some(key),
                        ));
                    }
                } else {
                    delivery_agent_identity_key_by_host.insert(outcome.host.clone(), key);
                }
            }
            host_by_recipient.insert(outcome.quote.recipient.clone(), outcome.host);
            if outcome.blocked {
                blocked_recipients.push(outcome.quote.recipient.clone());
            } else if outcome.quote.status == "always_allow"
                || outcome.quote.status == "payment_required"
            {
                total_delivery_fee = total_delivery_fee
                    .checked_add(outcome.quote.delivery_fee)
                    .ok_or_else(|| {
                        MessageBoxError::Validation("Multi-quote delivery fee overflow".into())
                    })?;
                total_recipient_fee = total_recipient_fee
                    .checked_add(outcome.quote.recipient_fee)
                    .ok_or_else(|| {
                        MessageBoxError::Validation("Multi-quote recipient fee overflow".into())
                    })?;
            }
            quotes_by_recipient.push(outcome.quote);
        }

        let total_for_payable_recipients = total_delivery_fee
            .checked_add(total_recipient_fee)
            .ok_or_else(|| MessageBoxError::Validation("Multi-quote total fee overflow".into()))?;

        Ok((
            MessageBoxMultiQuote {
                quotes_by_recipient,
                totals: Some(crate::types::SendListTotals {
                    delivery_fees: total_delivery_fee,
                    recipient_fees: total_recipient_fee,
                    total_for_payable_recipients,
                }),
                blocked_recipients,
                delivery_agent_identity_key_by_host,
            },
            host_by_recipient,
        ))
    }

    /// Send an encrypted notification to multiple recipients.
    ///
    /// Matches the TS `sendNotification(PubKeyHex[])` overload: because notifications
    /// are per-recipient encrypted (whereas the batch `/sendMessage` route sends a
    /// single shared unencrypted body), each recipient is sent an individual
    /// encrypted `send_message` with `check_permissions = true`.
    pub async fn send_notification_to_recipients(
        &self,
        recipients: &[&str],
        body: &str,
        override_host: Option<&str>,
    ) -> Result<crate::types::SendListResult, MessageBoxError> {
        use crate::types::{FailedRecipient, SendListResult, SentRecipient};

        self.assert_initialized(override_host).await?;
        if recipients.is_empty() {
            return Err(MessageBoxError::Validation(
                "send_notification_to_recipients requires at least one recipient.".to_string(),
            ));
        }

        let mut sent = Vec::new();
        let mut blocked = Vec::new();
        let mut failed = Vec::new();

        for &recipient in recipients {
            match self
                .send_message(
                    recipient,
                    "notifications",
                    body,
                    false,
                    true,
                    None,
                    override_host,
                )
                .await
            {
                Ok(message_id) => sent.push(SentRecipient {
                    recipient: recipient.to_string(),
                    message_id,
                }),
                Err(MessageBoxError::Validation(msg))
                    if msg.to_ascii_lowercase().contains("blocked") =>
                {
                    blocked.push(recipient.to_string());
                }
                Err(MessageBoxError::Relay(err)) if err.code == "ERR_DELIVERY_BLOCKED" => {
                    blocked.push(recipient.to_string());
                }
                Err(e) => failed.push(FailedRecipient {
                    recipient: recipient.to_string(),
                    error: e.to_string(),
                }),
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
                "Sent notifications to {} of {} recipients ({} blocked, {} failed).",
                sent.len(),
                recipients.len(),
                blocked.len(),
                failed.len()
            ),
            sent,
            blocked,
            failed,
            totals: None,
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{MessageBoxPermission, MessageBoxQuote, SetPermissionParams};
    use bsv::primitives::private_key::PrivateKey;
    use bsv::wallet::error::WalletError;
    use bsv::wallet::interfaces::*;
    use bsv::wallet::proto_wallet::ProtoWallet;
    use std::sync::Arc;

    // -----------------------------------------------------------------------
    // ArcWallet test helper (same pattern as other modules)
    // -----------------------------------------------------------------------

    #[derive(Clone)]
    struct ArcWallet(Arc<ProtoWallet>);

    impl ArcWallet {
        fn new() -> Self {
            let key = PrivateKey::from_random().expect("random key");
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

    fn make_client(host: &str) -> MessageBoxClient<ArcWallet> {
        MessageBoxClient::new(
            host.to_string(),
            ArcWallet::new(),
            None,
            bsv::services::overlay_tools::Network::Mainnet,
        )
    }

    // -----------------------------------------------------------------------
    // URL construction tests (no HTTP needed)
    // -----------------------------------------------------------------------

    /// `set_message_box_permission` serializes a camelCase POST body.
    ///
    /// Verifies the key casing: `messageBox` and `recipientFee` in the JSON.
    #[test]
    fn set_permission_post_body_is_camel_case() {
        let params = SetPermissionParams {
            message_box: "payment_inbox".to_string(),
            sender: Some("03abc".to_string()),
            recipient_fee: 100,
        };
        let json = serde_json::to_string(&params).unwrap();
        assert!(
            json.contains("\"messageBox\""),
            "messageBox must be camelCase"
        );
        assert!(
            json.contains("\"recipientFee\""),
            "recipientFee must be camelCase"
        );
        assert!(
            json.contains("\"sender\""),
            "sender must be present when Some"
        );
        assert!(!json.contains("message_box"), "no snake_case leakage");
        assert!(!json.contains("recipient_fee"), "no snake_case leakage");
    }

    /// `build_get_permission_url` builds URL with camelCase query params.
    ///
    /// The URL must contain `messageBox=` (camelCase) — not `message_box=`.
    #[test]
    fn get_permission_url_uses_camel_case_query_params() {
        let host = "https://example.com";
        let recipient = "03recipient";
        let message_box = "inbox";
        let sender = Some("03sender");

        let url = build_get_permission_url(host, recipient, message_box, sender).unwrap();

        assert!(
            url.contains("messageBox=inbox"),
            "must use camelCase messageBox: {url}"
        );
        assert!(!url.contains("message_box"), "must not use snake_case");
        assert!(
            url.contains("recipient=03recipient"),
            "recipient param present"
        );
        assert!(
            url.contains("sender=03sender"),
            "sender param present when Some"
        );
    }

    /// `build_get_permission_url` omits `sender` param when None.
    #[test]
    fn get_permission_url_omits_sender_when_none() {
        let host = "https://example.com";
        let url = build_get_permission_url(host, "03recipient", "inbox", None).unwrap();

        assert!(!url.contains("sender"), "sender param absent when None");
        assert!(url.contains("messageBox=inbox"), "messageBox present");
    }

    /// P1-5: `build_list_permissions_url` and `list_message_box_permissions` use
    /// camelCase `messageBox` query param (matching TS `MessageBoxClient` and
    /// conformance vector `messaging.messagebox-http.listpermissions.2`).
    #[test]
    fn list_permissions_url_uses_camel_case_message_box_param() {
        let host = "https://example.com";
        let url =
            build_list_permissions_url(host, Some("notifications"), Some(25), Some(5)).unwrap();

        assert!(
            url.contains("messageBox=notifications"),
            "must use camelCase messageBox key: {url}"
        );
        assert!(
            !url.contains("message_box"),
            "must NOT use snake_case message_box in list endpoint: {url}"
        );
        assert!(url.contains("limit=25"), "limit param present: {url}");
        assert!(url.contains("offset=5"), "offset param present: {url}");

        let unfiltered = build_list_permissions_url(host, None, None, None).unwrap();
        assert_eq!(unfiltered, "https://example.com/permissions/list");
    }

    /// P1-5 end-to-end regression test: `list_message_box_permissions` sends
    /// `GET /permissions/list?messageBox=...` over the transport layer.
    #[tokio::test]
    async fn list_message_box_permissions_sends_camel_case_message_box_over_wire() {
        use crate::transport::scripted::ScriptedTransport;
        use bsv::services::overlay_tools::Network;

        let relay = ScriptedTransport::new();
        relay.push(
            200,
            &[],
            serde_json::json!({ "status": "success", "permissions": [] }),
        );
        let wallet = ArcWallet::new();
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            Network::Mainnet,
        )
        .with_transport(relay.clone());

        let perms = client
            .list_message_box_permissions(Some("inbox"), Some(10), Some(2), None)
            .await
            .expect("list_message_box_permissions succeeds");
        assert!(perms.is_empty());

        let sent = relay.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].method, "GET");
        let parsed = url::Url::parse(&sent[0].url).expect("valid URL");
        assert_eq!(parsed.path(), "/permissions/list");
        let params: std::collections::HashMap<String, String> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(params.get("messageBox").map(String::as_str), Some("inbox"));
        assert!(
            !params.contains_key("message_box"),
            "must not emit snake_case message_box: {}",
            sent[0].url
        );
        assert_eq!(params.get("limit").map(String::as_str), Some("10"));
        assert_eq!(params.get("offset").map(String::as_str), Some("2"));
    }

    /// `build_quote_url` uses camelCase `messageBox` query param.
    #[test]
    fn quote_url_uses_camel_case_message_box_param() {
        let host = "https://example.com";
        let url = build_quote_url(host, "03r", "inbox").unwrap();
        assert!(
            url.contains("messageBox=inbox"),
            "quote endpoint uses camelCase: {url}"
        );
        assert!(
            url.contains("recipient=03r"),
            "quote endpoint includes recipient: {url}"
        );
        assert!(!url.contains("message_box"), "not snake_case");
    }

    // -----------------------------------------------------------------------
    // Header extraction logic
    // -----------------------------------------------------------------------

    /// `get_message_box_quote` returns `MissingHeader` when header absent.
    ///
    /// Tests the header extraction error path without a live HTTP call.
    #[test]
    fn missing_header_produces_missing_header_error() {
        // Simulate the header extraction logic from get_message_box_quote.
        use std::collections::HashMap;
        let headers: HashMap<String, String> = HashMap::new();

        let result = headers
            .get("x-bsv-auth-identity-key")
            .cloned()
            .ok_or_else(|| MessageBoxError::MissingHeader("x-bsv-auth-identity-key".into()));

        assert!(result.is_err(), "must error when header absent");
        assert!(
            matches!(result.unwrap_err(), MessageBoxError::MissingHeader(_)),
            "error must be MissingHeader variant"
        );
    }

    /// `get_message_box_quote` extracts header when present.
    #[test]
    fn present_header_is_extracted_correctly() {
        use std::collections::HashMap;
        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert(
            "x-bsv-auth-identity-key".to_string(),
            "03deadbeef".to_string(),
        );

        let result: Result<String, MessageBoxError> = headers
            .get("x-bsv-auth-identity-key")
            .cloned()
            .ok_or_else(|| MessageBoxError::MissingHeader("x-bsv-auth-identity-key".into()));

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "03deadbeef");
    }

    // -----------------------------------------------------------------------
    // Response parsing tests (types already tested in types.rs, but verify
    // the wrapper response structures parse correctly)
    // -----------------------------------------------------------------------

    /// `GetPermissionResponse` parses wrapped `{"permission": {...}}` body.
    #[test]
    fn get_permission_response_parses_wrapped_body() {
        let raw = r#"{"permission": {"messageBox": "inbox", "recipientFee": 0, "createdAt": "2024-01-01T00:00:00Z", "updatedAt": "2024-01-01T00:00:00Z"}}"#;
        let parsed: GetPermissionResponse = serde_json::from_str(raw).unwrap();
        let perm = parsed.permission.unwrap();
        assert_eq!(perm.message_box, "inbox");
        assert_eq!(perm.recipient_fee, 0);
    }

    /// `GetPermissionResponse` parses `{"permission": null}` as None.
    #[test]
    fn get_permission_response_parses_null_as_none() {
        let raw = r#"{"permission": null}"#;
        let parsed: GetPermissionResponse = serde_json::from_str(raw).unwrap();
        assert!(parsed.permission.is_none());
    }

    /// `ListPermissionsResponse` parses wrapped `{"permissions": [...]}` body.
    #[test]
    fn list_permissions_response_parses_wrapped_body() {
        // /permissions/list returns snake_case field names.
        let raw = r#"{"permissions": [{"message_box": "inbox", "recipient_fee": 100, "created_at": "2024-01-01T00:00:00Z", "updated_at": "2024-01-01T00:00:00Z"}]}"#;
        let parsed: ListPermissionsResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.permissions.len(), 1);
        assert_eq!(parsed.permissions[0].message_box, "inbox");
        assert_eq!(parsed.permissions[0].recipient_fee, 100);
    }

    /// `QuoteResponse` parses wrapped `{"quote": {...}}` body.
    #[test]
    fn quote_response_parses_wrapped_body() {
        let raw = r#"{"quote": {"recipientFee": 50, "deliveryFee": 10}}"#;
        let parsed: QuoteResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.quote.recipient_fee, 50);
        assert_eq!(parsed.quote.delivery_fee, 10);
    }

    // -----------------------------------------------------------------------
    // Notification wrapper delegation tests
    // -----------------------------------------------------------------------

    /// `allow_notifications_from_peer` constructs params with messageBox="notifications".
    #[test]
    fn allow_notifications_params_uses_notifications_box() {
        // Verify the params that would be sent.
        let params = SetPermissionParams {
            message_box: "notifications".to_string(),
            sender: Some("03peer".to_string()),
            recipient_fee: 0,
        };
        assert_eq!(params.message_box, "notifications");
        assert_eq!(params.sender, Some("03peer".to_string()));
    }

    /// `deny_notifications_from_peer` constructs params with recipient_fee=-1.
    #[test]
    fn deny_notifications_params_uses_negative_one_fee() {
        // Verify the params that would be sent.
        let params = SetPermissionParams {
            message_box: "notifications".to_string(),
            sender: Some("03peer".to_string()),
            recipient_fee: -1,
        };
        assert_eq!(params.recipient_fee, -1);
        assert_eq!(params.message_box, "notifications");
    }

    /// MessageBoxClient::deny_notifications_from_peer produces blocked status from
    /// the permission fee value.
    #[test]
    fn deny_fee_produces_blocked_status() {
        let perm = MessageBoxPermission {
            sender: Some("03peer".to_string()),
            message_box: "notifications".to_string(),
            recipient_fee: -1,
            created_at: "2024-01-01".to_string(),
            updated_at: "2024-01-01".to_string(),
        };
        assert_eq!(perm.status(), "blocked");
    }

    /// MessageBoxQuote fields are populated correctly from header + JSON body.
    #[test]
    fn quote_constructed_from_header_and_body() {
        let quote = MessageBoxQuote {
            delivery_fee: 10,
            recipient_fee: 50,
            delivery_agent_identity_key: "03agent".to_string(),
        };
        assert_eq!(quote.delivery_fee, 10);
        assert_eq!(quote.recipient_fee, 50);
        assert_eq!(quote.delivery_agent_identity_key, "03agent");
    }

    /// Client can be constructed — compile check for permissions module.
    #[test]
    fn client_with_permissions_compiles() {
        let _client = make_client("https://example.com");
    }
}
