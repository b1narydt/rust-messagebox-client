use std::time::Duration;

use thiserror::Error;

/// Details of a relay-refused request (`MessageBoxError::Relay`).
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("relay refused ({status} {code}): {description}")]
pub struct RelayError {
    pub status: u16,
    pub code: String,
    pub description: String,
}

/// Details of a relay rate-limit error (`MessageBoxError::RateLimited`).
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("rate limited by the relay; retry after {retry_after:?}")]
pub struct RateLimitedError {
    pub retry_after: Duration,
    pub tier: Option<String>,
}

/// Details of a relay identity pin mismatch (`MessageBoxError::RelayIdentityMismatch`).
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error(
    "relay identity mismatch: expected {expected}, server proved {}",
    observed.as_deref().unwrap_or("no key")
)]
pub struct RelayIdentityMismatchError {
    pub expected: String,
    pub observed: Option<String>,
}

/// Details of a refused relay host (`MessageBoxError::RelayHostRefused`).
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("relay host refused: the client is pinned to {pinned}, not {requested}")]
pub struct RelayHostRefusedError {
    pub pinned: String,
    pub requested: String,
}

/// Stage at which a multi-step financial workflow failed after funds already moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartialCompletionStage {
    /// On-chain payment succeeded, but sending the `"paid"` response failed.
    PaidButResponseFailed,
    /// On-chain payment and `"paid"` response succeeded, but acknowledging the request failed.
    PaidButAckFailed,
    /// Incoming payment was internalized and the refund was sent, but acknowledging the original payment failed.
    RefundedButAckFailed,
}

impl std::fmt::Display for PartialCompletionStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PaidButResponseFailed => {
                f.write_str("payment sent, but sending paid response failed")
            }
            Self::PaidButAckFailed => {
                f.write_str("payment and paid response sent, but acknowledging request failed")
            }
            Self::RefundedButAckFailed => {
                f.write_str("payment internalized and refunded, but acknowledging payment failed")
            }
        }
    }
}

/// Structured error returned when a multi-step payment or refund workflow fails
/// **after** funds have already been sent.
///
/// Do **not** blindly initiate a new payment or refund across process restarts
/// when you receive this error; in-process retries on the same
/// [`MessageBoxClient`](crate::MessageBoxClient) skip the already-completed
/// spend step and retry only the remaining notification/acknowledgment step.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error(
    "partial completion ({stage}) for {identifier}{}: {cause}",
    payment_message_id
        .as_deref()
        .map(|id| format!(" (payment message {id})"))
        .unwrap_or_default()
)]
pub struct PartialCompletionError {
    pub stage: PartialCompletionStage,
    /// `request_id` (for payment requests) or `message_id` (for payment rejections).
    pub identifier: String,
    /// Outbound payment/refund message ID if produced by the completed spend step.
    pub payment_message_id: Option<String>,
    /// Underlying relay/network error message from the failed post-spend step.
    pub cause: String,
}

/// Unified error type for all MessageBox client operations.
///
/// Uses `String` variants for wallet and auth errors to avoid tight coupling
/// to SDK error internals — call sites use `.map_err(|e| MessageBoxError::Wallet(e.to_string()))`.
/// Multi-field relay error variants are boxed to keep `Result<T, MessageBoxError>`
/// compact (`<= 32` bytes for the error discriminant + payload).
#[derive(Error, Debug)]
pub enum MessageBoxError {
    #[error("wallet error: {0}")]
    Wallet(String),
    #[error("auth error: {0}")]
    Auth(String),
    /// A non-2xx answer whose body carries no relay error code.
    #[error("HTTP error: status {0} from {1}")]
    Http(u16, String),
    /// The relay refused the request and named why. `code` is the relay's
    /// machine-readable code: the `code` field of its standard error body
    /// (`ERR_INVALID_ACKNOWLEDGMENT`, `ERR_DELIVERY_BLOCKED`, ...) or the
    /// `error` field of the identity gate's body (`not_certified`,
    /// `identity_status_unavailable`).
    #[error("{0}")]
    Relay(Box<RelayError>),
    /// The relay's rate limit refused the request (an HTTP 429, or
    /// `messageFailed` on the WebSocket), and the wait was longer than the
    /// client's rate-limit wait
    /// ([`MessageBoxClient::with_rate_limit_wait`](crate::MessageBoxClient::with_rate_limit_wait)).
    /// `retry_after` is how long until the relay takes the next send or list;
    /// `tier` is the budget the relay applied (`uncertified` or `certified`),
    /// when it said.
    #[error("{0}")]
    RateLimited(Box<RateLimitedError>),
    /// The client was pinned to a relay identity key (via
    /// [`MessageBoxClient::with_expected_relay_key`](crate::MessageBoxClient::with_expected_relay_key),
    /// [`MessageBoxClient::with_server_identity_key_for_host`](crate::MessageBoxClient::with_server_identity_key_for_host),
    /// or per-origin TOFU) and a server proved a different key, or none, in the handshake.
    /// No request was sent to that server, and no answer from it was used.
    #[error("{0}")]
    RelayIdentityMismatch(Box<RelayIdentityMismatchError>),
    /// The client was pinned to one relay
    /// ([`MessageBoxClient::with_expected_relay_key`](crate::MessageBoxClient::with_expected_relay_key))
    /// and a call named another host. A pinned client talks only to its own
    /// host, so nothing was sent to `requested`. `pinned` is the client's
    /// host; `requested` is the host or URL that was refused.
    #[error("{0}")]
    RelayHostRefused(Box<RelayHostRefusedError>),
    /// A multi-step payment or refund workflow succeeded in sending funds,
    /// but a subsequent response or acknowledgment call failed.
    #[error("{0}")]
    PartialCompletion(Box<PartialCompletionError>),
    #[error("encryption error: {0}")]
    Encryption(String),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("missing header: {0}")]
    MissingHeader(String),
    #[error("not initialized")]
    NotInitialized,
    #[error("websocket error: {0}")]
    WebSocket(String),
    #[error("overlay error: {0}")]
    Overlay(String),
    #[error("validation error: {0}")]
    Validation(String),
}

impl MessageBoxError {
    /// Construct a boxed [`MessageBoxError::Relay`] error.
    #[must_use]
    pub fn relay(status: u16, code: impl Into<String>, description: impl Into<String>) -> Self {
        Self::Relay(Box::new(RelayError {
            status,
            code: code.into(),
            description: description.into(),
        }))
    }

    /// Construct a boxed [`MessageBoxError::RateLimited`] error.
    #[must_use]
    pub fn rate_limited(retry_after: Duration, tier: Option<String>) -> Self {
        Self::RateLimited(Box::new(RateLimitedError { retry_after, tier }))
    }

    /// Construct a boxed [`MessageBoxError::RelayIdentityMismatch`] error.
    #[must_use]
    pub fn relay_identity_mismatch(expected: impl Into<String>, observed: Option<String>) -> Self {
        Self::RelayIdentityMismatch(Box::new(RelayIdentityMismatchError {
            expected: expected.into(),
            observed,
        }))
    }

    /// Construct a boxed [`MessageBoxError::RelayHostRefused`] error.
    #[must_use]
    pub fn relay_host_refused(pinned: impl Into<String>, requested: impl Into<String>) -> Self {
        Self::RelayHostRefused(Box::new(RelayHostRefusedError {
            pinned: pinned.into(),
            requested: requested.into(),
        }))
    }

    /// Construct a boxed [`MessageBoxError::PartialCompletion`] error.
    #[must_use]
    pub fn partial_completion(
        stage: PartialCompletionStage,
        identifier: impl Into<String>,
        payment_message_id: Option<String>,
        cause: impl Into<String>,
    ) -> Self {
        Self::PartialCompletion(Box::new(PartialCompletionError {
            stage,
            identifier: identifier.into(),
            payment_message_id,
            cause: cause.into(),
        }))
    }

    /// Return the relay error code if this is [`MessageBoxError::Relay`].
    #[must_use]
    pub fn relay_code(&self) -> Option<&str> {
        match self {
            Self::Relay(err) => Some(err.code.as_str()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_size_stays_compact() {
        assert!(
            std::mem::size_of::<MessageBoxError>() <= 32,
            "MessageBoxError grew to {} bytes (must be <= 32)",
            std::mem::size_of::<MessageBoxError>()
        );
    }
}
