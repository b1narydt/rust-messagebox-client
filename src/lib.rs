//! BSV MessageBox client for peer-to-peer encrypted messaging, PeerPay payments,
//! payment requests, WebSocket live delivery, and overlay host resolution.
//!
//! This crate maintains wire and behavioral parity with `@bsv/message-box-client`
//! while enforcing fail-closed security invariants and bounded resource usage.
//!
//! # Security
//!
//! - **Mutual BRC-103/104 Authentication & Pinning:** Every HTTP and WebSocket
//!   connection authenticates via BRC-103/104. Callers can pin the client to a
//!   single relay identity key ([`MessageBoxClient::with_expected_relay_key`]),
//!   pin specific origins ([`MessageBoxClient::with_server_identity_key_for_host`]),
//!   or rely on automatic per-origin Trust-On-First-Use (TOFU) pinning that
//!   prevents silent relay key substitution across HTTP and WebSocket traffic.
//! - **BRC-29 Cryptographic Payment Verification:** Incoming PeerPay payments
//!   are strictly verified against their Atomic BEEF transaction (output bounds,
//!   exact satoshi amount, and BRC-29 derived P2PKH locking script) before
//!   accepting or refunding, preventing forged JSON amount attacks.
//! - **SSRF Protection:** Untrusted overlay-advertised host URLs are normalized
//!   and filtered via [`host::normalize_overlay_message_box_host`] (strict `https:`,
//!   blocking private/loopback/link-local/CGNAT IPv4, IPv4-mapped/compatible/NAT64/
//!   6to4/Teredo/ULA/link-local IPv6, and reserved/internal hostnames). Note that
//!   DNS rebinding and HTTP redirect enforcement depend on the underlying `bsv-sdk`
//!   HTTP transport.
//! - **Secret Redaction:** `Debug` implementations on sensitive types
//!   ([`PaymentRequestResult`], [`PaymentRequestMessage`], [`RegisterDeviceRequest`],
//!   [`RegisteredDevice`], [`PaymentCustomInstructions`], [`PaymentRemittanceInfo`],
//!   [`PaymentToken`], [`Payment`], [`AdvertisementToken`]) redact proofs, tokens,
//!   derivation keys, and raw transaction bytes.
//!
//! # Performance
//!
//! - Streaming `serde::de::Visitor` deserialization for PeerPay transactions avoids
//!   building intermediate JSON DOM trees.
//! - Overlay host lookups are cached with bounded LRU/TTL storage and singleflight
//!   coalescing across concurrent requests.
//! - Multi-recipient quote fetching and message list decryption use bounded
//!   concurrency.
//! - WebSocket room delivery uses bounded channels with separate control/ack paths
//!   so slow consumers never cause unbounded memory growth or starve send acks.
//!
//! # Errors
//!
//! All fallible operations return [`MessageBoxError`], which boxes multi-field
//! relay error payloads to keep `Result<T, MessageBoxError>` compact (`<= 32` bytes).
//!
//! # Panics
//!
//! Library code forbids `unsafe` (`#![forbid(unsafe_code)]`) and denies
//! `clippy::unwrap_used` and `clippy::expect_used` outside tests. User-supplied
//! WebSocket callbacks are isolated with `std::panic::catch_unwind`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod adapter;
pub mod client;
pub mod delivery;
pub mod encryption;
pub mod error;
pub mod host;
pub mod host_resolution;
pub mod http_ops;
pub mod payment_requests;
pub mod peer_pay;
pub mod permissions;
mod pinned_wallet;
mod transport;
pub mod types;
pub mod websocket;

pub use adapter::RemittanceAdapter;
pub use client::{AckState, MessageBoxClient, SubscriptionHandle};
pub use delivery::DeliveryMode;
pub use error::{
    MessageBoxError, PartialCompletionError, PartialCompletionStage, RateLimitedError, RelayError,
    RelayHostRefusedError, RelayIdentityMismatchError,
};
pub use types::*;
