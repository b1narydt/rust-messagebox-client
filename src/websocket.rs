//! MessageBox WebSocket layer over the shared [`authsocket`] client.
//!
//! The generic BRC-103/Socket.IO transport (connect + namespace-ack gate,
//! client-initiated handshake, `authenticationSuccess` oneshot, receive loop,
//! keepalive + read-deadline watchdog, signed emit/join_room/leave_room) lives
//! in the `authsocket` crate's `client` feature — it was extracted from this
//! file. What remains here is the MessageBox **application** protocol:
//!
//! - `sendMessage-{roomId}` room deliveries: decode [`ServerPeerMessage`],
//!   decrypt (BRC-78) with authenticated-decrypt provenance, and dispatch to
//!   the room subscription callback.
//! - live-send answers: the relay acks an accepted send with
//!   `sendMessageAck-{roomId}` `{status, messageId}` and refuses one with
//!   `messageFailed {reason}`, which names no message. Waiters are keyed by
//!   message id; a refusal fails every waiter on the socket (see
//!   `AckWaiters`).
//! - the public [`MessageBoxWebSocket`] API surface.
//!
//! Inbound routing preserves the old dispatcher's strict FIFO semantics: the
//! authsocket fallback handler forwards `(event_name, data)` onto an internal
//! channel consumed by one dispatcher task, so per-room message/ack ordering
//! is exactly as the server emitted it.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, Notify, Semaphore};

use authsocket::client::AuthSocketClient;
/// Answers a relay's certificate request during the WebSocket handshake:
/// given the relay's identity key and the requested set, return the
/// certificates to show. An error or an empty batch fails the connection
/// (authsocket refuses both).
pub use authsocket::client::CertificateProvider;
use bsv::wallet::interfaces::WalletInterface;

use crate::encryption;
use crate::error::MessageBoxError;
use crate::types::{AuthenticatedPeerMessage, ServerPeerMessage, SocketOptions, WsSendMessageData};

/// Maximum concurrent in-flight `joinRoom` emissions (matches TS room-join pacing).
const MAX_CONCURRENT_ROOM_JOINS: usize = 16;

/// Bounded capacity for inbound room delivery events (`sendMessage-*`).
const ROOM_EVENT_QUEUE_CAPACITY: usize = 128;

/// Bounded capacity for inbound control/ack events (`sendMessageAck-*`,
/// `messageFailed`, `joinFailed`, `joinedRoom`, and close drain).
const CONTROL_EVENT_QUEUE_CAPACITY: usize = 128;

/// Maximum time `close()` waits for already-queued inbound events to finish
/// dispatching to subscribers before tearing down local state.
const CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

/// Maximum time non-blocking Drop teardown waits for `AuthSocketClient::disconnect`.
const DROP_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Extract a human-readable message from a `std::panic::catch_unwind` payload.
pub(crate) fn format_panic_payload(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload")
}

/// Subscriber callback invoked for each message delivered to a room.
pub(crate) type SubscriptionCallback = Arc<dyn Fn(AuthenticatedPeerMessage) + Send + Sync>;

/// Subscriber callback map: event key → ordered list of `(sub_id, callback)` pairs.
/// Uses `std::sync::Mutex` (never held across `.await`) so unsubscribe and Drop
/// teardown execute synchronously without spawning tasks.
type SubscriptionMap = Arc<std::sync::Mutex<HashMap<String, Vec<(u64, SubscriptionCallback)>>>>;

/// Callback invoked when the relay emits `joinFailed` for a room.
pub(crate) type JoinFailedCallback = Arc<dyn Fn(String, Option<String>) + Send + Sync>;

/// Epoch-tracked per-room membership state preventing `join_room` / `leave_room` /
/// `joinFailed` / delayed `joinedRoom` resurrection races (P1-5).
///
/// Uses `std::sync::Mutex` (never held across `.await`) so both the dispatcher
/// task and the full-control-queue fallback can process `joinFailed` and
/// `joinedRoom` synchronously without dropping control events (P0-5).
#[derive(Default)]
struct RoomMembership {
    next_epoch: u64,
    /// `room_id -> (epoch, confirmed_joined)`.
    /// Entry presence means the room is currently desired (`joined == false`
    /// while `joinRoom` is in flight, `joined == true` once confirmed).
    rooms: HashMap<String, (u64, bool)>,
}

type SharedRoomMembership = Arc<std::sync::Mutex<RoomMembership>>;

fn lock_room_membership(
    membership: &SharedRoomMembership,
) -> std::sync::MutexGuard<'_, RoomMembership> {
    membership
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Bounded capacity for off-reader `on_join_failed` callback dispatch when the
/// control lane overflows on the `authsocket` reader thread.
const JOIN_FAILED_CALLBACK_QUEUE_CAPACITY: usize = 64;

/// How `handle_join_failed` delivers the user callback:
/// - `Direct`: invoked with `catch_unwind` from the async dispatcher task
///   (already off the `authsocket` reader thread).
/// - `Offload`: pushed onto a bounded channel drained by a dedicated worker so
///   reader-thread control-queue overflow never executes user code inline.
enum JoinFailedTarget<'a> {
    Direct(&'a JoinFailedCallback),
    Offload(&'a mpsc::Sender<(String, Option<String>)>),
}

/// Snapshot the room's current membership epoch at wire arrival time so a
/// delayed `joinFailed` or `joinedRoom` cannot mutate a newer `join_room` epoch.
fn snapshot_room_epoch(
    event_name: &str,
    data: &serde_json::Value,
    room_membership: &SharedRoomMembership,
) -> Option<u64> {
    if event_name != "joinFailed" && event_name != "joinedRoom" {
        return None;
    }
    let (room_id, _) = extract_room_event(data)?;
    lock_room_membership(room_membership)
        .rooms
        .get(&room_id)
        .map(|(epoch, _)| *epoch)
}

fn invoke_join_failed_callback(cb: &JoinFailedCallback, room_id: String, reason: Option<String>) {
    if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        cb(room_id, reason);
    })) {
        let detail = format_panic_payload(payload.as_ref());
        tracing::error!(panic = %detail, "on_join_failed callback panicked; isolated");
    }
}

/// Apply a `joinFailed` control frame synchronously (used by both the dispatcher
/// and the full-control-queue fallback so `joinFailed` is never silently dropped).
///
/// Only tears down the room if its current membership epoch matches
/// `expected_epoch`, preventing a delayed `joinFailed` for an older attempt
/// from dropping a newer `join_room`.
fn handle_join_failed(
    room_id: String,
    reason: Option<String>,
    expected_epoch: Option<u64>,
    room_membership: &SharedRoomMembership,
    subscriptions: &SubscriptionMap,
    on_join_failed: Option<JoinFailedTarget<'_>>,
) {
    let removed = {
        let mut membership = lock_room_membership(room_membership);
        let matches_epoch = match (expected_epoch, membership.rooms.get(&room_id)) {
            (Some(exp), Some((cur, _))) => *cur == exp,
            _ => false,
        };
        if matches_epoch {
            membership.rooms.remove(&room_id);
            crate::client::shrink_map_if_oversized(&mut membership.rooms);
            true
        } else {
            false
        }
    };
    if !removed {
        tracing::debug!(
            %room_id,
            expected_epoch,
            "ignoring stale joinFailed for superseded or already-left room"
        );
        return;
    }
    tracing::warn!(
        %room_id,
        reason = reason.as_deref().unwrap_or("unspecified"),
        "relay refused room join"
    );
    let event_key = format!("sendMessage-{room_id}");
    {
        let mut subs = lock_subscriptions(subscriptions);
        subs.remove(&event_key);
        crate::client::shrink_map_if_oversized(&mut subs);
    }
    match on_join_failed {
        Some(JoinFailedTarget::Direct(cb)) => invoke_join_failed_callback(cb, room_id, reason),
        Some(JoinFailedTarget::Offload(tx)) => {
            if let Err(err) = tx.try_send((room_id, reason)) {
                tracing::warn!(
                    error = %err,
                    "on_join_failed off-reader callback queue full or closed"
                );
            }
        }
        None => {}
    }
}

/// Apply a `joinedRoom` control frame synchronously. Only marks the room joined
/// if its current epoch still matches `expected_epoch`, so a delayed
/// `joinedRoom` frame cannot resurrect a room after `leave_room` or `joinFailed`
/// or confirm a superseded join attempt.
fn handle_joined_room(
    room_id: String,
    expected_epoch: Option<u64>,
    room_membership: &SharedRoomMembership,
) {
    let mut membership = lock_room_membership(room_membership);
    match (expected_epoch, membership.rooms.get_mut(&room_id)) {
        (Some(exp), Some((cur, joined))) if *cur == exp => {
            *joined = true;
            tracing::debug!(%room_id, "relay confirmed room join");
        }
        _ => {
            tracing::debug!(
                %room_id,
                expected_epoch,
                "ignoring delayed or stale joinedRoom for room"
            );
        }
    }
}

/// Route a non-`sendMessage-*` control event synchronously (shared by dispatcher
/// and full-control-queue fallback).
fn route_control_event(
    event_name: &str,
    data: &serde_json::Value,
    expected_epoch: Option<u64>,
    room_membership: &SharedRoomMembership,
    subscriptions: &SubscriptionMap,
    pending_acks: &PendingAcks,
    on_join_failed: Option<JoinFailedTarget<'_>>,
) {
    if event_name == "joinFailed" {
        if let Some((room_id, reason)) = extract_room_event(data) {
            handle_join_failed(
                room_id,
                reason,
                expected_epoch,
                room_membership,
                subscriptions,
                on_join_failed,
            );
        }
    } else if event_name == "joinedRoom" {
        if let Some((room_id, _)) = extract_room_event(data) {
            handle_joined_room(room_id, expected_epoch, room_membership);
        }
    } else {
        lock_waiters(pending_acks).route(event_name, data);
    }
}

/// Control items queued onto the prioritized control lane of the dispatcher.
enum ControlItem {
    Event(String, serde_json::Value, Option<u64>),
    /// Sentinel used by [`MessageBoxWebSocket::close`] to flush already-queued
    /// inbound events to subscribers before clearing local subscription state.
    Drain(oneshot::Sender<()>),
}

/// The relay's answer to one live send: accepted, or refused and why.
type AckOutcome = Result<(), MessageBoxError>;

/// Live sends on one socket that the relay has not answered yet, oldest first.
///
/// - `sendMessageAck-{roomId}` `{status: "success", messageId}` resolves the
///   waiter matching BOTH that room id and that message id. An ack naming a
///   different room or no waiting id is logged and ignored.
/// - `messageFailed {reason}` carries no message id and no room, so the
///   refusal cannot be pinned on one send: it fails every waiter. A
///   `reason: "rate_limited"` refusal becomes [`MessageBoxError::RateLimited`].
///   Each failed send then takes the HTTP fallback with its own id, which
///   gets a per-request answer.
/// - A waiter leaves only by its own token (answered, or its
///   [`LiveSendAck`] dropped), so a send that gives up never removes another.
#[derive(Default)]
pub(crate) struct AckWaiters {
    next_token: u64,
    waiting: BTreeMap<u64, (String, String, oneshot::Sender<AckOutcome>)>,
}

pub(crate) type PendingAcks = Arc<std::sync::Mutex<AckWaiters>>;

impl AckWaiters {
    fn register(
        &mut self,
        message_id: &str,
        room_id: &str,
    ) -> (u64, oneshot::Receiver<AckOutcome>) {
        let token = self.next_token;
        self.next_token += 1;
        let (tx, rx) = oneshot::channel();
        // The relay trims the id before it acks.
        self.waiting.insert(
            token,
            (message_id.trim().to_string(), room_id.to_string(), tx),
        );
        (token, rx)
    }

    fn remove(&mut self, token: u64) {
        self.waiting.remove(&token);
    }

    fn fail_all(&mut self, error: impl Fn() -> MessageBoxError) {
        for (_, (_, _, tx)) in std::mem::take(&mut self.waiting) {
            let _ = tx.send(Err(error()));
        }
    }

    /// Apply one verified relay event. Events other than acks and refusals
    /// are left alone.
    pub(crate) fn route(&mut self, event_name: &str, data: &serde_json::Value) {
        if event_name == "messageFailed" {
            let body = data.as_object();
            let reason = body
                .and_then(|b| b.get("reason"))
                .and_then(|v| v.as_str())
                .unwrap_or("unspecified")
                .to_string();
            tracing::warn!(
                %reason,
                pending = self.waiting.len(),
                "relay refused a live send; failing every pending send on this socket"
            );
            if reason == "rate_limited" {
                self.fail_all(|| crate::transport::rate_limited(body, None));
            } else {
                self.fail_all(|| {
                    MessageBoxError::WebSocket(format!("relay refused the live send: {reason}"))
                });
            }
        } else if let Some(ack_room) = event_name.strip_prefix("sendMessageAck-") {
            let Some(message_id) = data.get("messageId").and_then(|v| v.as_str()) else {
                tracing::warn!(event = %event_name, "relay ack names no message id; ignored");
                return;
            };
            let message_id = message_id.trim();
            let Some(token) = self
                .waiting
                .iter()
                .find(|(_, (id, room, _))| id == message_id && room == ack_room)
                .map(|(token, _)| *token)
            else {
                tracing::warn!(
                    %message_id,
                    room = %ack_room,
                    "relay ack for no pending send on this room; ignored"
                );
                return;
            };
            let Some((_, _, tx)) = self.waiting.remove(&token) else {
                return;
            };
            let status = data.get("status").and_then(|v| v.as_str()).unwrap_or("");
            let _ = tx.send(if status == "success" {
                Ok(())
            } else {
                Err(MessageBoxError::WebSocket(format!(
                    "relay acked {message_id} with status {status:?}"
                )))
            });
        }
    }
}

pub(crate) fn lock_waiters(waiters: &PendingAcks) -> std::sync::MutexGuard<'_, AckWaiters> {
    waiters
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn lock_subscriptions(
    subscriptions: &SubscriptionMap,
) -> std::sync::MutexGuard<'_, HashMap<String, Vec<(u64, SubscriptionCallback)>>> {
    subscriptions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Spawn a bounded non-blocking disconnect of an `AuthSocketClient` when called
/// from a synchronous `Drop` path. Prevents zombie TCP connections, orphaned
/// Socket.IO/watchdog tasks, and stale server room membership when a client or
/// socket is dropped without awaiting `disconnect()`.
fn spawn_disconnect_nonblocking(ws: Arc<AuthSocketClient>) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let _ = tokio::time::timeout(DROP_DISCONNECT_TIMEOUT, ws.disconnect()).await;
        });
    }
}

/// RAII guard covering the window between `AuthSocketClient::connect*` and
/// returning `MessageBoxWebSocket` in `open()`. If the future is cancelled
/// mid-setup (e.g. during `set_fallback`), the freshly opened socket is
/// disconnected instead of leaking.
struct DisconnectOnDrop {
    ws: Option<Arc<AuthSocketClient>>,
}

impl Drop for DisconnectOnDrop {
    fn drop(&mut self) {
        if let Some(ws) = self.ws.take() {
            spawn_disconnect_nonblocking(ws);
        }
    }
}

/// Invoke a subscriber callback with panic isolation so a buggy application
/// handler cannot terminate the WebSocket dispatcher task.
fn invoke_subscription_callback(cb: &SubscriptionCallback, msg: AuthenticatedPeerMessage) {
    if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(msg))) {
        let detail = format_panic_payload(payload.as_ref());
        tracing::error!(panic = %detail, "WebSocket subscriber callback panicked; isolated");
    }
}

/// Dispatch one inbound `sendMessage-{roomId}` payload to room subscribers.
async fn dispatch_room_message<W: WalletInterface>(
    event_name: &str,
    data: serde_json::Value,
    subscriptions: &SubscriptionMap,
    wallet: &W,
    originator: Option<&str>,
) {
    let Some(room_id) = event_name.strip_prefix("sendMessage-") else {
        return;
    };
    let Ok(server_msg) = serde_json::from_value::<ServerPeerMessage>(data) else {
        return;
    };
    let callbacks: Vec<SubscriptionCallback> = {
        let guard = lock_subscriptions(subscriptions);
        guard
            .get(event_name)
            .map(|list| list.iter().map(|(_, cb)| cb.clone()).collect())
            .unwrap_or_default()
    };
    if callbacks.is_empty() {
        return;
    }
    let outcome = encryption::try_decrypt_message_typed(
        wallet,
        &server_msg.body,
        &server_msg.sender,
        originator,
    )
    .await;
    let authenticated_decrypt = outcome.is_authenticated();
    let (recipient, message_box) = split_room_id(room_id);
    let delivered = AuthenticatedPeerMessage {
        message_id: server_msg.message_id,
        sender: server_msg.sender,
        recipient,
        message_box,
        body: outcome.into_body(),
        authenticated_decrypt,
    };
    if let Some((last, rest)) = callbacks.split_last() {
        for cb in rest {
            invoke_subscription_callback(cb, delivered.clone());
        }
        invoke_subscription_callback(last, delivered);
    }
}

/// The relay's answer to one live send, still to come.
///
/// Dropping it withdraws this send's waiter and no other, so a send that
/// times out or is cancelled never leaves an entry behind and never takes
/// another send's answer.
pub struct LiveSendAck {
    token: u64,
    rx: oneshot::Receiver<AckOutcome>,
    waiters: PendingAcks,
}

impl LiveSendAck {
    pub(crate) fn register(waiters: &PendingAcks, message_id: &str, room_id: &str) -> Self {
        let (token, rx) = lock_waiters(waiters).register(message_id, room_id);
        Self {
            token,
            rx,
            waiters: waiters.clone(),
        }
    }

    /// Wait up to `timeout` for the relay to accept (`Ok`) or refuse (`Err`)
    /// this send. No answer in time is an error too.
    pub async fn wait(mut self, timeout: Duration) -> Result<(), MessageBoxError> {
        match tokio::time::timeout(timeout, &mut self.rx).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => Err(MessageBoxError::WebSocket(
                "the socket closed before the relay answered".to_string(),
            )),
            Err(_) => Err(MessageBoxError::WebSocket(format!(
                "no answer from the relay within {timeout:?}"
            ))),
        }
    }
}

impl Drop for LiveSendAck {
    fn drop(&mut self) {
        lock_waiters(&self.waiters).remove(self.token);
    }
}

/// Extract `(room_id, reason)` from a `joinFailed` or `joinedRoom` payload.
fn extract_room_event(data: &serde_json::Value) -> Option<(String, Option<String>)> {
    if let Some(room) = data.as_str() {
        let trimmed = room.trim();
        if !trimmed.is_empty() {
            return Some((trimmed.to_string(), None));
        }
    }
    let obj = data.as_object()?;
    let room = obj
        .get("roomId")
        .or_else(|| obj.get("room"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let reason = obj
        .get("reason")
        .or_else(|| obj.get("error"))
        .or_else(|| obj.get("message"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    Some((room, reason))
}

/// WebSocket connection to the MessageBox server: the shared authsocket
/// BRC-103 client plus the MessageBox application routing.
pub struct MessageBoxWebSocket {
    /// The shared authenticated Socket.IO client (authsocket crate).
    /// Wrapped in `Mutex<Option<Arc<_>>>` so `close()` and `Drop` can take
    /// ownership once and tear down the underlying transport cleanly.
    ws: std::sync::Mutex<Option<Arc<AuthSocketClient>>>,
    /// Cached server identity key captured during the BRC-103 handshake.
    server_identity_key: String,
    /// Map of event key (e.g. "sendMessage-{roomId}") to `(sub_id, callback)` entries.
    subscriptions: SubscriptionMap,
    /// Local ID generator for standalone `subscribe()` calls.
    next_sub_id: AtomicU64,
    /// Live sends waiting for the relay's answer.
    pending_acks: PendingAcks,
    /// Epoch-tracked room membership so concurrent `leave_room` / `joinFailed` /
    /// delayed `joinedRoom` events never resurrect a left or rejected room.
    room_membership: SharedRoomMembership,
    /// Pacing semaphore for concurrent `join_room` calls.
    join_semaphore: Arc<Semaphore>,
    /// Bounded sender into the prioritized control lane (used to flush before close).
    control_tx: mpsc::Sender<ControlItem>,
    /// Background dispatcher task handle, aborted on close and Drop.
    dispatcher_handle: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Optional off-reader worker for `on_join_failed` callbacks queued on
    /// control-lane overflow; aborted on close and Drop.
    join_failed_worker: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Optional notify woken whenever this socket closes, errors, or drops.
    on_disconnect: Option<Arc<Notify>>,
    /// The URL this socket was opened to.
    url: String,
}

impl Drop for MessageBoxWebSocket {
    fn drop(&mut self) {
        self.teardown_nonblocking();
    }
}

impl MessageBoxWebSocket {
    /// Connect to the MessageBox Socket.IO server and authenticate via BRC-103.
    ///
    /// Performs the full BRC-103 mutual authentication handshake before
    /// returning (the authsocket client blocks until the server's signed
    /// `authenticationSuccess`).
    pub async fn connect<W>(
        url: &str,
        identity_key: &str,
        wallet: W,
        originator: Option<String>,
    ) -> Result<Self, MessageBoxError>
    where
        W: WalletInterface + Clone + Send + Sync + 'static,
    {
        Self::open(
            url,
            identity_key,
            wallet,
            originator,
            None,
            None,
            None,
            None,
        )
        .await
    }

    /// [`connect`](Self::connect), answering the relay's certificate request
    /// with `provider`. A relay whose identity gate is armed asks for a
    /// certificate during the handshake; the provider's batch is sent before
    /// the client's first signed `authenticated` event.
    pub async fn connect_with_certificate_provider<W>(
        url: &str,
        identity_key: &str,
        wallet: W,
        originator: Option<String>,
        provider: CertificateProvider,
    ) -> Result<Self, MessageBoxError>
    where
        W: WalletInterface + Clone + Send + Sync + 'static,
    {
        Self::open(
            url,
            identity_key,
            wallet,
            originator,
            Some(provider),
            None,
            None,
            None,
        )
        .await
    }

    /// [`connect`](Self::connect) with validated [`SocketOptions`].
    pub async fn connect_with_options<W>(
        url: &str,
        identity_key: &str,
        wallet: W,
        originator: Option<String>,
        options: SocketOptions,
    ) -> Result<Self, MessageBoxError>
    where
        W: WalletInterface + Clone + Send + Sync + 'static,
    {
        Self::open(
            url,
            identity_key,
            wallet,
            originator,
            None,
            Some(options),
            None,
            None,
        )
        .await
    }

    /// Internal opener accepting optional certificate provider, socket options,
    /// `joinFailed` listener, and disconnect notifier so `MessageBoxClient` can
    /// keep room state, `LiveStatus`, and the reconnect supervisor synchronized.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open<W>(
        url: &str,
        identity_key: &str,
        wallet: W,
        originator: Option<String>,
        provider: Option<CertificateProvider>,
        options: Option<SocketOptions>,
        on_join_failed: Option<JoinFailedCallback>,
        on_disconnect: Option<Arc<Notify>>,
    ) -> Result<Self, MessageBoxError>
    where
        W: WalletInterface + Clone + Send + Sync + 'static,
    {
        let auth_opts = match options {
            Some(opts) => Some(opts.to_authsocket_options()?),
            None => None,
        };

        let raw_ws = match (provider, auth_opts) {
            (Some(provider), Some(auth_opts)) => {
                AuthSocketClient::connect_with_certificate_provider_and_options(
                    url,
                    identity_key,
                    wallet.clone(),
                    provider,
                    auth_opts,
                )
                .await
            }
            (Some(provider), None) => {
                AuthSocketClient::connect_with_certificate_provider(
                    url,
                    identity_key,
                    wallet.clone(),
                    provider,
                )
                .await
            }
            (None, Some(auth_opts)) => {
                AuthSocketClient::connect_with_options(url, identity_key, wallet.clone(), auth_opts)
                    .await
            }
            (None, None) => AuthSocketClient::connect(url, identity_key, wallet.clone()).await,
        }
        .map_err(|e| MessageBoxError::WebSocket(e.to_string()))?;

        let server_identity_key = raw_ws.server_identity_key().to_string();
        let ws = Arc::new(raw_ws);
        // If this future is cancelled before `Self` is returned, ensure the
        // connected `AuthSocketClient` is disconnected instead of leaking.
        let mut connect_guard = DisconnectOnDrop {
            ws: Some(ws.clone()),
        };

        let subscriptions: SubscriptionMap = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let pending_acks: PendingAcks = Arc::default();
        let room_membership: SharedRoomMembership =
            Arc::new(std::sync::Mutex::new(RoomMembership::default()));

        // Bounded two-lane FIFO: room deliveries (`sendMessage-*`) have their own
        // bounded queue so a burst of inbound messages cannot starve live-send acks
        // or room-join control frames.
        let (control_tx, mut control_rx) =
            mpsc::channel::<ControlItem>(CONTROL_EVENT_QUEUE_CAPACITY);
        let (room_tx, mut room_rx) =
            mpsc::channel::<(String, serde_json::Value)>(ROOM_EVENT_QUEUE_CAPACITY);
        let (fallback_join_failed_tx, join_failed_rx) = match on_join_failed.as_ref() {
            Some(_) => {
                let (tx, rx) =
                    mpsc::channel::<(String, Option<String>)>(JOIN_FAILED_CALLBACK_QUEUE_CAPACITY);
                (Some(tx), Some(rx))
            }
            None => (None, None),
        };
        let fallback_control_tx = control_tx.clone();
        let fallback_room_tx = room_tx.clone();
        let fallback_pending_acks = pending_acks.clone();
        let fallback_room_membership = room_membership.clone();
        let fallback_subscriptions = subscriptions.clone();
        ws.set_fallback(Arc::new(move |event_name, data| {
            if event_name.starts_with("sendMessage-") {
                if let Err(mpsc::error::TrySendError::Full((ev, _))) =
                    fallback_room_tx.try_send((event_name, data))
                {
                    tracing::warn!(
                        event = %ev,
                        capacity = ROOM_EVENT_QUEUE_CAPACITY,
                        "inbound WebSocket room queue full; dropping live delivery (HTTP polling will recover)"
                    );
                }
            } else {
                let room_epoch =
                    snapshot_room_epoch(&event_name, &data, &fallback_room_membership);
                if let Err(mpsc::error::TrySendError::Full(ControlItem::Event(
                    ev,
                    data,
                    expected_epoch,
                ))) =
                    fallback_control_tx.try_send(ControlItem::Event(event_name, data, room_epoch))
                {
                    tracing::warn!(
                        event = %ev,
                        capacity = CONTROL_EVENT_QUEUE_CAPACITY,
                        "inbound WebSocket control queue full; routing control event with off-reader callback dispatch"
                    );
                    route_control_event(
                        &ev,
                        &data,
                        expected_epoch,
                        &fallback_room_membership,
                        &fallback_subscriptions,
                        &fallback_pending_acks,
                        fallback_join_failed_tx
                            .as_ref()
                            .map(JoinFailedTarget::Offload),
                    );
                }
            }
        }))
        .await;

        let join_failed_worker = match (on_join_failed.clone(), join_failed_rx) {
            (Some(cb), Some(mut rx)) => Some(tokio::spawn(async move {
                while let Some((room_id, reason)) = rx.recv().await {
                    invoke_join_failed_callback(&cb, room_id, reason);
                }
            })),
            _ => None,
        };

        // Dispatcher task: MessageBox application routing with prioritized control lane.
        let dispatcher_handle = {
            let subscriptions = subscriptions.clone();
            let pending_acks = pending_acks.clone();
            let room_membership = room_membership.clone();
            let wallet = wallet.clone();
            let originator = originator.clone();
            let on_disconnect = on_disconnect.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        ctrl = control_rx.recv() => {
                            match ctrl {
                                Some(ControlItem::Event(event_name, data, expected_epoch)) => {
                                    route_control_event(
                                        &event_name,
                                        &data,
                                        expected_epoch,
                                        &room_membership,
                                        &subscriptions,
                                        &pending_acks,
                                        on_join_failed.as_ref().map(JoinFailedTarget::Direct),
                                    );
                                }
                                Some(ControlItem::Drain(done)) => {
                                    while let Ok((event_name, data)) = room_rx.try_recv() {
                                        dispatch_room_message(
                                            &event_name,
                                            data,
                                            &subscriptions,
                                            &wallet,
                                            originator.as_deref(),
                                        )
                                        .await;
                                    }
                                    let _ = done.send(());
                                }
                                None => break,
                            }
                        }
                        msg = room_rx.recv() => {
                            match msg {
                                Some((event_name, data)) => {
                                    dispatch_room_message(
                                        &event_name,
                                        data,
                                        &subscriptions,
                                        &wallet,
                                        originator.as_deref(),
                                    )
                                    .await;
                                }
                                None => break,
                            }
                        }
                    }
                }
                if let Some(ref notify) = on_disconnect {
                    notify.notify_one();
                }
            })
        };

        // Ownership is now transferred to `Self`; disarm the cancellation guard.
        let ws = connect_guard.ws.take();

        Ok(Self {
            ws: std::sync::Mutex::new(ws),
            server_identity_key,
            subscriptions,
            next_sub_id: AtomicU64::new(1 << 62),
            pending_acks,
            room_membership,
            join_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_ROOM_JOINS)),
            control_tx,
            dispatcher_handle: std::sync::Mutex::new(Some(dispatcher_handle)),
            join_failed_worker: std::sync::Mutex::new(join_failed_worker),
            on_disconnect,
            url: url.to_string(),
        })
    }

    fn current_ws(&self) -> Option<Arc<AuthSocketClient>> {
        self.ws
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .cloned()
    }

    fn take_ws(&self) -> Option<Arc<AuthSocketClient>> {
        self.ws.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    fn notify_disconnect(&self) {
        if let Some(ref notify) = self.on_disconnect {
            notify.notify_one();
        }
    }

    /// Synchronous, non-blocking teardown invoked from `Drop` (both
    /// [`MessageBoxWebSocket::drop`] and [`crate::MessageBoxClient::drop`]).
    ///
    /// Aborts the dispatcher task, fails all pending outbound live-send acks,
    /// clears local subscription and room maps (releasing callback closures
    /// immediately), and schedules a bounded `AuthSocketClient::disconnect()`
    /// on the active Tokio runtime so the underlying TCP connection and
    /// authsocket background tasks terminate promptly.
    pub(crate) fn teardown_nonblocking(&self) {
        if let Some(handle) = self
            .dispatcher_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            handle.abort();
        }
        if let Some(handle) = self
            .join_failed_worker
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            handle.abort();
        }
        lock_waiters(&self.pending_acks).fail_all(|| {
            MessageBoxError::WebSocket("websocket dropped before the relay answered".to_string())
        });
        {
            let mut subs = lock_subscriptions(&self.subscriptions);
            subs.clear();
            subs.shrink_to(0);
        }
        {
            let mut membership = lock_room_membership(&self.room_membership);
            membership.rooms.clear();
            membership.rooms.shrink_to(0);
        }
        if let Some(ws) = self.take_ws() {
            spawn_disconnect_nonblocking(ws);
        }
        self.notify_disconnect();
    }

    /// The URL this socket was opened to: the relay whose rate budget its
    /// live sends spend.
    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    /// Return true if the connection is currently authenticated.
    pub fn is_connected(&self) -> bool {
        self.current_ws().is_some_and(|ws| ws.is_connected())
    }

    /// Milliseconds since the last inbound frame of any kind (the read-deadline
    /// tracker used for half-open detection).
    pub fn ms_since_last_inbound(&self) -> u64 {
        self.current_ws()
            .map_or(u64::MAX, |ws| ws.ms_since_last_inbound())
    }

    /// Return the server's BRC-103 identity key captured during the handshake.
    pub fn server_identity_key(&self) -> &str {
        &self.server_identity_key
    }

    /// Whether `room_id` is currently joined on this socket (not left or rejected
    /// by `joinFailed`).
    pub(crate) fn is_room_joined(&self, room_id: &str) -> bool {
        lock_room_membership(&self.room_membership)
            .rooms
            .get(room_id)
            .is_some_and(|(_, joined)| *joined)
    }

    /// Join a Socket.IO room (idempotent — no-op if already joined).
    ///
    /// The joinRoom event is sent as a signed BRC-103 authMessage envelope and
    /// paced by a concurrency semaphore to avoid flooding the relay on reconnect.
    /// Per-room join epochs ensure a concurrent `leave_room` or `joinFailed`
    /// cannot be overwritten by an in-flight `join_room` completing late.
    pub async fn join_room(&self, room_id: &str) -> Result<(), MessageBoxError> {
        if self.is_room_joined(room_id) {
            return Ok(());
        }
        let _permit = self
            .join_semaphore
            .acquire()
            .await
            .map_err(|_| MessageBoxError::WebSocket("join semaphore closed".to_string()))?;
        let epoch = {
            let mut membership = lock_room_membership(&self.room_membership);
            if membership
                .rooms
                .get(room_id)
                .is_some_and(|(_, joined)| *joined)
            {
                return Ok(());
            }
            let epoch = membership.next_epoch;
            membership.next_epoch = membership.next_epoch.wrapping_add(1);
            membership.rooms.insert(room_id.to_string(), (epoch, false));
            epoch
        };
        let Some(ws) = self.current_ws() else {
            {
                let mut membership = lock_room_membership(&self.room_membership);
                if membership.rooms.get(room_id).map(|(e, _)| *e) == Some(epoch) {
                    membership.rooms.remove(room_id);
                }
            }
            self.notify_disconnect();
            return Err(MessageBoxError::WebSocket("socket closed".to_string()));
        };
        if let Err(e) = ws.join_room(room_id).await {
            {
                let mut membership = lock_room_membership(&self.room_membership);
                if membership.rooms.get(room_id).map(|(e, _)| *e) == Some(epoch) {
                    membership.rooms.remove(room_id);
                }
            }
            self.notify_disconnect();
            return Err(MessageBoxError::WebSocket(e.to_string()));
        }
        let should_undo_leave = {
            let mut membership = lock_room_membership(&self.room_membership);
            match membership.rooms.get_mut(room_id) {
                Some((e, joined)) if *e == epoch => {
                    *joined = true;
                    false
                }
                // A concurrent `leave_room` or `joinFailed` removed the room while
                // `ws.join_room` was awaiting — do NOT resurrect it.
                None => true,
                // A newer `join_room` superseded this epoch; let it own the room.
                Some(_) => false,
            }
        };
        if should_undo_leave {
            let _ = ws.leave_room(room_id).await;
        }
        Ok(())
    }

    /// Leave a Socket.IO room and remove its subscriptions.
    ///
    /// Local subscription state is torn down unconditionally before the wire
    /// emit, so a dead socket cannot leave a stale subscription behind.
    pub async fn leave_room(&self, room_id: &str) -> Result<(), MessageBoxError> {
        {
            let mut membership = lock_room_membership(&self.room_membership);
            membership.rooms.remove(room_id);
            crate::client::shrink_map_if_oversized(&mut membership.rooms);
        }
        let event_key = format!("sendMessage-{room_id}");
        self.remove_room_subscriptions(&event_key);
        let Some(ws) = self.current_ws() else {
            return Ok(());
        };
        ws.leave_room(room_id).await.map_err(|e| {
            self.notify_disconnect();
            MessageBoxError::WebSocket(e.to_string())
        })
    }

    /// Register a callback for incoming messages on a given event key.
    ///
    /// Multiple subscribers may register on the same `event_key`; every
    /// incoming message is fanned out to all registered callbacks in order.
    pub async fn subscribe(&self, event_key: String, callback: SubscriptionCallback) {
        let sub_id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        self.subscribe_with_id(event_key, sub_id, callback);
    }

    /// Register a callback under an explicit subscription ID (used by
    /// `MessageBoxClient` to support per-listener unsubscribe). Idempotent per
    /// `sub_id` so retries/reconnect syncs never attach duplicate copies.
    pub(crate) fn subscribe_with_id(
        &self,
        event_key: String,
        sub_id: u64,
        callback: SubscriptionCallback,
    ) {
        let mut subs = lock_subscriptions(&self.subscriptions);
        let list = subs.entry(event_key).or_default();
        if let Some((_, existing)) = list.iter_mut().find(|(id, _)| *id == sub_id) {
            *existing = callback;
        } else {
            list.push((sub_id, callback));
        }
    }

    /// Remove one callback by ID from `event_key`. Returns `true` if no
    /// callbacks remain for that event key.
    pub(crate) fn unsubscribe_by_id(&self, event_key: &str, sub_id: u64) -> bool {
        let mut subs = lock_subscriptions(&self.subscriptions);
        let mut became_empty = false;
        if let Some(list) = subs.get_mut(event_key) {
            list.retain(|(id, _)| *id != sub_id);
            if list.is_empty() {
                subs.remove(event_key);
                crate::client::shrink_map_if_oversized(&mut subs);
                became_empty = true;
            } else {
                crate::client::shrink_vec_if_oversized(list);
            }
        }
        became_empty
    }

    /// Replace all callbacks registered on `event_key` atomically.
    pub(crate) fn replace_room_subscriptions(
        &self,
        event_key: String,
        callbacks: Vec<(u64, SubscriptionCallback)>,
    ) {
        let mut subs = lock_subscriptions(&self.subscriptions);
        if callbacks.is_empty() {
            subs.remove(&event_key);
            crate::client::shrink_map_if_oversized(&mut subs);
        } else {
            subs.insert(event_key, callbacks);
        }
    }

    /// Remove all callbacks registered on `event_key`.
    pub(crate) fn remove_room_subscriptions(&self, event_key: &str) {
        let mut subs = lock_subscriptions(&self.subscriptions);
        subs.remove(event_key);
        crate::client::shrink_map_if_oversized(&mut subs);
    }

    /// Emit a sendMessage event and return the waiter for the relay's answer.
    ///
    /// The event is signed as a BRC-103 general message and emitted directly
    /// on the socket, so concurrent sends emit and wait in parallel. The
    /// waiter is registered under `(data.message.message_id, data.room_id)`
    /// before the emit, so an ack that beats the return is not lost.
    pub async fn emit_send_message(
        &self,
        data: &WsSendMessageData,
    ) -> Result<LiveSendAck, MessageBoxError> {
        let payload = serde_json::to_value(data)?;
        let ack =
            LiveSendAck::register(&self.pending_acks, &data.message.message_id, &data.room_id);
        let Some(ws) = self.current_ws() else {
            self.notify_disconnect();
            return Err(MessageBoxError::WebSocket("socket closed".to_string()));
        };
        // On error `ack` drops here and withdraws its own waiter.
        if let Err(e) = ws.emit("sendMessage", &payload).await {
            self.notify_disconnect();
            return Err(MessageBoxError::WebSocket(e.to_string()));
        }
        Ok(ack)
    }

    /// Disconnect from the server and clear all state. Already-queued inbound
    /// frames are flushed to subscribers before clearing local subscriptions.
    pub async fn disconnect(&self) -> Result<(), MessageBoxError> {
        self.close("disconnected").await
    }

    /// [`disconnect`](Self::disconnect), failing the sends still waiting for
    /// the relay's answer with `why`.
    pub(crate) async fn close(&self, why: &str) -> Result<(), MessageBoxError> {
        // 1. Stop new network events first.
        let disconnect_result = match self.take_ws() {
            Some(ws) => ws
                .disconnect()
                .await
                .map_err(|e| MessageBoxError::WebSocket(e.to_string())),
            None => Ok(()),
        };
        // 2. Fail any pending outbound live sends immediately.
        lock_waiters(&self.pending_acks).fail_all(|| MessageBoxError::WebSocket(why.to_string()));
        // 3. Flush already-queued inbound frames to subscribers before tearing
        //    down local subscription/room maps.
        let (done_tx, done_rx) = oneshot::channel();
        if matches!(
            tokio::time::timeout(
                CLOSE_DRAIN_TIMEOUT,
                self.control_tx.send(ControlItem::Drain(done_tx)),
            )
            .await,
            Ok(Ok(()))
        ) {
            let _ = tokio::time::timeout(CLOSE_DRAIN_TIMEOUT, done_rx).await;
        }
        // 4. Abort the dispatcher and off-reader joinFailed tasks so no background task leaks after close.
        if let Some(handle) = self
            .dispatcher_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            handle.abort();
        }
        if let Some(handle) = self
            .join_failed_worker
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            handle.abort();
        }
        {
            let mut subs = lock_subscriptions(&self.subscriptions);
            subs.clear();
            subs.shrink_to(0);
        }
        {
            let mut membership = lock_room_membership(&self.room_membership);
            membership.rooms.clear();
            membership.rooms.shrink_to(0);
        }
        self.notify_disconnect();
        disconnect_result
    }
}

/// Split a room ID into (recipient/owner_identity_key, message_box_name).
///
/// Room ID format when listening: `"{identityKey}-{messageBox}"`. Identity
/// keys are 66-char hex strings, so split after index 66; falls back to the
/// first `-` for non-standard ids.
fn split_room_id(room_id: &str) -> (String, String) {
    const HEX_KEY_LEN: usize = 66;
    if room_id.len() > HEX_KEY_LEN && room_id.as_bytes()[HEX_KEY_LEN] == b'-' {
        let key = room_id[..HEX_KEY_LEN].to_string();
        let mb = room_id[HEX_KEY_LEN + 1..].to_string();
        return (key, mb);
    }
    if let Some(pos) = room_id.find('-') {
        (room_id[..pos].to_string(), room_id[pos + 1..].to_string())
    } else {
        (room_id.to_string(), String::new())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{WsSendMessageData, WsSendMessagePayload};
    use serde_json::json;
    use std::collections::HashSet;

    /// Room ID format: listen room is `{identity_key}-{message_box}`, send room
    /// is `{recipient}-{message_box}` — asymmetric by design.
    #[test]
    fn room_id_format() {
        let my_key = "03abc";
        let recipient = "03def";
        let message_box = "payment_inbox";

        let listen_room = format!("{my_key}-{message_box}");
        let send_room = format!("{recipient}-{message_box}");

        assert_eq!(listen_room, "03abc-payment_inbox");
        assert_eq!(send_room, "03def-payment_inbox");
        assert_ne!(listen_room, send_room);
    }

    /// WsSendMessageData must serialize with camelCase field names.
    #[test]
    fn send_message_data_serializes_camel_case() {
        let data = WsSendMessageData {
            room_id: "03abc-payment_inbox".to_string(),
            message: WsSendMessagePayload {
                message_id: "deadbeef".to_string(),
                recipient: "03abc".to_string(),
                body: "encrypted".to_string(),
            },
        };
        let json = serde_json::to_string(&data).unwrap();
        assert!(json.contains("\"roomId\""), "roomId field name");
        assert!(json.contains("\"messageId\""), "messageId field name");
        assert!(!json.contains("room_id"), "no snake_case leakage");
        assert!(!json.contains("message_id"), "no snake_case leakage");
    }

    /// WsSendMessagePayload must round-trip through JSON.
    #[test]
    fn send_message_payload_round_trip() {
        let payload = WsSendMessagePayload {
            message_id: "abc123".to_string(),
            recipient: "03def456".to_string(),
            body: r#"{"encryptedMessage":"abc=="}"#.to_string(),
        };
        let json = serde_json::to_string(&payload).unwrap();
        let back: WsSendMessagePayload = serde_json::from_str(&json).unwrap();
        assert_eq!(back.message_id, "abc123");
        assert_eq!(back.recipient, "03def456");
        assert_eq!(back.body, r#"{"encryptedMessage":"abc=="}"#);
    }

    /// The authenticated event must serialize to `{"identityKey": "03abc"}`.
    #[test]
    fn authenticated_event_format() {
        let identity_key = "03abcdef1234567890";
        let v = json!({"identityKey": identity_key});
        let json = serde_json::to_string(&v).unwrap();
        assert_eq!(json, r#"{"identityKey":"03abcdef1234567890"}"#);
    }

    /// HashSet insert returns false on second insert — confirms idempotency logic.
    #[test]
    fn join_room_idempotency_uses_hashset() {
        let mut rooms: HashSet<String> = HashSet::new();
        let room_id = "03abc-payment_inbox";
        let first = rooms.insert(room_id.to_string());
        let second = rooms.insert(room_id.to_string());
        assert!(first, "first insert returns true");
        assert!(!second, "second insert returns false (already present)");
        assert_eq!(rooms.len(), 1, "only one entry in set");
    }

    /// split_room_id correctly extracts key and message box for 66-char keys.
    #[test]
    fn split_room_id_hex_key() {
        let key = "a".repeat(66);
        let mb = "my_inbox";
        let room_id = format!("{key}-{mb}");
        let (got_key, got_mb) = split_room_id(&room_id);
        assert_eq!(got_key, key);
        assert_eq!(got_mb, mb);
    }

    /// split_room_id handles message box names with hyphens.
    #[test]
    fn split_room_id_mb_with_hyphen() {
        let key = "b".repeat(66);
        let mb = "payment-inbox-v2";
        let room_id = format!("{key}-{mb}");
        let (got_key, got_mb) = split_room_id(&room_id);
        assert_eq!(got_key, key);
        assert_eq!(got_mb, mb);
    }

    // -----------------------------------------------------------------------
    // Live-send answers
    // -----------------------------------------------------------------------

    fn waiters() -> PendingAcks {
        Arc::default()
    }

    fn ack(message_id: &str) -> serde_json::Value {
        json!({"status": "success", "messageId": message_id})
    }

    /// An ack resolves the send it names and no other, whatever the order.
    #[tokio::test]
    async fn an_ack_resolves_only_the_send_it_names() {
        let waiters = waiters();
        let a = LiveSendAck::register(&waiters, "id-a", "03abc-inbox");
        let b = LiveSendAck::register(&waiters, "id-b", "03abc-inbox");

        lock_waiters(&waiters).route("sendMessageAck-03abc-inbox", &ack("id-c"));
        lock_waiters(&waiters).route("sendMessageAck-03abc-inbox", &ack("id-b"));
        b.wait(Duration::from_secs(1)).await.expect("b accepted");

        assert_eq!(lock_waiters(&waiters).waiting.len(), 1, "a still waits");
        lock_waiters(&waiters).route("sendMessageAck-03abc-inbox", &ack(" id-a "));
        a.wait(Duration::from_secs(1)).await.expect("a accepted");
    }

    /// P2-3: an ack on a different room's `sendMessageAck-{otherRoom}` event
    /// must NOT resolve a pending live send targeting `03abc-inbox`.
    #[tokio::test]
    async fn an_ack_on_wrong_room_is_ignored() {
        let waiters = waiters();
        let pending = LiveSendAck::register(&waiters, "id-a", "03abc-inbox");

        lock_waiters(&waiters).route("sendMessageAck-03other-inbox", &ack("id-a"));
        assert_eq!(
            lock_waiters(&waiters).waiting.len(),
            1,
            "wrong-room ack must not resolve waiter"
        );

        lock_waiters(&waiters).route("sendMessageAck-03abc-inbox", &ack("id-a"));
        pending
            .wait(Duration::from_secs(1))
            .await
            .expect("matching room ack resolves waiter");
    }

    /// A refusal names no send, so every pending send on the socket fails;
    /// a rate-limit refusal carries the relay's wait.
    #[tokio::test]
    async fn a_refusal_fails_every_pending_send() {
        let waiters = waiters();
        let a = LiveSendAck::register(&waiters, "id-a", "03abc-inbox");
        let b = LiveSendAck::register(&waiters, "id-b", "03abc-inbox");

        lock_waiters(&waiters).route(
            "messageFailed",
            &json!({"status":"error","reason":"rate_limited","tier":"uncertified","retry_after":4}),
        );
        for pending in [a, b] {
            match pending.wait(Duration::from_secs(1)).await {
                Err(MessageBoxError::RateLimited(r)) => {
                    assert_eq!(r.retry_after, Duration::from_secs(4))
                }
                other => panic!("{other:?}"),
            }
        }

        let c = LiveSendAck::register(&waiters, "id-c", "03abc-inbox");
        lock_waiters(&waiters).route(
            "messageFailed",
            &json!({"reason": "Delivery blocked by recipient"}),
        );
        assert!(matches!(
            c.wait(Duration::from_secs(1)).await,
            Err(MessageBoxError::WebSocket(reason)) if reason.contains("Delivery blocked")
        ));
    }

    /// A send that times out withdraws its own waiter, not an older one.
    #[tokio::test(start_paused = true)]
    async fn a_timeout_withdraws_only_its_own_waiter() {
        let waiters = waiters();
        let older = LiveSendAck::register(&waiters, "id-old", "03abc-inbox");
        let newer = LiveSendAck::register(&waiters, "id-new", "03abc-inbox");

        assert!(newer.wait(Duration::from_secs(10)).await.is_err());
        lock_waiters(&waiters).route("sendMessageAck-03abc-inbox", &ack("id-old"));
        older
            .wait(Duration::from_secs(10))
            .await
            .expect("the older send keeps its answer");
        assert!(lock_waiters(&waiters).waiting.is_empty(), "nothing leaks");
    }

    /// P0-5, P1-5 & P2-1: `route_control_event` validates join epochs on `joinFailed`
    /// and `joinedRoom`, prevents delayed `joinedRoom` resurrection, ignores stale
    /// `joinFailed` from an older join attempt, and offloads callbacks off the reader
    /// thread on overflow.
    #[test]
    fn route_control_event_handles_join_failed_and_prevents_resurrection() {
        let membership: SharedRoomMembership =
            Arc::new(std::sync::Mutex::new(RoomMembership::default()));
        let subscriptions: SubscriptionMap = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let waiters = waiters();
        let failed_rooms = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let failed_clone = failed_rooms.clone();
        let on_join_failed: JoinFailedCallback = Arc::new(move |room, _| {
            failed_clone.lock().unwrap().push(room);
        });

        // Attempt 1 (epoch 1): mark room joined and register a subscriber.
        let epoch1 = {
            let mut m = lock_room_membership(&membership);
            m.next_epoch += 1;
            let epoch = m.next_epoch;
            m.rooms.insert("03abc-inbox".to_string(), (epoch, true));
            epoch
        };
        subscriptions.lock().unwrap().insert(
            "sendMessage-03abc-inbox".to_string(),
            vec![(1, Arc::new(|_| {}))],
        );

        // Attempt 2 (epoch 2) supersedes attempt 1 before an older `joinFailed`
        // for epoch 1 is processed. The stale `joinFailed` MUST NOT drop attempt 2.
        let epoch2 = {
            let mut m = lock_room_membership(&membership);
            m.next_epoch += 1;
            let epoch = m.next_epoch;
            m.rooms.insert("03abc-inbox".to_string(), (epoch, true));
            epoch
        };
        route_control_event(
            "joinFailed",
            &json!({"roomId": "03abc-inbox", "error": "stale"}),
            Some(epoch1),
            &membership,
            &subscriptions,
            &waiters,
            Some(JoinFailedTarget::Direct(&on_join_failed)),
        );
        assert_eq!(
            lock_room_membership(&membership).rooms.get("03abc-inbox"),
            Some(&(epoch2, true)),
            "stale joinFailed must not drop newer join epoch"
        );
        assert!(subscriptions
            .lock()
            .unwrap()
            .contains_key("sendMessage-03abc-inbox"));
        assert!(failed_rooms.lock().unwrap().is_empty());

        // Matching epoch `joinFailed` via Offload (control-queue overflow path)
        // removes room + subscriptions immediately and queues the callback off-reader.
        let (offload_tx, mut offload_rx) = mpsc::channel(4);
        route_control_event(
            "joinFailed",
            &json!({"roomId": "03abc-inbox", "error": "denied"}),
            Some(epoch2),
            &membership,
            &subscriptions,
            &waiters,
            Some(JoinFailedTarget::Offload(&offload_tx)),
        );
        assert!(!lock_room_membership(&membership)
            .rooms
            .contains_key("03abc-inbox"));
        assert!(!subscriptions
            .lock()
            .unwrap()
            .contains_key("sendMessage-03abc-inbox"));
        assert!(
            failed_rooms.lock().unwrap().is_empty(),
            "offload path must not invoke callback synchronously on reader thread"
        );
        assert_eq!(
            offload_rx.try_recv().ok(),
            Some(("03abc-inbox".to_string(), Some("denied".to_string())))
        );

        // A delayed `joinedRoom` after `joinFailed` / `leave_room` MUST NOT
        // resurrect room membership.
        route_control_event(
            "joinedRoom",
            &json!({"roomId": "03abc-inbox"}),
            Some(epoch2),
            &membership,
            &subscriptions,
            &waiters,
            Some(JoinFailedTarget::Direct(&on_join_failed)),
        );
        assert!(
            !lock_room_membership(&membership)
                .rooms
                .contains_key("03abc-inbox"),
            "delayed joinedRoom must not resurrect a left/failed room"
        );
    }

    /// P1-4: a panicking subscriber callback is isolated so subsequent
    /// callbacks and the dispatcher continue unaffected.
    #[test]
    fn subscriber_callback_panic_is_isolated() {
        let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reached_clone = reached.clone();

        let panicker: SubscriptionCallback = Arc::new(|_| {
            panic!("boom from user callback");
        });
        let survivor: SubscriptionCallback = Arc::new(move |_| {
            reached_clone.store(true, std::sync::atomic::Ordering::SeqCst);
        });

        let msg = AuthenticatedPeerMessage {
            message_id: "m1".to_string(),
            sender: "02aa".to_string(),
            recipient: "02bb".to_string(),
            message_box: "inbox".to_string(),
            body: "hi".to_string(),
            authenticated_decrypt: false,
        };
        invoke_subscription_callback(&panicker, msg.clone());
        invoke_subscription_callback(&survivor, msg);
        assert!(reached.load(std::sync::atomic::Ordering::SeqCst));
    }
}
