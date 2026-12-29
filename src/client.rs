use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bsv::remittance::types::PeerMessage;
use bsv::services::overlay_tools::{LookupResolver, Network, TopicBroadcaster};
use bsv::wallet::interfaces::{GetPublicKeyArgs, WalletInterface};
use tokio::sync::{mpsc, Mutex, Notify, OnceCell};
// `ws_state` and `ws_dial_lock` use async `Mutex` (only `ws_dial_lock` is held
// across network `.await`); `subscriptions`, `joined_rooms`, `poll_tasks`,
// `live_request_tasks`, and callback slots use `std::sync::Mutex` so
// `get_joined_rooms()`, `SubscriptionHandle::drop`, `on_join_failed`, and
// `MessageBoxClient::drop` are synchronous, deterministic, and panic-free.
// HTTP needs no lock: the transport is concurrency-safe (`&self`).

use crate::delivery::DeliveryMode;
use crate::error::MessageBoxError;
use crate::host_resolution::{build_lookup_resolver, build_topic_broadcaster, HostResolutionCache};
use crate::pinned_wallet::{OriginPinnedFetch, PinnedFetch, PinnedWallet};
use crate::transport::{RelayHttp, RelayResponse};
use crate::types::{
    AuthenticatedPeerMessage, ListMessagesParams, LiveConnectionState, LiveStatus, SocketOptions,
    WsSendMessageData, WsSendMessagePayload,
};
use crate::websocket::{CertificateProvider, JoinFailedCallback, SubscriptionCallback};

/// Callback invoked whenever the live WebSocket connection state changes.
pub type LiveStatusCallback = Arc<dyn Fn(LiveStatus) + Send + Sync>;

/// Shared interior-mutable callback slots so `disconnect_web_socket()`,
/// `clear_callbacks()`, and `Drop` can break `Arc<MessageBoxClient>` cycles.
type SharedLiveStatusCallback = Arc<std::sync::Mutex<Option<LiveStatusCallback>>>;
type SharedCertificateProvider = Arc<std::sync::Mutex<Option<CertificateProvider>>>;

/// Registry of active room subscriptions: `room_id -> [(sub_id, callback)]`.
type SubscriptionRegistry = HashMap<String, Vec<(u64, SubscriptionCallback)>>;
/// Spawned HTTP poll backstop task handles deduplicated per `(host, room_id)`.
type PollTaskMap = HashMap<(String, String), tokio::task::JoinHandle<()>>;
/// Live payment-request verification tasks keyed by `(host, room_id)` matching `PollTaskMap`.
type LiveRequestTaskMap = HashMap<(String, String), Vec<tokio::task::JoinHandle<()>>>;

/// Backoff bounds for the proactive reconnect supervisor.
const RECONNECT_BASE_BACKOFF: std::time::Duration = std::time::Duration::from_millis(250);
const RECONNECT_MAX_BACKOFF: std::time::Duration = std::time::Duration::from_secs(10);

/// Hysteretic capacity floor below which maps/sets/vecs are not shrunk.
const SHRINK_MIN_CAPACITY: usize = 64;

/// Shrink a `HashMap`'s bucket table when it has grown well beyond its live
/// entry count (or is completely empty above the floor). Uses 4× -> 2×
/// hysteresis to prevent thrashing under steady load.
pub(crate) fn shrink_map_if_oversized<K: Eq + std::hash::Hash, V, S: BuildHasher>(
    map: &mut HashMap<K, V, S>,
) {
    let cap = map.capacity();
    if cap <= SHRINK_MIN_CAPACITY {
        return;
    }
    let len = map.len();
    if len == 0 {
        map.shrink_to(0);
    } else if cap > len.saturating_mul(4) {
        map.shrink_to(len.saturating_mul(2).max(SHRINK_MIN_CAPACITY));
    }
}

/// Hysteretic shrink helper for `HashSet`.
pub(crate) fn shrink_set_if_oversized<T: Eq + std::hash::Hash, S: BuildHasher>(
    set: &mut HashSet<T, S>,
) {
    let cap = set.capacity();
    if cap <= SHRINK_MIN_CAPACITY {
        return;
    }
    let len = set.len();
    if len == 0 {
        set.shrink_to(0);
    } else if cap > len.saturating_mul(4) {
        set.shrink_to(len.saturating_mul(2).max(SHRINK_MIN_CAPACITY));
    }
}

/// Hysteretic shrink helper for `Vec`.
pub(crate) fn shrink_vec_if_oversized<T>(vec: &mut Vec<T>) {
    let cap = vec.capacity();
    if cap <= SHRINK_MIN_CAPACITY {
        return;
    }
    let len = vec.len();
    if len == 0 {
        vec.shrink_to(0);
    } else if cap > len.saturating_mul(4) {
        vec.shrink_to(len.saturating_mul(2).max(SHRINK_MIN_CAPACITY));
    }
}

fn emit_live_status(
    cb: &SharedLiveStatusCallback,
    state: LiveConnectionState,
    joined_rooms: &Arc<std::sync::Mutex<HashSet<String>>>,
    reason: Option<String>,
) {
    let callback = lock_ids(cb).clone();
    if let Some(f) = callback {
        let mut rooms: Vec<String> = if state == LiveConnectionState::Live {
            lock_ids(joined_rooms).iter().cloned().collect()
        } else {
            Vec::new()
        };
        rooms.sort();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            f(LiveStatus {
                state,
                rooms,
                reason,
            })
        }));
    }
}

/// Emit a live status transition only if the WebSocket session identified by
/// `expected_epoch` is still active (`reconnect_active == true` and
/// `ws_session_epoch == expected_epoch`). Prevents stale in-flight join,
/// reconnect, or `joinFailed` callbacks from emitting `Live` after
/// `disconnect_web_socket()` emitted `Closed`.
fn emit_live_status_if_active(
    cb: &SharedLiveStatusCallback,
    state: LiveConnectionState,
    joined_rooms: &Arc<std::sync::Mutex<HashSet<String>>>,
    reconnect_active: &AtomicBool,
    ws_session_epoch: &AtomicU64,
    expected_epoch: u64,
    reason: Option<String>,
) {
    if !reconnect_active.load(Ordering::Acquire)
        || ws_session_epoch.load(Ordering::Acquire) != expected_epoch
    {
        return;
    }
    emit_live_status(cb, state, joined_rooms, reason);
}

/// Bounded, deduplicated, batched worker for re-acknowledging repeated copies
/// of already-acknowledged message IDs (F-04).
///
/// Replaces unbounded per-delivery `tokio::spawn(reacknowledge_on_host(...))`
/// calls with at most one lazily-spawned background worker per client, bounded
/// queue backpressure, per-`(host, message_id)` deduplication, concurrent
/// per-host dispatch with bounded timeout, and clean abort on
/// `disconnect_web_socket()` and `Drop`.
const REACK_QUEUE_CAPACITY: usize = 256;
const REACK_BATCH_MAX: usize = 64;
const REACK_HOST_CONCURRENCY: usize = 4;
const REACK_HOST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
struct ReackState {
    tx: Option<mpsc::Sender<(String, String)>>,
    queued: HashSet<(String, String)>,
    worker: Option<tokio::task::JoinHandle<()>>,
}

pub(crate) struct ReackQueue {
    http: RelayHttp,
    acked_ids: Arc<std::sync::Mutex<AckLedger>>,
    stopped: AtomicBool,
    state: std::sync::Mutex<ReackState>,
}

impl ReackQueue {
    fn new(http: RelayHttp, acked_ids: Arc<std::sync::Mutex<AckLedger>>) -> Arc<Self> {
        Arc::new(Self {
            http,
            acked_ids,
            stopped: AtomicBool::new(false),
            state: std::sync::Mutex::new(ReackState::default()),
        })
    }

    pub(crate) fn enqueue(self: &Arc<Self>, host: String, message_id: String) {
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        let key = (host.clone(), message_id.clone());
        let mut state = lock_ids(&self.state);
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        if state.queued.contains(&key) {
            return;
        }
        let needs_worker = state.tx.is_none()
            || state
                .worker
                .as_ref()
                .is_none_or(tokio::task::JoinHandle::is_finished);
        if needs_worker {
            let Ok(runtime) = tokio::runtime::Handle::try_current() else {
                return;
            };
            let (tx, rx) = mpsc::channel::<(String, String)>(REACK_QUEUE_CAPACITY);
            let queue = Arc::clone(self);
            let handle = runtime.spawn(async move {
                queue.run_worker(rx).await;
            });
            state.tx = Some(tx);
            state.worker = Some(handle);
        }
        let Some(tx) = state.tx.as_ref() else {
            return;
        };
        match tx.try_send((host, message_id)) {
            Ok(()) => {
                state.queued.insert(key);
            }
            Err(mpsc::error::TrySendError::Full((_, id))) => {
                tracing::warn!(
                    message_id = %id,
                    capacity = REACK_QUEUE_CAPACITY,
                    "re-acknowledgment queue full; dropping duplicate re-ack (poll backstop will retry if needed)"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                state.tx = None;
                state.worker = None;
            }
        }
    }

    async fn run_worker(self: Arc<Self>, mut rx: mpsc::Receiver<(String, String)>) {
        use futures_util::stream::{self, StreamExt};

        while let Some((first_host, first_id)) = rx.recv().await {
            if self.stopped.load(Ordering::Acquire) {
                break;
            }
            let mut batches: HashMap<String, Vec<String>> = HashMap::new();
            batches.entry(first_host).or_default().push(first_id);
            let mut total = 1usize;
            while total < REACK_BATCH_MAX {
                match rx.try_recv() {
                    Ok((host, id)) => {
                        batches.entry(host).or_default().push(id);
                        total += 1;
                    }
                    Err(_) => break,
                }
            }

            // Acquire `AckInFlight` BEFORE removing keys from `state.queued` so
            // there is zero micro-window where a concurrent duplicate can slip
            // back into the queue between dequeue and in-flight registration.
            let work: Vec<(String, Vec<String>, AckInFlight)> = batches
                .into_iter()
                .map(|(host, ids)| {
                    let in_flight = AckInFlight::begin(&self.acked_ids, &ids);
                    (host, ids, in_flight)
                })
                .collect();

            {
                let mut state = lock_ids(&self.state);
                for (host, ids, _) in &work {
                    for id in ids {
                        state.queued.remove(&(host.clone(), id.clone()));
                    }
                }
                shrink_set_if_oversized(&mut state.queued);
            }

            let http = self.http.clone();
            stream::iter(work)
                .for_each_concurrent(REACK_HOST_CONCURRENCY, |(host, ids, _in_flight)| {
                    let http = http.clone();
                    async move {
                        if tokio::time::timeout(
                            REACK_HOST_TIMEOUT,
                            crate::http_ops::reacknowledge_batch_on_host(&http, &host, &ids),
                        )
                        .await
                        .is_err()
                        {
                            tracing::warn!(
                                host = %host,
                                count = ids.len(),
                                timeout_secs = REACK_HOST_TIMEOUT.as_secs(),
                                "re-acknowledgment batch timed out; poll backstop will retry if needed"
                            );
                        }
                    }
                })
                .await;
        }
    }

    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        let mut state = lock_ids(&self.state);
        state.tx = None;
        if let Some(handle) = state.worker.take() {
            handle.abort();
        }
        state.queued.clear();
        state.queued.shrink_to(0);
    }

    pub(crate) fn resume(&self) {
        self.stopped.store(false, Ordering::Release);
    }
}

/// RAII handle representing one live message subscription registered via
/// [`MessageBoxClient::listen_for_live_messages_scoped`],
/// [`MessageBoxClient::listen_for_live_messages_typed_scoped`], or
/// [`MessageBoxClient::subscribe_live_messages`].
///
/// Dropping the handle unregisters ONLY this listener's callback (releasing any
/// captured state immediately). If it was the last listener on the room, its
/// HTTP poll backstop and live payment-request tasks are aborted and a
/// best-effort server `leaveRoom` is emitted; if it was the last listener on
/// the client, the reconnect supervisor is woken to exit cleanly.
///
/// Call [`detach`](Self::detach) to keep the subscription alive until
/// [`MessageBoxClient::leave_room`], [`MessageBoxClient::disconnect_web_socket`],
/// or client drop.
#[must_use = "dropping a SubscriptionHandle unsubscribes the listener; call .detach() to keep it alive"]
pub struct SubscriptionHandle {
    room_id: String,
    sub_id: u64,
    detached: bool,
    subscriptions: Arc<std::sync::Mutex<SubscriptionRegistry>>,
    joined_rooms: Arc<std::sync::Mutex<HashSet<String>>>,
    poll_tasks: Arc<std::sync::Mutex<PollTaskMap>>,
    live_request_tasks: Arc<std::sync::Mutex<LiveRequestTaskMap>>,
    ws_state: Arc<Mutex<Option<Arc<crate::websocket::MessageBoxWebSocket>>>>,
    reconnect_notify: Arc<Notify>,
}

impl SubscriptionHandle {
    /// Keep the subscription active after this handle is dropped (until
    /// `leave_room`, `disconnect_web_socket`, or `MessageBoxClient::drop`).
    pub fn detach(mut self) {
        self.detached = true;
    }

    /// Synchronously unregister this listener now (identical to dropping the
    /// handle).
    pub fn unsubscribe(mut self) {
        self.teardown_sync(true);
        self.detached = true;
    }

    /// Unregister this listener and, if it was the last subscriber on the room,
    /// await the server-side `leaveRoom` emit on the active WebSocket.
    pub async fn unsubscribe_async(mut self) -> Result<(), MessageBoxError> {
        let room_became_empty = self.teardown_sync(false);
        self.detached = true;
        let event_key = format!("sendMessage-{}", self.room_id);
        let ws = self.ws_state.lock().await.clone();
        if let Some(ws) = ws {
            // Always unsubscribe unconditionally even if `teardown_sync`'s
            // non-blocking `try_lock` hit lock contention.
            ws.unsubscribe_by_id(&event_key, self.sub_id);
            if room_became_empty
                && !lock_ids(&self.subscriptions).contains_key(&self.room_id)
                && !lock_ids(&self.joined_rooms).contains(&self.room_id)
            {
                ws.leave_room(&self.room_id).await?;
            }
        }
        Ok(())
    }

    fn teardown_sync(&mut self, spawn_remote_leave: bool) -> bool {
        let event_key = format!("sendMessage-{}", self.room_id);
        let (room_became_empty, all_empty) = {
            let mut subs = lock_ids(&self.subscriptions);
            let mut room_empty = false;
            if let Some(list) = subs.get_mut(&self.room_id) {
                list.retain(|(id, _)| *id != self.sub_id);
                if list.is_empty() {
                    subs.remove(&self.room_id);
                    shrink_map_if_oversized(&mut subs);
                    room_empty = true;
                } else {
                    shrink_vec_if_oversized(list);
                }
            }
            (room_empty, subs.is_empty())
        };

        if room_became_empty {
            {
                let mut rooms = lock_ids(&self.joined_rooms);
                rooms.remove(&self.room_id);
                shrink_set_if_oversized(&mut rooms);
            }
            abort_room_tasks(&self.poll_tasks, &self.live_request_tasks, &self.room_id);
        }

        match self.ws_state.try_lock() {
            Ok(guard) => {
                let active_ws = guard.clone();
                drop(guard);
                if let Some(ws) = active_ws {
                    ws.unsubscribe_by_id(&event_key, self.sub_id);
                    if room_became_empty && spawn_remote_leave {
                        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                            let room_id = self.room_id.clone();
                            let subscriptions = self.subscriptions.clone();
                            let joined_rooms = self.joined_rooms.clone();
                            runtime.spawn(async move {
                                if !lock_ids(&subscriptions).contains_key(&room_id)
                                    && !lock_ids(&joined_rooms).contains(&room_id)
                                {
                                    let _ = ws.leave_room(&room_id).await;
                                }
                            });
                        }
                    }
                }
            }
            Err(_) => {
                // `ws_state` is momentarily contended (e.g., mid-reconnect or
                // concurrent subscribe). When tearing down synchronously, spawn
                // a short cleanup task to await `ws_state` so the callback and
                // room membership are never orphaned on the active socket.
                if spawn_remote_leave {
                    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                        let ws_state = self.ws_state.clone();
                        let subscriptions = self.subscriptions.clone();
                        let joined_rooms = self.joined_rooms.clone();
                        let room_id = self.room_id.clone();
                        let sub_id = self.sub_id;
                        runtime.spawn(async move {
                            let ws = ws_state.lock().await.clone();
                            if let Some(ws) = ws {
                                ws.unsubscribe_by_id(&event_key, sub_id);
                                if room_became_empty
                                    && !lock_ids(&subscriptions).contains_key(&room_id)
                                    && !lock_ids(&joined_rooms).contains(&room_id)
                                {
                                    let _ = ws.leave_room(&room_id).await;
                                }
                            }
                        });
                    }
                }
            }
        }

        if all_empty && lock_ids(&self.joined_rooms).is_empty() {
            self.reconnect_notify.notify_one();
        }

        room_became_empty
    }
}

impl Drop for SubscriptionHandle {
    fn drop(&mut self) {
        if !self.detached {
            self.teardown_sync(true);
        }
    }
}

/// Abort and remove all HTTP poll backstop tasks and live payment-request
/// tasks associated with `room_id`, shrinking oversized maps afterward.
fn abort_room_tasks(
    poll_tasks: &Arc<std::sync::Mutex<PollTaskMap>>,
    live_request_tasks: &Arc<std::sync::Mutex<LiveRequestTaskMap>>,
    room_id: &str,
) {
    {
        let mut tasks = lock_ids(poll_tasks);
        tasks.retain(|(_, key_room), handle| {
            if key_room == room_id {
                handle.abort();
                false
            } else {
                true
            }
        });
        shrink_map_if_oversized(&mut tasks);
    }
    {
        let mut req_tasks = lock_ids(live_request_tasks);
        req_tasks.retain(|(_, key_room), handles| {
            if key_room == room_id {
                for handle in handles.drain(..) {
                    handle.abort();
                }
                false
            } else {
                true
            }
        });
        shrink_map_if_oversized(&mut req_tasks);
    }
}

/// Everything needed to open the client's WebSocket. The reconnect
/// supervisor owns one, so it dials dynamically against the latest target host
/// and session epoch.
struct WsDial<W> {
    target_host: Arc<std::sync::Mutex<String>>,
    identity_key: String,
    expected_relay_key: Option<String>,
    http: RelayHttp,
    certificate_provider: SharedCertificateProvider,
    socket_options: Option<SocketOptions>,
    on_join_failed: Option<JoinFailedCallback>,
    on_disconnect: Arc<Notify>,
    wallet: W,
    originator: Option<String>,
}

impl<W> WsDial<W>
where
    W: WalletInterface + Clone + Send + Sync + 'static,
{
    /// Connect and authenticate, answering a certificate request with the
    /// provider when one is configured.
    ///
    /// Both global-pinned and dynamic-origin (explicit per-origin / TOFU)
    /// connections run on a [`PinnedWallet`] and guarded certificate provider
    /// from Request #1 so `create_action` and key-linkage reveals are always
    /// refused and no signature or certificate is ever issued to a mismatched
    /// relay. After the handshake, the server's proven key is verified and
    /// pinned (TOFU) via [`RelayHttp::verify_and_pin_server_identity`]; a
    /// mismatch disconnects the socket and returns
    /// [`MessageBoxError::RelayIdentityMismatch`].
    async fn connect(&self) -> Result<crate::websocket::MessageBoxWebSocket, MessageBoxError> {
        use crate::websocket::MessageBoxWebSocket;
        let url = lock_ids(&self.target_host).clone();
        let wallet = if let Some(pin) = self.expected_relay_key.clone() {
            PinnedWallet::new(self.wallet.clone(), Some(pin))
        } else {
            PinnedWallet::for_origin(
                self.wallet.clone(),
                crate::transport::url_origin(&url),
                self.http.explicit_pins(),
                self.http.tofu_pins(),
            )
        };
        let guarded_provider = lock_ids(&self.certificate_provider)
            .clone()
            .map(|p| wallet.guard_provider(p));
        let opened = MessageBoxWebSocket::open(
            &url,
            &self.identity_key,
            wallet.clone(),
            self.originator.clone(),
            guarded_provider,
            self.socket_options.clone(),
            self.on_join_failed.clone(),
            Some(self.on_disconnect.clone()),
        )
        .await;
        let ws = match opened {
            Ok(ws) => ws,
            Err(e) => return Err(wallet.classify(e)),
        };
        if let Err(e) = self
            .http
            .verify_and_pin_server_identity(&url, Some(ws.server_identity_key()))
        {
            if let Err(close) = ws.disconnect().await {
                tracing::warn!(error = %close, "closing the mismatched relay socket failed");
            }
            return Err(e);
        }
        Ok(ws)
    }
}

/// Unless `ws_state` holds a connected socket, establish a fresh WebSocket
/// connection and swap it into `ws_state`, replaying joinRoom + re-subscribe
/// for every active subscription and bare `join_room` room.
///
/// Shared by `ensure_ws_connected` (lazy/on-demand connect) and the reconnect
/// supervisor (proactive heal). Lives as a free function — taking `Arc` handles
/// rather than `&self` — so the `'static` supervisor task can call it without a
/// self-reference. `dial_lock` is held from the check to the swap, so
/// concurrent callers dial once: a caller that finds a connected socket once
/// it holds the lock uses that socket. `reconnect_active` and `ws_session_epoch`
/// are checked before dialing, during replay, before installing the dialed
/// socket, and before emitting `LiveStatus` so a concurrent
/// `disconnect_web_socket()` never leaves a zombie connection or stale `Live`
/// event behind.
///
/// Race safety vs `leave_room` / `SubscriptionHandle::drop` (F-05):
/// each replayed room is re-verified against `subscriptions` / `joined_rooms`
/// before and after `ws.join_room`, and the final callback sync + `ws_state`
/// swap happens while holding `ws_state`, `subscriptions`, and `joined_rooms`
/// together (strict lock order, no `.await` inside) so a room removed during
/// reconnect is never resurrected.
#[allow(clippy::too_many_arguments)]
async fn reconnect_ws<W>(
    ws_state: &Arc<Mutex<Option<Arc<crate::websocket::MessageBoxWebSocket>>>>,
    subscriptions: &Arc<std::sync::Mutex<SubscriptionRegistry>>,
    joined_rooms: &Arc<std::sync::Mutex<HashSet<String>>>,
    on_live_status: &SharedLiveStatusCallback,
    connections: &AtomicU64,
    poll_notify: &Notify,
    dial_lock: &Mutex<()>,
    reconnect_active: &AtomicBool,
    ws_session_epoch: &AtomicU64,
    expected_epoch: u64,
    dial: &WsDial<W>,
    is_reconnect: bool,
) -> Result<(), MessageBoxError>
where
    W: WalletInterface + Clone + Send + Sync + 'static,
{
    let dialing = dial_lock.lock().await;
    reconnect_ws_locked(
        ws_state,
        subscriptions,
        joined_rooms,
        on_live_status,
        connections,
        poll_notify,
        &dialing,
        reconnect_active,
        ws_session_epoch,
        expected_epoch,
        dial,
        is_reconnect,
    )
    .await
}

/// Core reconnect/connect routine requiring the caller to already hold
/// `ws_dial_lock` (proven by `_dialing`), allowing `ensure_ws_connected` to
/// atomically validate/update `ws_target_host` and `ws_session_epoch` before
/// dialing without releasing `ws_dial_lock` in between.
#[allow(clippy::too_many_arguments)]
async fn reconnect_ws_locked<W>(
    ws_state: &Arc<Mutex<Option<Arc<crate::websocket::MessageBoxWebSocket>>>>,
    subscriptions: &Arc<std::sync::Mutex<SubscriptionRegistry>>,
    joined_rooms: &Arc<std::sync::Mutex<HashSet<String>>>,
    on_live_status: &SharedLiveStatusCallback,
    connections: &AtomicU64,
    poll_notify: &Notify,
    _dialing: &tokio::sync::MutexGuard<'_, ()>,
    reconnect_active: &AtomicBool,
    ws_session_epoch: &AtomicU64,
    expected_epoch: u64,
    dial: &WsDial<W>,
    is_reconnect: bool,
) -> Result<(), MessageBoxError>
where
    W: WalletInterface + Clone + Send + Sync + 'static,
{
    let is_session_valid = || {
        reconnect_active.load(Ordering::Acquire)
            && ws_session_epoch.load(Ordering::Acquire) == expected_epoch
    };

    if !is_session_valid() {
        return Err(MessageBoxError::WebSocket("disconnected".to_string()));
    }
    let connected = ws_state
        .lock()
        .await
        .as_ref()
        .is_some_and(|ws| ws.is_connected());
    if connected {
        return Ok(());
    }
    emit_live_status_if_active(
        on_live_status,
        if is_reconnect {
            LiveConnectionState::Reconnecting
        } else {
            LiveConnectionState::Connecting
        },
        joined_rooms,
        reconnect_active,
        ws_session_epoch,
        expected_epoch,
        None,
    );
    let ws = match dial.connect().await {
        Ok(ws) => Arc::new(ws),
        Err(e) => {
            if !is_reconnect && is_session_valid() {
                emit_live_status_if_active(
                    on_live_status,
                    LiveConnectionState::Closed,
                    joined_rooms,
                    reconnect_active,
                    ws_session_epoch,
                    expected_epoch,
                    Some(e.to_string()),
                );
            }
            return Err(e);
        }
    };

    // If disconnect_web_socket() ran while the dial was in flight, tear down
    // the freshly opened socket instead of installing a zombie connection.
    if !is_session_valid() {
        let _ = ws.close("disconnected during dial").await;
        return Err(MessageBoxError::WebSocket("disconnected".to_string()));
    }

    // Snapshot active room IDs from BOTH `subscriptions` and bare `joined_rooms`
    // and drop mutexes BEFORE awaiting network `join_room` calls so concurrent
    // subscribe/leave_room calls are never blocked behind a slow relay.
    let desired_rooms: Vec<String> = {
        let subs = lock_ids(subscriptions);
        let joined = lock_ids(joined_rooms);
        let mut all: HashSet<String> = subs.keys().cloned().collect();
        all.extend(joined.iter().cloned());
        all.into_iter().collect()
    };
    let mut joined_on_ws: HashSet<String> = HashSet::with_capacity(desired_rooms.len());
    for room_id in desired_rooms {
        if !is_session_valid() {
            let _ = ws.close("disconnected during replay").await;
            return Err(MessageBoxError::WebSocket("disconnected".to_string()));
        }
        let still_desired = {
            let subs = lock_ids(subscriptions);
            let joined = lock_ids(joined_rooms);
            subs.contains_key(&room_id) || joined.contains(&room_id)
        };
        if !still_desired {
            continue;
        }
        if let Err(e) = ws.join_room(&room_id).await {
            tracing::warn!(room_id, error = %e, "joinRoom replay failed on reconnect");
            continue;
        }
        // Re-check immediately after the network emit: if leave_room or
        // SubscriptionHandle::drop removed this room while join_room was in
        // flight, undo the join rather than resurrecting it.
        let still_desired = {
            let subs = lock_ids(subscriptions);
            let joined = lock_ids(joined_rooms);
            subs.contains_key(&room_id) || joined.contains(&room_id)
        };
        if !still_desired {
            let _ = ws.leave_room(&room_id).await;
            continue;
        }
        joined_on_ws.insert(room_id);
    }

    if !is_session_valid() {
        let _ = ws.close("disconnected during replay").await;
        return Err(MessageBoxError::WebSocket("disconnected".to_string()));
    }

    // Atomically sync the latest callbacks onto `ws` and install `ws` into
    // `ws_state`. Strict lock order: `ws_state` -> `subscriptions` -> `joined_rooms`
    // (never reversed, no `.await` while held). Any room removed right before
    // this critical section is stripped of callbacks immediately and left right
    // after releasing the locks.
    let (replaced, stale_rooms) = {
        let mut ws_guard = ws_state.lock().await;
        if !is_session_valid() {
            drop(ws_guard);
            let _ = ws.close("disconnected before install").await;
            return Err(MessageBoxError::WebSocket("disconnected".to_string()));
        }
        let subs = lock_ids(subscriptions);
        let joined = lock_ids(joined_rooms);
        let mut stale_rooms = Vec::new();
        for room_id in &joined_on_ws {
            let event_key = format!("sendMessage-{room_id}");
            match subs.get(room_id) {
                Some(callbacks) if !callbacks.is_empty() => {
                    ws.replace_room_subscriptions(event_key, callbacks.clone());
                    tracing::info!(room_id, "replayed subscriptions on reconnected socket");
                }
                _ if joined.contains(room_id) => {
                    ws.remove_room_subscriptions(&event_key);
                    tracing::info!(room_id, "replayed bare joined room on reconnected socket");
                }
                _ => {
                    ws.remove_room_subscriptions(&event_key);
                    stale_rooms.push(room_id.clone());
                }
            }
        }
        let replaced = ws_guard.replace(ws.clone());
        (replaced, stale_rooms)
    };

    for room_id in stale_rooms {
        let still_desired = {
            let subs = lock_ids(subscriptions);
            let joined = lock_ids(joined_rooms);
            subs.contains_key(&room_id) || joined.contains(&room_id)
        };
        if !still_desired {
            let _ = ws.leave_room(&room_id).await;
        }
    }

    // No answer reaches a send still waiting on the replaced socket, so it
    // fails now and takes its HTTP fallback instead of waiting out its ack
    // timeout. Drop the ws_state lock before closing the old socket.
    if let Some(old) = replaced {
        if let Err(e) = old
            .close("the socket was replaced before the relay answered")
            .await
        {
            tracing::warn!(error = %e, "closing the replaced socket failed");
        }
    }
    connections.fetch_add(1, Ordering::AcqRel);
    poll_notify.notify_waiters();
    emit_live_status_if_active(
        on_live_status,
        LiveConnectionState::Live,
        joined_rooms,
        reconnect_active,
        ws_session_epoch,
        expected_epoch,
        None,
    );
    Ok(())
}

/// Authenticated HTTP client for the MessageBox protocol.
///
/// `MessageBoxClient<W>` shares a single `AuthFetch<W>` via a bare `Arc` (no
/// `Mutex`). `AuthFetch` is now concurrency-safe: every method takes `&self`,
/// so any number of requests can be in flight on one session simultaneously.
/// The client therefore never serializes HTTP round-trips — concurrent
/// `send`/`list`/`poll` calls on the same `MessageBoxClient` execute in
/// parallel, bounded only by the wallet and the network, not by a client-side
/// lock. (Previously `AuthFetch::fetch()` took `&mut self`, forcing an
/// `Arc<Mutex<AuthFetch>>` that funnelled all traffic through one lock and
/// capped throughput at ~35 req/s; that bottleneck is gone.)
pub struct MessageBoxClient<W: WalletInterface + Clone + 'static> {
    /// Base URL of the MessageBox server (normalized on construction).
    host: String,
    /// BRC-31 authenticated HTTP, behind the client's one HTTP door. Cheap to
    /// clone, so background polling tasks share the same session without a
    /// lock; N requests can be in flight at once.
    pub(crate) http: RelayHttp,
    /// Wallet retained for direct encrypt / decrypt calls in `http_ops`.
    wallet: W,
    /// Optional originator string forwarded to wallet operations.
    originator: Option<String>,
    /// Cached identity public key (hex) — populated on first call.
    identity_key: OnceCell<String>,
    /// The relay identity pin (normalised hex), set by
    /// [`with_expected_relay_key`](Self::with_expected_relay_key). `None`
    /// relies on explicit per-origin pins and automatic TOFU pinning.
    expected_relay_key: Option<String>,
    /// Answers the relay's certificate request on the WebSocket handshake,
    /// set by [`with_certificate_provider`](Self::with_certificate_provider).
    /// Stored behind an interior-mutable slot so `disconnect_web_socket()`,
    /// `clear_callbacks()`, and `Drop` can break `Arc<MessageBoxClient>` cycles.
    certificate_provider: SharedCertificateProvider,
    /// Optional validated options forwarded to the underlying `AuthSocketClient`.
    socket_options: Option<SocketOptions>,
    /// Optional callback invoked when the live socket connection state changes.
    /// Stored behind an interior-mutable slot so `disconnect_web_socket()`,
    /// `clear_callbacks()`, and `Drop` can break `Arc<MessageBoxClient>` cycles.
    on_live_status: SharedLiveStatusCallback,
    /// Ensures assert_initialized runs the init path at most once.
    pub(crate) init_once: OnceCell<()>,
    /// Network preset for overlay tools (LookupResolver, TopicBroadcaster).
    /// Defaults to Mainnet; pass Network::Local for localhost integration tests.
    pub(crate) network: Network,
    /// Lazily initialized overlay `LookupResolver` (zero `reqwest::Client` pool
    /// allocated for pinned or override-host-only clients).
    lookup_resolver: OnceLock<LookupResolver>,
    /// Lazily initialized overlay `TopicBroadcaster` reused across `anoint_host`
    /// and `revoke_host_advertisement` calls.
    topic_broadcaster: OnceCell<TopicBroadcaster>,
    /// Bounded TTL + singleflight cache for recipient overlay host resolution.
    pub(crate) host_cache: HostResolutionCache,
    /// WebSocket connection state (None until first live message call).
    ///
    /// Stored as `Arc<MessageBoxWebSocket>` so callers clone the `Arc` and
    /// release the mutex before awaiting network I/O.
    ws_state: Arc<Mutex<Option<Arc<crate::websocket::MessageBoxWebSocket>>>>,
    /// Held by [`reconnect_ws`] and [`disconnect_web_socket`] so connect/reconnect
    /// and disconnect serialize cleanly without leaving zombie sockets.
    ws_dial_lock: Arc<Mutex<()>>,
    /// True while WebSocket connections/reconnects are permitted; flipped false
    /// on `disconnect_web_socket` and `Drop`.
    reconnect_active: Arc<AtomicBool>,
    /// Monotonic session epoch bumped on `disconnect_web_socket` and `Drop` so
    /// stale dials, reconnects, and `joinFailed` events from a prior session
    /// cannot mutate rooms or emit `Live` after `Closed`.
    ws_session_epoch: Arc<AtomicU64>,
    /// Dynamic WebSocket target host updated on fresh connections so the
    /// reconnect supervisor dials the latest configured host instead of a
    /// stale captured URL.
    ws_target_host: Arc<std::sync::Mutex<String>>,
    /// Event-driven wakeup for the proactive reconnect supervisor (replaces 1 Hz polling).
    reconnect_notify: Arc<Notify>,
    /// Event-driven wakeup for HTTP poll backstop tasks so catch-up listing runs
    /// immediately after a WebSocket reconnect instead of waiting up to `POLL_TICK`.
    poll_notify: Arc<Notify>,
    /// Handle for the background reconnect supervisor task, aborted on
    /// `disconnect_web_socket` and `Drop`.
    reconnect_supervisor: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
    /// Counts successful WebSocket connects and reconnects (rooms rejoined).
    /// Each poll backstop lists once when it changes.
    ws_connections: Arc<AtomicU64>,
    /// The longest the poll backstop waits between lists while the WebSocket
    /// is connected.
    poll_interval: Duration,
    /// Per-listener message-ID deduplication window (default 2,048).
    listener_dedup_capacity: usize,
    /// Tracks which message box rooms have been joined via join_room.
    /// Updated on join_room (insert) and leave_room (remove).
    /// Uses `std::sync::Mutex` (never held across `.await`) so `get_joined_rooms()`
    /// is safe to call from both sync and async Tokio contexts without panicking.
    joined_rooms: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    /// Monotonic subscription ID allocator for per-listener unsubscribe handles.
    next_subscription_id: AtomicU64,
    /// Registry of active subscriptions: `room_id -> [(sub_id, callback)]`. Survives reconnects.
    /// Entries are added by `listen_for_live_messages*` and removed by
    /// `SubscriptionHandle::drop`, `leave_room`, `joinFailed`, `disconnect_web_socket`, or `Drop`.
    /// On WS reconnect, `reconnect_ws` replays `joinRoom` + re-subscribes each entry.
    subscriptions: Arc<std::sync::Mutex<SubscriptionRegistry>>,
    /// Spawned HTTP poll backstop task handles deduplicated per `(host, room_id)`,
    /// aborted on `leave_room`, `SubscriptionHandle::drop`, `joinFailed`,
    /// `disconnect_web_socket`, and `Drop`.
    poll_tasks: Arc<std::sync::Mutex<PollTaskMap>>,
    /// Background tasks spawned by `listen_for_live_payment_requests*` keyed by `(host, room_id)`,
    /// aborted on `leave_room`, `SubscriptionHandle::drop`, `joinFailed`,
    /// `disconnect_web_socket`, and `Drop`.
    live_request_tasks: Arc<std::sync::Mutex<LiveRequestTaskMap>>,
    /// Bounded, deduplicated worker for re-acknowledging duplicate acknowledged IDs.
    reack: Arc<ReackQueue>,
    /// The ids `acknowledge_message` is acknowledging now, and the last
    /// [`ACKED_IDS`] it has acknowledged. A subscription drops a copy of the
    /// first and acknowledges a copy of the second instead of delivering it.
    pub(crate) acked_ids: Arc<std::sync::Mutex<AckLedger>>,
    /// Per-message active payment mutation guard set (`accept_payment`, `reject_payment`,
    /// `acknowledge_notification`, `fulfill_payment_request`, `decline_payment_request`)
    /// preventing concurrent double-accept / double-refund races on the same message ID.
    pub(crate) active_payment_mutations: Arc<std::sync::Mutex<HashSet<String>>>,
    /// In-process idempotency ledger of payment request message IDs whose
    /// on-chain payment (`send_payment`) already succeeded, so retries after a
    /// response or ack failure never double-pay.
    pub(crate) paid_payment_requests: Arc<std::sync::Mutex<BoundedIdSet>>,
    /// In-process idempotency ledger of payment request message IDs whose
    /// `payment_request_responses` notification already succeeded, so retries
    /// after an ack failure only retry `acknowledge_message`.
    pub(crate) paid_payment_request_responses: Arc<std::sync::Mutex<BoundedIdSet>>,
    /// In-process idempotency ledger of incoming payment message IDs whose
    /// refund (`send_payment`) already succeeded in `reject_payment_with`, so
    /// retries after an ack failure never double-refund.
    pub(crate) refunded_payments: Arc<std::sync::Mutex<BoundedIdSet>>,
    /// Bounded in-process cache of already-minted PeerPay `PaymentToken`s whose
    /// relay delivery (`send_message`) failed, keyed by operation-scoped
    /// idempotency key (e.g. `fulfill:<msg_id>`, `refund:<msg_id>`). Retrying
    /// re-delivers the cached token without minting a second on-chain transaction.
    pub(crate) pending_payment_tokens: Arc<std::sync::Mutex<BoundedPendingTokens>>,
}

impl<W: WalletInterface + Clone + 'static> Drop for MessageBoxClient<W> {
    fn drop(&mut self) {
        self.ws_session_epoch.fetch_add(1, Ordering::AcqRel);
        self.reconnect_active.store(false, Ordering::Release);
        self.reconnect_notify.notify_waiters();
        self.poll_notify.notify_waiters();
        if let Some(handle) = lock_ids(&self.reconnect_supervisor).take() {
            handle.abort();
        }
        self.reack.stop();
        {
            let mut tasks = lock_ids(&self.poll_tasks);
            for (_, handle) in tasks.drain() {
                handle.abort();
            }
            tasks.shrink_to(0);
        }
        {
            let mut req_tasks = lock_ids(&self.live_request_tasks);
            for (_, handles) in req_tasks.drain() {
                for handle in handles {
                    handle.abort();
                }
            }
            req_tasks.shrink_to(0);
        }
        *lock_ids(&self.on_live_status) = None;
        *lock_ids(&self.certificate_provider) = None;
        {
            let mut rooms = lock_ids(&self.joined_rooms);
            rooms.clear();
            rooms.shrink_to(0);
        }
        {
            let mut subs = lock_ids(&self.subscriptions);
            subs.clear();
            subs.shrink_to(0);
        }
        match self.ws_state.try_lock() {
            Ok(mut guard) => {
                if let Some(ws) = guard.take() {
                    ws.teardown_nonblocking();
                }
            }
            Err(_) => {
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    let ws_state = self.ws_state.clone();
                    runtime.spawn(async move {
                        if let Some(ws) = ws_state.lock().await.take() {
                            ws.teardown_nonblocking();
                        }
                    });
                }
            }
        }
    }
}

/// How many acknowledged ids a client remembers.
const ACKED_IDS: usize = 10_000;
/// Default per-listener deduplication window for live subscriptions.
const DEFAULT_LISTENER_DEDUP_IDS: usize = 2_048;
/// In-process idempotency window for completed payment fulfillments and refunds.
const PAYMENT_IDEMPOTENCY_IDS: usize = 4_096;
/// Bounded in-process cache size for minted-but-undelivered payment tokens.
const PENDING_PAYMENT_TOKENS_CAPACITY: usize = 256;

impl<W: WalletInterface + Clone + 'static + Send + Sync> MessageBoxClient<W> {
    /// Construct a new `MessageBoxClient`, validating and normalizing `host`.
    ///
    /// Prefer this fallible constructor when `host` comes from configuration or
    /// untrusted input so invalid schemes, embedded credentials, or query/fragment
    /// URLs fail immediately.
    pub fn try_new(
        host: String,
        wallet: W,
        originator: Option<String>,
        network: Network,
    ) -> Result<Self, MessageBoxError> {
        let normalized_host = crate::host::normalize_message_box_host(&host)?;
        Ok(Self::from_normalized_host(
            normalized_host,
            wallet,
            originator,
            network,
        ))
    }

    /// Construct a new `MessageBoxClient`.
    ///
    /// * `host` — Base URL of the MessageBox server. Valid URLs are canonicalized
    ///   (scheme/host normalized, trailing slash stripped); otherwise trailing
    ///   whitespace is trimmed. Use [`Self::try_new`] to reject malformed URLs at
    ///   construction time.
    /// * `wallet` — Any `WalletInterface` implementation.
    /// * `originator` — Optional originator string forwarded to wallet ops.
    /// * `network` — Network preset for overlay tools (use `Network::Local` for localhost).
    #[must_use]
    pub fn new(host: String, wallet: W, originator: Option<String>, network: Network) -> Self {
        let normalized_host = crate::host::normalize_message_box_host(&host)
            .unwrap_or_else(|_| host.trim().to_string());
        Self::from_normalized_host(normalized_host, wallet, originator, network)
    }

    fn from_normalized_host(
        host: String,
        wallet: W,
        originator: Option<String>,
        network: Network,
    ) -> Self {
        let (explicit_pins, tofu_pins) = RelayHttp::new_pin_stores();
        let primary_origin = crate::transport::url_origin(&host);
        let origin_fetch = Arc::new(OriginPinnedFetch::new(
            wallet.clone(),
            Some(primary_origin),
            explicit_pins.clone(),
            tofu_pins.clone(),
        ));
        let http = RelayHttp::with_shared_pins(origin_fetch, None, explicit_pins, tofu_pins);
        let acked_ids = Arc::new(std::sync::Mutex::new(AckLedger::new(ACKED_IDS)));
        let reack = ReackQueue::new(http.clone(), acked_ids.clone());
        let ws_target_host = Arc::new(std::sync::Mutex::new(host.clone()));
        MessageBoxClient {
            host,
            http,
            wallet,
            originator,
            identity_key: OnceCell::new(),
            expected_relay_key: None,
            certificate_provider: Arc::new(std::sync::Mutex::new(None)),
            socket_options: None,
            on_live_status: Arc::new(std::sync::Mutex::new(None)),
            init_once: OnceCell::new(),
            network,
            lookup_resolver: OnceLock::new(),
            topic_broadcaster: OnceCell::new(),
            host_cache: HostResolutionCache::new(),
            ws_state: Arc::new(Mutex::new(None)),
            ws_dial_lock: Arc::default(),
            reconnect_active: Arc::new(AtomicBool::new(true)),
            ws_session_epoch: Arc::new(AtomicU64::new(0)),
            ws_target_host,
            reconnect_notify: Arc::new(Notify::new()),
            poll_notify: Arc::new(Notify::new()),
            reconnect_supervisor: Arc::new(std::sync::Mutex::new(None)),
            ws_connections: Arc::new(AtomicU64::new(0)),
            poll_interval: DEFAULT_POLL_INTERVAL,
            listener_dedup_capacity: DEFAULT_LISTENER_DEDUP_IDS,
            joined_rooms: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            next_subscription_id: AtomicU64::new(1),
            subscriptions: Arc::new(std::sync::Mutex::new(HashMap::new())),
            poll_tasks: Arc::new(std::sync::Mutex::new(HashMap::new())),
            live_request_tasks: Arc::new(std::sync::Mutex::new(HashMap::new())),
            reack,
            acked_ids,
            active_payment_mutations: Arc::new(std::sync::Mutex::new(HashSet::new())),
            paid_payment_requests: Arc::new(std::sync::Mutex::new(BoundedIdSet::new(
                PAYMENT_IDEMPOTENCY_IDS,
            ))),
            paid_payment_request_responses: Arc::new(std::sync::Mutex::new(BoundedIdSet::new(
                PAYMENT_IDEMPOTENCY_IDS,
            ))),
            refunded_payments: Arc::new(std::sync::Mutex::new(BoundedIdSet::new(
                PAYMENT_IDEMPOTENCY_IDS,
            ))),
            pending_payment_tokens: Arc::new(std::sync::Mutex::new(BoundedPendingTokens::new(
                PENDING_PAYMENT_TOKENS_CAPACITY,
            ))),
        }
    }

    /// Convenience constructor defaulting to `Network::Mainnet`.
    #[must_use]
    pub fn new_mainnet(host: String, wallet: W, originator: Option<String>) -> Self {
        Self::new(host, wallet, originator, Network::Mainnet)
    }

    /// Lazily construct and return the shared overlay `LookupResolver`.
    pub(crate) fn lookup_resolver(&self) -> &LookupResolver {
        self.lookup_resolver
            .get_or_init(|| build_lookup_resolver(&self.network))
    }

    /// Lazily construct and return the shared overlay `TopicBroadcaster`.
    pub(crate) async fn topic_broadcaster(&self) -> Result<&TopicBroadcaster, MessageBoxError> {
        self.topic_broadcaster
            .get_or_try_init(|| async { build_topic_broadcaster(&self.network) })
            .await
    }

    /// Pin the relay's identity key (hex; case and surrounding whitespace are
    /// ignored).
    ///
    /// Once pinned, the client talks only to its own host and trusts only a
    /// server there that proves this key:
    /// - it does not look up a recipient's relay on the overlay, and lists and
    ///   acknowledges on its own host alone. A call that names another host
    ///   (an `override_host`, a `_from_host` / `_to_host` method,
    ///   [`init`](Self::init)'s `target_host`, or `anoint_host`) returns
    ///   [`MessageBoxError::RelayHostRefused`] before any request, payment
    ///   or advertisement; hosts are compared by scheme, host, port and path,
    ///   ignoring case, a default port and a trailing slash;
    /// - the HTTP and WebSocket auth channels run on a wallet that signs a
    ///   message only for a server that proved this key in the BRC-103
    ///   handshake. A request to a server that proved another key is never
    ///   signed, so never sent, and fails with
    ///   [`MessageBoxError::RelayIdentityMismatch`];
    /// - every HTTP response must also come from a server that proved this
    ///   key, or it is refused with that error before its body is used;
    /// - every WebSocket connect and reconnect checks the key the server
    ///   proved, and on a mismatch disconnects and returns that error. A live
    ///   send then fails with it rather than falling back to HTTP;
    /// - during either handshake the client proves certificates (from the
    ///   wallet or the [certificate provider](Self::with_certificate_provider))
    ///   only to a server that proved this key, and never pays a `402`
    ///   answer: that wallet refuses `create_action`, and both key-linkage
    ///   reveals.
    ///
    /// Without a pin, the client enforces explicit per-origin pins and
    /// automatic Trust-On-First-Use (TOFU) pinning per origin across both
    /// HTTP and WebSocket connections.
    #[must_use]
    pub fn with_expected_relay_key(mut self, identity_key: impl AsRef<str>) -> Self {
        let key = crate::transport::normalize_identity_key(identity_key.as_ref());
        let auth_wallet = PinnedWallet::new(self.wallet.clone(), Some(key.clone()));
        self.http = self
            .http
            .clone()
            .with_transport(Arc::new(PinnedFetch::new(auth_wallet)))
            .with_pin(key.clone(), self.host.clone());
        self.reack = ReackQueue::new(self.http.clone(), self.acked_ids.clone());
        self.expected_relay_key = Some(key);
        self
    }

    /// Pin the expected BRC-103 server identity key for a specific host origin,
    /// without restricting the client to a single relay host.
    ///
    /// Mirrors TypeScript `MessageBoxClientOptions.serverIdentityKeysByHost`.
    /// Route-prefixed URLs on the same origin share the pin, enforced pre-signature
    /// on both HTTP (`OriginPinnedFetch`) and WebSocket (`PinnedWallet`) channels.
    #[must_use]
    pub fn with_server_identity_key_for_host(
        mut self,
        host: &str,
        identity_key: impl AsRef<str>,
    ) -> Self {
        self.http = self
            .http
            .clone()
            .with_server_identity_key_for_host(host, identity_key.as_ref().to_string());
        self
    }

    /// Configure validated [`SocketOptions`] forwarded to the underlying
    /// `AuthSocketClient` on every WebSocket connect and reconnect.
    #[must_use]
    pub fn with_socket_options(mut self, options: SocketOptions) -> Self {
        self.socket_options = Some(options);
        self
    }

    /// Register a callback invoked whenever the live WebSocket connection state
    /// changes (`Connecting`, `Live`, `Reconnecting`, `Closed`).
    ///
    /// Preserved across [`disconnect_web_socket`](Self::disconnect_web_socket)
    /// and subsequent reconnects. Avoid capturing a strong
    /// `Arc<MessageBoxClient>` inside the callback (use `Weak<MessageBoxClient>`
    /// instead), or call [`clear_callbacks`](Self::clear_callbacks) before
    /// dropping.
    #[must_use]
    pub fn with_on_live_status(self, callback: LiveStatusCallback) -> Self {
        *lock_ids(&self.on_live_status) = Some(callback);
        self
    }

    /// Clear registered `on_live_status` and `certificate_provider` callbacks
    /// immediately, breaking any `Arc<MessageBoxClient>` reference cycles held
    /// by user closures.
    pub fn clear_callbacks(&self) {
        *lock_ids(&self.on_live_status) = None;
        *lock_ids(&self.certificate_provider) = None;
    }

    /// The host a call goes to: `explicit`, else this client's own host.
    ///
    /// A pinned client uses its own host, and refuses an explicit host that
    /// is not that host with [`MessageBoxError::RelayHostRefused`] (see
    /// [`with_expected_relay_key`](Self::with_expected_relay_key)).
    pub(crate) fn relay_host<'a>(
        &'a self,
        explicit: Option<&'a str>,
    ) -> Result<&'a str, MessageBoxError> {
        match explicit {
            Some(host) if self.expected_relay_key.is_some() => {
                if crate::transport::same_host(host, &self.host) {
                    Ok(self.host())
                } else {
                    Err(MessageBoxError::relay_host_refused(
                        self.host.clone(),
                        host.to_string(),
                    ))
                }
            }
            Some(host) => Ok(host),
            None => Ok(self.host()),
        }
    }

    /// The relay identity pin, if one is set (normalised lowercase hex).
    pub fn expected_relay_key(&self) -> Option<&str> {
        self.expected_relay_key.as_deref()
    }

    /// Answer the relay's certificate request on every WebSocket connect and
    /// reconnect with `provider` (see [`CertificateProvider`]).
    ///
    /// Preserved across [`disconnect_web_socket`](Self::disconnect_web_socket)
    /// and subsequent reconnects. A relay with its identity gate armed asks for
    /// one Account Details certificate during the handshake. Without a provider
    /// the WebSocket handshake fails on such a relay. HTTP requests have no
    /// provider hook: `AuthFetch` answers the same request from the wallet's
    /// `list_certificates`, so the wallet must implement it (see the README).
    #[must_use]
    pub fn with_certificate_provider(self, provider: CertificateProvider) -> Self {
        *lock_ids(&self.certificate_provider) = Some(provider);
        self
    }

    /// Set the longest one send or list waits, in all, on the relay's rate
    /// limit (default 60 s).
    ///
    /// The relay charges HTTP sends, WebSocket sends and lists to one budget
    /// per identity and refuses past it with a wait (`retry_after`). The
    /// client then holds every send and list to that relay for the wait, and
    /// resends a refused send or list, same bytes and id, once it passes.
    /// When the wait would run past this limit the call returns
    /// [`MessageBoxError::RateLimited`] instead. `Duration::ZERO` never waits.
    ///
    /// A live send ([`send_live_message`](Self::send_live_message)) counts as
    /// one call: its wait before the emit and its HTTP fallback share the
    /// limit. Its 10 s ack wait and network time are on top.
    #[must_use]
    pub fn with_rate_limit_wait(mut self, wait: Duration) -> Self {
        self.http = self.http.clone().with_rate_limit_wait(wait);
        self.reack = ReackQueue::new(self.http.clone(), self.acked_ids.clone());
        self
    }

    /// Set the longest the poll backstop of
    /// [`listen_for_live_messages`](Self::listen_for_live_messages) waits
    /// between lists while the WebSocket is connected (default 15 s, at least
    /// 1 s: a shorter interval is raised to 1 s, as every list spends the
    /// relay rate budget).
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(POLL_INTERVAL_MIN);
        self
    }

    /// Set the per-listener FIFO message-ID deduplication window (default 2,048,
    /// minimum 1). High-throughput mailboxes can increase this window to avoid
    /// duplicate delivery if an unacknowledged message ID is re-seen after more
    /// than 2,048 intervening messages.
    #[must_use]
    pub fn with_listener_dedup_capacity(mut self, capacity: usize) -> Self {
        self.listener_dedup_capacity = capacity.max(1);
        self
    }

    /// Track a background task spawned by a live payment-request listener under
    /// `(host, room_id)` so `leave_room`, `SubscriptionHandle::drop`, `joinFailed`,
    /// `disconnect_web_socket()`, and `Drop` abort it cleanly.
    pub(crate) fn register_live_request_task(
        &self,
        host: String,
        room_id: String,
        handle: tokio::task::JoinHandle<()>,
    ) {
        let mut tasks = lock_ids(&self.live_request_tasks);
        let list = tasks.entry((host, room_id)).or_default();
        list.retain(|h| !h.is_finished());
        list.push(handle);
    }

    /// Build a [`WsDial`] bound to `self.ws_target_host` and `session_epoch`.
    ///
    /// Does NOT mutate `self.ws_target_host` — target-host selection and
    /// mismatch enforcement happen atomically in `ensure_ws_connected` under
    /// `ws_dial_lock`.
    fn ws_dial(
        &self,
        identity_key: String,
        session_epoch: u64,
    ) -> Result<WsDial<W>, MessageBoxError> {
        if let Some(ref opts) = self.socket_options {
            opts.validate()?;
        }
        let joined_rooms = self.joined_rooms.clone();
        let subscriptions = self.subscriptions.clone();
        let poll_tasks = self.poll_tasks.clone();
        let live_request_tasks = self.live_request_tasks.clone();
        let on_live_status = self.on_live_status.clone();
        let reconnect_notify = self.reconnect_notify.clone();
        let reconnect_active = self.reconnect_active.clone();
        let ws_session_epoch = self.ws_session_epoch.clone();
        let on_join_failed: JoinFailedCallback = Arc::new(move |room_id, reason| {
            if !reconnect_active.load(Ordering::Acquire)
                || ws_session_epoch.load(Ordering::Acquire) != session_epoch
            {
                return;
            }
            let rooms_empty = {
                let mut rooms = lock_ids(&joined_rooms);
                rooms.remove(&room_id);
                shrink_set_if_oversized(&mut rooms);
                rooms.is_empty()
            };
            let subs_empty = {
                let mut subs = lock_ids(&subscriptions);
                subs.remove(&room_id);
                shrink_map_if_oversized(&mut subs);
                subs.is_empty()
            };
            abort_room_tasks(&poll_tasks, &live_request_tasks, &room_id);
            if subs_empty && rooms_empty {
                reconnect_notify.notify_one();
            }
            emit_live_status_if_active(
                &on_live_status,
                LiveConnectionState::Live,
                &joined_rooms,
                &reconnect_active,
                &ws_session_epoch,
                session_epoch,
                reason,
            );
        });
        Ok(WsDial {
            target_host: self.ws_target_host.clone(),
            identity_key,
            expected_relay_key: self.expected_relay_key.clone(),
            http: self.http.clone(),
            certificate_provider: self.certificate_provider.clone(),
            socket_options: self.socket_options.clone(),
            on_join_failed: Some(on_join_failed),
            on_disconnect: self.reconnect_notify.clone(),
            wallet: self.wallet.clone(),
            originator: self.originator.clone(),
        })
    }

    // -----------------------------------------------------------------------
    // Public getters (needed by http_ops)
    // -----------------------------------------------------------------------

    /// Where `message_id` stands with this client's `acknowledge_message`
    /// calls. A consumer that lists the box itself uses it to treat copies
    /// the way a live listener does: deliver an `Unacked` one, drop an
    /// `InFlight` one, and acknowledge an `Acked` one again.
    pub fn acknowledgement(&self, message_id: &str) -> AckState {
        lock_ids(&self.acked_ids).state(message_id)
    }

    /// Return the trimmed host URL.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Return a reference to the underlying wallet.
    pub fn wallet(&self) -> &W {
        &self.wallet
    }

    /// Return the originator string, if any.
    pub fn originator(&self) -> Option<&str> {
        self.originator.as_deref()
    }

    /// Return the network preset used for overlay operations.
    pub fn network(&self) -> &Network {
        &self.network
    }

    // -----------------------------------------------------------------------
    // Identity key
    // -----------------------------------------------------------------------

    /// Return the wallet's identity public key as a DER hex string.
    ///
    /// The result is cached in a `OnceCell` — subsequent calls return the
    /// cached value without calling the wallet again.
    pub async fn get_identity_key(&self) -> Result<String, MessageBoxError> {
        if let Some(k) = self.identity_key.get() {
            return Ok(k.clone());
        }

        let result = self
            .wallet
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
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| MessageBoxError::Wallet(e.to_string()))?;

        let key = result.public_key.to_der_hex();
        // Ignore the error — if another caller set the cell first, we just use
        // the stored value.
        let _ = self.identity_key.set(key.clone());
        Ok(key)
    }

    // -----------------------------------------------------------------------
    // Initialization guard
    // -----------------------------------------------------------------------

    /// Ensure the client is initialized before performing any HTTP operation
    /// against `override_host` (or the client's own host), and return the
    /// host that operation goes to.
    ///
    /// A pinned client refuses another host here, through
    /// [`relay_host`](Self::relay_host), before the init: so a refused call
    /// performs no wallet or network work.
    ///
    /// Note: this intentionally does NOT automatically call `anoint_host` —
    /// host advertisement is an explicit opt-in via [`Self::anoint_host`]
    /// (matching `@bsv/message-box-client` v2.x, avoiding surprise on-chain
    /// UTXO creation and BSV spends during read/send operations).
    pub(crate) async fn assert_initialized<'a>(
        &'a self,
        override_host: Option<&'a str>,
    ) -> Result<&'a str, MessageBoxError> {
        let host = self.relay_host(override_host)?;
        self.init_once
            .get_or_try_init(|| async {
                let _identity_key = self.get_identity_key().await?;
                Ok::<(), MessageBoxError>(())
            })
            .await?;
        Ok(host)
    }

    /// Initialize the client — validates host policy and caches the wallet's
    /// identity key without automatically anointing a host on-chain.
    ///
    /// Call [`Self::anoint_host`] explicitly if you want to publish a host
    /// advertisement UTXO to the overlay network.
    pub async fn init(&self, target_host: Option<&str>) -> Result<(), MessageBoxError> {
        self.assert_initialized(target_host).await?;
        Ok(())
    }

    /// Ensure the WebSocket connection is established.
    ///
    /// User-facing wrapper for `ensure_ws_connected`. Mirrors the TS
    /// `initializeConnection` method. When `override_host` is Some, the WS
    /// connection uses that host instead of `self.host()`.
    pub async fn initialize_connection(
        &self,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        self.ensure_ws_connected(override_host).await
    }

    /// Returns a clone of the set of currently joined message box room names.
    ///
    /// Each entry is a raw room ID of the form `{identityKey}-{messageBox}`.
    /// Mirrors the TS `joinedRooms` Map accessor. Safe to call from both
    /// synchronous code and inside an async Tokio runtime (never panics).
    pub fn get_joined_rooms(&self) -> std::collections::HashSet<String> {
        lock_ids(&self.joined_rooms).clone()
    }

    /// Returns `Some(true)` if a WebSocket connection is active, `None` otherwise.
    ///
    /// Sync test utility mirroring the TS `testSocket` accessor. Only callable from
    /// sync test contexts (e.g., unit tests) where `blocking_lock` is safe.
    #[cfg(test)]
    pub fn test_socket(&self) -> Option<bool> {
        let guard = self.ws_state.blocking_lock();
        guard.as_ref().map(|ws| ws.is_connected())
    }

    /// Returns the current WebSocket connection state.
    ///
    /// `None` = no WebSocket connected yet. `Some(true)` = connected and authenticated.
    /// `Some(false)` = connected but BRC-103 handshake not yet complete.
    ///
    /// Async version of `test_socket` — safe to call from integration tests and any
    /// async context. Mirrors the TS `testSocket` accessor.
    pub async fn is_ws_connected(&self) -> Option<bool> {
        let guard = self.ws_state.lock().await;
        guard.as_ref().map(|ws| ws.is_connected())
    }

    /// Join a Socket.IO room for a message box and track it in `joined_rooms`.
    ///
    /// Constructs the room ID as `{identityKey}-{messageBox}` (matching TS joinRoom).
    /// Ensures the WebSocket is connected before joining.
    /// No-op if the room is already joined (idempotent like TS joinRoom).
    pub async fn join_room(&self, message_box: &str) -> Result<(), MessageBoxError> {
        let identity_key = self.get_identity_key().await?;
        let room_id = format!("{identity_key}-{message_box}");

        self.ensure_ws_connected(None).await?;
        let session_epoch = self.ws_session_epoch.load(Ordering::Acquire);

        let ws = self
            .ws_state
            .lock()
            .await
            .clone()
            .ok_or_else(|| MessageBoxError::WebSocket("not connected".to_string()))?;
        ws.join_room(&room_id).await?;

        {
            let ws_guard = self.ws_state.lock().await;
            if !self.reconnect_active.load(Ordering::Acquire)
                || self.ws_session_epoch.load(Ordering::Acquire) != session_epoch
            {
                return Err(MessageBoxError::WebSocket("disconnected".to_string()));
            }
            if !ws_guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &ws))
                || !ws.is_room_joined(&room_id)
            {
                return Err(MessageBoxError::WebSocket(format!(
                    "joinRoom rejected or superseded for {room_id}"
                )));
            }
            lock_ids(&self.joined_rooms).insert(room_id);
        }

        self.spawn_reconnect_supervisor().await?;
        emit_live_status_if_active(
            &self.on_live_status,
            LiveConnectionState::Live,
            &self.joined_rooms,
            &self.reconnect_active,
            &self.ws_session_epoch,
            session_epoch,
            None,
        );
        Ok(())
    }

    /// POST JSON bytes to `url` using BRC-31 authenticated transport. A
    /// non-2xx status is an error.
    ///
    /// The transport takes `&self` and is concurrency-safe, so this call holds
    /// no client-side lock — multiple `post_json` calls on the same client run
    /// in parallel.
    pub(crate) async fn post_json(
        &self,
        url: &str,
        body_bytes: Vec<u8>,
    ) -> Result<RelayResponse, MessageBoxError> {
        self.http.fetch_ok(url, "POST", Some(body_bytes)).await
    }

    /// When a send or list starting now stops waiting on the rate limit.
    pub(crate) fn rate_limit_deadline(&self) -> tokio::time::Instant {
        self.http.rate_limit_deadline()
    }

    /// POST a send or list to `url` on `host`, waiting out the relay's rate
    /// limit and resending the same bytes after a refusal, until `deadline`
    /// ([`RelayHttp::fetch_budgeted`]).
    pub(crate) async fn post_budgeted(
        &self,
        host: &str,
        url: &str,
        body_bytes: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> Result<RelayResponse, MessageBoxError> {
        self.http
            .fetch_budgeted(host, url, body_bytes, deadline)
            .await
    }

    /// Replace the HTTP transport (unit tests drive a scripted relay). Call it
    /// last: [`with_expected_relay_key`](Self::with_expected_relay_key)
    /// installs its own transport.
    #[cfg(test)]
    pub(crate) fn with_transport(
        mut self,
        transport: Arc<dyn crate::transport::HttpTransport>,
    ) -> Self {
        self.http = self.http.clone().with_transport(transport);
        self.reack = ReackQueue::new(self.http.clone(), self.acked_ids.clone());
        self
    }

    /// Install a custom overlay [`LookupResolver`] (unit tests inject a
    /// [`LookupFacilitator`](bsv::services::overlay_tools::LookupFacilitator)
    /// to count lookups deterministically without loopback HTTP/TLS).
    #[cfg(test)]
    pub(crate) fn with_lookup_resolver(self, resolver: LookupResolver) -> Self {
        let _ = self.lookup_resolver.set(resolver);
        self
    }

    // -----------------------------------------------------------------------
    // WebSocket live messaging
    // -----------------------------------------------------------------------

    /// Ensure a WebSocket connection is established and authenticated against
    /// `override_host` (or `self.host()` when `None`).
    ///
    /// Refuses to silently reuse a WebSocket connected to a DIFFERENT host or
    /// hijack `ws_target_host` while active rooms/subscriptions exist on another
    /// host. Serializes session activation and target-host updates with
    /// [`disconnect_web_socket`](Self::disconnect_web_socket) under
    /// `ws_dial_lock` -> `ws_state` so concurrent connect/disconnect races
    /// never leave zombie sockets or misordered `LiveStatus` events.
    async fn ensure_ws_connected(
        &self,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        // A pinned client opens and uses a socket only at its own host.
        let target_host = self.relay_host(override_host)?.to_string();
        // Validate any configured socket options up front even on fast paths.
        if let Some(ref opts) = self.socket_options {
            opts.validate()?;
        }
        // Fetch identity key before acquiring `ws_dial_lock`.
        let identity_key = self.get_identity_key().await?;

        // Fast path: session is already active and connected to `target_host`.
        {
            let ws_guard = self.ws_state.lock().await;
            if self.reconnect_active.load(Ordering::Acquire) {
                if let Some(ws) = ws_guard.as_ref().filter(|ws| ws.is_connected()) {
                    if !crate::transport::same_host(ws.url(), &target_host) {
                        return Err(MessageBoxError::WebSocket(format!(
                            "WebSocket already connected to {} (cannot reuse for {}); disconnect first or route via HTTP",
                            ws.url(),
                            target_host
                        )));
                    }
                    let has_rooms = !lock_ids(&self.subscriptions).is_empty()
                        || !lock_ids(&self.joined_rooms).is_empty();
                    drop(ws_guard);
                    if has_rooms {
                        self.spawn_reconnect_supervisor().await?;
                    }
                    return Ok(());
                }
            }
        }

        // Slow path: serialize with concurrent dials and `disconnect_web_socket()`.
        let dialing = self.ws_dial_lock.lock().await;

        let session_epoch = {
            let ws_guard = self.ws_state.lock().await;
            if self.reconnect_active.load(Ordering::Acquire) {
                if let Some(ws) = ws_guard.as_ref().filter(|ws| ws.is_connected()) {
                    if !crate::transport::same_host(ws.url(), &target_host) {
                        return Err(MessageBoxError::WebSocket(format!(
                            "WebSocket already connected to {} (cannot reuse for {}); disconnect first or route via HTTP",
                            ws.url(),
                            target_host
                        )));
                    }
                    let has_rooms = !lock_ids(&self.subscriptions).is_empty()
                        || !lock_ids(&self.joined_rooms).is_empty();
                    drop(ws_guard);
                    drop(dialing);
                    if has_rooms {
                        self.spawn_reconnect_supervisor().await?;
                    }
                    return Ok(());
                }
            }

            // Never hijack `ws_target_host` while active rooms/subscriptions
            // are bound to another host (e.g. during a transient drop before
            // the reconnect supervisor finishes).
            let has_active_rooms = !lock_ids(&self.subscriptions).is_empty()
                || !lock_ids(&self.joined_rooms).is_empty();
            if has_active_rooms {
                let current_target = lock_ids(&self.ws_target_host).clone();
                if !crate::transport::same_host(&current_target, &target_host) {
                    return Err(MessageBoxError::WebSocket(format!(
                        "WebSocket session has active rooms on {current_target} (cannot switch target to {target_host}); leave rooms or disconnect first"
                    )));
                }
            }

            *lock_ids(&self.ws_target_host) = target_host;
            if !self.reconnect_active.load(Ordering::Acquire) {
                let next = self.ws_session_epoch.fetch_add(1, Ordering::AcqRel) + 1;
                self.reack.resume();
                self.reconnect_active.store(true, Ordering::Release);
                next
            } else {
                self.reack.resume();
                self.ws_session_epoch.load(Ordering::Acquire)
            }
        };

        let dial = self.ws_dial(identity_key, session_epoch)?;
        reconnect_ws_locked(
            &self.ws_state,
            &self.subscriptions,
            &self.joined_rooms,
            &self.on_live_status,
            &self.ws_connections,
            &self.poll_notify,
            &dialing,
            &self.reconnect_active,
            &self.ws_session_epoch,
            session_epoch,
            &dial,
            false,
        )
        .await?;
        drop(dialing);

        // Only spawn the proactive reconnect supervisor when active
        // subscriptions or joined rooms exist; send-only/HTTP clients keep zero
        // idle tasks.
        if !lock_ids(&self.subscriptions).is_empty() || !lock_ids(&self.joined_rooms).is_empty() {
            self.spawn_reconnect_supervisor().await?;
        }
        Ok(())
    }

    /// Spawn the event-driven background reconnect supervisor if one is not
    /// already active and at least one subscription or joined room is tracked.
    ///
    /// Instead of polling on a 1 Hz timer, the supervisor parks on
    /// `reconnect_notify` while connected and wakes immediately when the socket
    /// dispatcher exits, a WS operation errors, a poll task observes
    /// `!is_connected()`, or rooms/subscriptions empty out (in which case the
    /// supervisor exits cleanly so idle clients hold zero background tasks).
    async fn spawn_reconnect_supervisor(&self) -> Result<(), MessageBoxError> {
        if lock_ids(&self.subscriptions).is_empty() && lock_ids(&self.joined_rooms).is_empty() {
            return Ok(());
        }
        if lock_ids(&self.reconnect_supervisor)
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
        {
            return Ok(());
        }
        let identity_key = self.get_identity_key().await?;
        let session_epoch = self.ws_session_epoch.load(Ordering::Acquire);
        let dial = self.ws_dial(identity_key, session_epoch)?;

        let mut slot = lock_ids(&self.reconnect_supervisor);
        if lock_ids(&self.subscriptions).is_empty() && lock_ids(&self.joined_rooms).is_empty() {
            return Ok(());
        }
        if slot.as_ref().is_some_and(|handle| !handle.is_finished()) {
            return Ok(());
        }

        let ws_state = self.ws_state.clone();
        let subscriptions = self.subscriptions.clone();
        let joined_rooms = self.joined_rooms.clone();
        let on_live_status = self.on_live_status.clone();
        let ws_connections = self.ws_connections.clone();
        let poll_notify = self.poll_notify.clone();
        let ws_dial_lock = self.ws_dial_lock.clone();
        let reconnect_active = self.reconnect_active.clone();
        let ws_session_epoch = self.ws_session_epoch.clone();
        let reconnect_notify = self.reconnect_notify.clone();

        let handle = tokio::spawn(async move {
            let has_active_rooms = |subs: &Arc<std::sync::Mutex<SubscriptionRegistry>>,
                                    rooms: &Arc<std::sync::Mutex<HashSet<String>>>|
             -> bool {
                !lock_ids(subs).is_empty() || !lock_ids(rooms).is_empty()
            };
            loop {
                // Arm the notification BEFORE inspecting state so no disconnect
                // or unsubscribe event between the check and `.await` is lost.
                let notified = reconnect_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                if !reconnect_active.load(Ordering::Acquire)
                    || ws_session_epoch.load(Ordering::Acquire) != session_epoch
                {
                    break;
                }
                if !has_active_rooms(&subscriptions, &joined_rooms) {
                    // All subscriptions and rooms are gone — exit cleanly
                    // instead of parking a supervisor task indefinitely.
                    break;
                }

                let needs_reconnect = {
                    let guard = ws_state.lock().await;
                    match guard.as_ref() {
                        Some(ws) => !ws.is_connected(),
                        None => false,
                    }
                };
                if !needs_reconnect {
                    notified.await;
                    continue;
                }

                // Reconnect with jittered exponential backoff until it succeeds
                // or the listeners go away.
                let mut backoff = RECONNECT_BASE_BACKOFF;
                loop {
                    if !reconnect_active.load(Ordering::Acquire)
                        || ws_session_epoch.load(Ordering::Acquire) != session_epoch
                    {
                        return;
                    }
                    if !has_active_rooms(&subscriptions, &joined_rooms) {
                        return;
                    }
                    match reconnect_ws(
                        &ws_state,
                        &subscriptions,
                        &joined_rooms,
                        &on_live_status,
                        &ws_connections,
                        &poll_notify,
                        &ws_dial_lock,
                        &reconnect_active,
                        &ws_session_epoch,
                        session_epoch,
                        &dial,
                        true,
                    )
                    .await
                    {
                        Ok(()) => {
                            tracing::info!("WS reconnected proactively after half-open death");
                            break;
                        }
                        Err(e) => {
                            if !reconnect_active.load(Ordering::Acquire)
                                || ws_session_epoch.load(Ordering::Acquire) != session_epoch
                                || !has_active_rooms(&subscriptions, &joined_rooms)
                            {
                                return;
                            }
                            tracing::warn!(error = %e, backoff_ms = backoff.as_millis() as u64, "proactive WS reconnect failed; retrying");
                            // Jitter: sleep backoff ± up to 25% to avoid
                            // thundering-herd reconnects across many clients.
                            let jitter = rand::random::<f64>() * 0.5 - 0.25; // [-0.25, +0.25)
                            let millis = backoff.as_millis() as f64 * (1.0 + jitter);
                            let sleep_dur =
                                std::time::Duration::from_millis(millis.max(1.0) as u64);
                            tokio::select! {
                                _ = tokio::time::sleep(sleep_dur) => {}
                                _ = reconnect_notify.notified() => {
                                    if !reconnect_active.load(Ordering::Acquire)
                                        || ws_session_epoch.load(Ordering::Acquire) != session_epoch
                                        || !has_active_rooms(&subscriptions, &joined_rooms)
                                    {
                                        return;
                                    }
                                }
                            }
                            backoff = (backoff * 2).min(RECONNECT_MAX_BACKOFF);
                        }
                    }
                }
            }
        });
        *slot = Some(handle);

        Ok(())
    }

    /// Listen for live messages on a message box via WebSocket.
    ///
    /// Joins the Socket.IO room `{identity_key}-{message_box}` and registers
    /// the provided callback. Messages can arrive via three paths, all funnelled
    /// through one shared dedup wrapper so the callback fires at most once per id:
    ///
    /// 1. **WebSocket push (primary):** the BRC-103 `general_msg_dispatcher` fires
    ///    the callback when the server broadcasts a signed `sendMessage-{roomId}`.
    /// 2. **WebSocket `on_any` (fallback):** the same callback, for servers that
    ///    emit raw (unsigned) room events.
    /// 3. **HTTP poll (backstop):** a background task that lists the box over
    ///    `/listMessages`. Lists cost the same relay rate budget as sends, so it
    ///    lists sparingly: while the WebSocket is connected, once on each
    ///    connect and reconnect (to catch up on what arrived while it was
    ///    down), then at most every 15 s
    ///    ([`with_poll_interval`](Self::with_poll_interval)); with no
    ///    connected WebSocket, after 1 s, doubling to 8 s. It waits out a
    ///    rate-limit refusal, and backs off after a failed list (up to 60 s),
    ///    including a list too large to accept, which it logs as an error;
    ///    live delivery carries on meanwhile. Stops when `leave_room` removes
    ///    the room from `joined_rooms`.
    ///
    /// All paths deliver `PeerMessage` with decrypted body to the same callback.
    /// For per-listener scoped cleanup without tearing down other listeners on
    /// the same room, prefer [`Self::listen_for_live_messages_scoped`] or
    /// [`Self::subscribe_live_messages`].
    ///
    /// Establishes a WebSocket connection if one is not already active.
    /// `override_host` is reserved for future multi-host WS routing.
    pub async fn listen_for_live_messages(
        &self,
        message_box: &str,
        on_message: Arc<dyn Fn(PeerMessage) + Send + Sync>,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        let handle = self
            .listen_for_live_messages_scoped(message_box, on_message, override_host)
            .await?;
        handle.detach();
        Ok(())
    }

    /// Scoped sibling of [`Self::listen_for_live_messages`] returning an RAII
    /// [`SubscriptionHandle`]. Dropping the handle unregisters ONLY this
    /// listener; if it was the last listener on the room, its poll backstop is
    /// aborted and the room is left.
    pub async fn listen_for_live_messages_scoped(
        &self,
        message_box: &str,
        on_message: Arc<dyn Fn(PeerMessage) + Send + Sync>,
        override_host: Option<&str>,
    ) -> Result<SubscriptionHandle, MessageBoxError> {
        // Adapt the legacy `Fn(PeerMessage)` consumer onto the typed core by
        // dropping the authenticated-decrypt flag. Existing consumers (peerpay,
        // payment_requests, adapter) are unaffected — same `PeerMessage` delivery.
        let typed: Arc<dyn Fn(AuthenticatedPeerMessage) + Send + Sync> =
            Arc::new(move |m: AuthenticatedPeerMessage| {
                on_message(PeerMessage {
                    message_id: m.message_id,
                    sender: m.sender,
                    recipient: m.recipient,
                    message_box: m.message_box,
                    body: m.body,
                });
            });
        self.listen_for_live_messages_typed_scoped(message_box, typed, override_host)
            .await
    }

    /// Typed sibling of [`Self::listen_for_live_messages`] that delivers an
    /// [`AuthenticatedPeerMessage`] carrying the authenticated-decrypt provenance
    /// flag. Use this when a consumer must reject bodies that did not AEAD-decrypt
    /// against the claimed sender (the MPC transport's fail-closed boundary).
    ///
    /// Identical delivery semantics to `listen_for_live_messages` (WS primary,
    /// WS `on_any` fallback, HTTP poll backstop; exactly-once dedup; reconnect
    /// replay) — only the delivered type differs.
    pub async fn listen_for_live_messages_typed(
        &self,
        message_box: &str,
        on_message: Arc<dyn Fn(AuthenticatedPeerMessage) + Send + Sync>,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        let handle = self
            .listen_for_live_messages_typed_scoped(message_box, on_message, override_host)
            .await?;
        handle.detach();
        Ok(())
    }

    /// Channel-based live message subscription returning an RAII
    /// [`SubscriptionHandle`] and a bounded `mpsc::Receiver`.
    ///
    /// Prefer this over callback registration whenever the consumer needs to
    /// call back into `Arc<MessageBoxClient>` (e.g. to `acknowledge_message` or
    /// reply): because no user closure is stored inside the client, reference
    /// cycles between the client and consumer are impossible by construction.
    pub async fn subscribe_live_messages(
        &self,
        message_box: &str,
        capacity: usize,
        override_host: Option<&str>,
    ) -> Result<(SubscriptionHandle, mpsc::Receiver<AuthenticatedPeerMessage>), MessageBoxError>
    {
        let cap = capacity.max(1);
        let (tx, rx) = mpsc::channel::<AuthenticatedPeerMessage>(cap);
        let box_name = message_box.to_string();
        let on_message: SubscriptionCallback = Arc::new(move |msg: AuthenticatedPeerMessage| {
            if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(msg) {
                tracing::warn!(
                    message_box = %box_name,
                    capacity = cap,
                    "live subscription channel full; dropping message"
                );
            }
        });
        let handle = self
            .listen_for_live_messages_typed_scoped(message_box, on_message, override_host)
            .await?;
        Ok((handle, rx))
    }

    /// Scoped sibling of [`Self::listen_for_live_messages_typed`] returning an
    /// RAII [`SubscriptionHandle`] that removes ONLY this listener on drop.
    pub async fn listen_for_live_messages_typed_scoped(
        &self,
        message_box: &str,
        on_message: Arc<dyn Fn(AuthenticatedPeerMessage) + Send + Sync>,
        override_host: Option<&str>,
    ) -> Result<SubscriptionHandle, MessageBoxError> {
        struct PendingSubRollback {
            subscriptions: Arc<std::sync::Mutex<SubscriptionRegistry>>,
            ws: Option<Arc<crate::websocket::MessageBoxWebSocket>>,
            room_id: String,
            event_key: String,
            sub_id: u64,
            armed: bool,
        }
        impl Drop for PendingSubRollback {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                {
                    let mut subs = lock_ids(&self.subscriptions);
                    if let Some(list) = subs.get_mut(&self.room_id) {
                        list.retain(|(id, _)| *id != self.sub_id);
                        if list.is_empty() {
                            subs.remove(&self.room_id);
                            shrink_map_if_oversized(&mut subs);
                        } else {
                            shrink_vec_if_oversized(list);
                        }
                    }
                }
                if let Some(ref ws) = self.ws {
                    ws.unsubscribe_by_id(&self.event_key, self.sub_id);
                }
            }
        }

        let effective_host = self.relay_host(override_host)?.to_string();
        let identity_key = self.get_identity_key().await?;
        let room_id = format!("{identity_key}-{message_box}");
        let event_key = format!("sendMessage-{room_id}");

        // One user callback, three possible delivery paths (WS primary
        // dispatcher, WS `on_any` fallback, HTTP poll). Wrap once so a
        // `message_id` reaches the user at most once regardless of which path
        // wins the race. Re-acks funnel through the client's bounded,
        // deduplicated, batched `ReackQueue` (zero per-message `tokio::spawn`).
        let reack = {
            let queue = self.reack.clone();
            let host = effective_host.clone();
            Arc::new(move |id: String| {
                queue.enqueue(host.clone(), id);
            }) as Arc<dyn Fn(String) + Send + Sync>
        };
        let ws_callback = exactly_once_with_capacity(
            on_message,
            self.acked_ids.clone(),
            reack,
            self.listener_dedup_capacity,
        );
        let sub_id = self.next_subscription_id.fetch_add(1, Ordering::Relaxed);

        let mut rollback = PendingSubRollback {
            subscriptions: self.subscriptions.clone(),
            ws: None,
            room_id: room_id.clone(),
            event_key: event_key.clone(),
            sub_id,
            armed: true,
        };

        let mut committed_epoch = None;
        for _attempt in 0..3 {
            self.ensure_ws_connected(override_host).await?;
            let session_epoch = self.ws_session_epoch.load(Ordering::Acquire);

            // Strict lock order: `ws_state` -> `subscriptions` (no `.await` inside).
            // Register the callback BEFORE `ws.join_room` so messages pushed
            // immediately after `joinRoom` are never missed, and so a fast
            // `joinFailed` clears `sub_id` cleanly.
            let ws = {
                let ws_guard = self.ws_state.lock().await;
                if !self.reconnect_active.load(Ordering::Acquire)
                    || self.ws_session_epoch.load(Ordering::Acquire) != session_epoch
                {
                    return Err(MessageBoxError::WebSocket("disconnected".to_string()));
                }
                let Some(ws) = ws_guard.clone() else {
                    continue;
                };
                if !crate::transport::same_host(ws.url(), &effective_host) {
                    return Err(MessageBoxError::WebSocket(format!(
                        "WebSocket already connected to {} (cannot listen on {}); disconnect first",
                        ws.url(),
                        effective_host
                    )));
                }
                let mut subs = lock_ids(&self.subscriptions);
                let list = subs.entry(room_id.clone()).or_default();
                if !list.iter().any(|(id, _)| *id == sub_id) {
                    list.push((sub_id, ws_callback.clone()));
                }
                ws.subscribe_with_id(event_key.clone(), sub_id, ws_callback.clone());
                ws
            };
            rollback.ws = Some(ws.clone());

            ws.join_room(&room_id).await?;

            // Re-validate atomically under `ws_state` -> `subscriptions` -> `joined_rooms`
            // (strict lock order, no `.await` inside) to close all TOCTOU windows
            // against concurrent `disconnect_web_socket()`, fast `joinFailed`,
            // or a socket swap in `reconnect_ws`.
            let retry_after_swap = {
                let ws_guard = self.ws_state.lock().await;
                if !self.reconnect_active.load(Ordering::Acquire)
                    || self.ws_session_epoch.load(Ordering::Acquire) != session_epoch
                {
                    return Err(MessageBoxError::WebSocket("disconnected".to_string()));
                }
                let subs = lock_ids(&self.subscriptions);
                let still_registered = subs
                    .get(&room_id)
                    .is_some_and(|list| list.iter().any(|(id, _)| *id == sub_id));
                if !still_registered {
                    // A fast `joinFailed` arrived synchronously and wiped this room.
                    rollback.armed = false;
                    ws.unsubscribe_by_id(&event_key, sub_id);
                    return Err(MessageBoxError::WebSocket(format!(
                        "joinRoom rejected for {room_id}"
                    )));
                }
                if !ws_guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &ws)) {
                    // A concurrent `reconnect_ws` swapped the socket mid-join;
                    // detach from the replaced socket and retry on the new one.
                    ws.unsubscribe_by_id(&event_key, sub_id);
                    true
                } else if !ws.is_room_joined(&room_id) {
                    return Err(MessageBoxError::WebSocket(format!(
                        "joinRoom rejected for {room_id}"
                    )));
                } else {
                    ws.subscribe_with_id(event_key.clone(), sub_id, ws_callback.clone());
                    lock_ids(&self.joined_rooms).insert(room_id.clone());
                    rollback.armed = false;
                    committed_epoch = Some(session_epoch);
                    false
                }
            };
            if !retry_after_swap {
                break;
            }
        }

        let Some(session_epoch) = committed_epoch else {
            return Err(MessageBoxError::WebSocket(
                "WebSocket replaced repeatedly during room join".to_string(),
            ));
        };

        // Start the event-driven reconnect supervisor now that a subscription
        // is registered (idempotent if already active).
        self.spawn_reconnect_supervisor().await?;

        emit_live_status_if_active(
            &self.on_live_status,
            LiveConnectionState::Live,
            &self.joined_rooms,
            &self.reconnect_active,
            &self.ws_session_epoch,
            session_epoch,
            None,
        );

        // Spawn at most one HTTP poll backstop per `(host, room_id)` so
        // multiple subscribers on the same room share one poll loop instead of
        // multiplying `/listMessages` traffic against the relay rate limit.
        let poll_key = (effective_host.clone(), room_id.clone());
        if self.reconnect_active.load(Ordering::Acquire)
            && self.ws_session_epoch.load(Ordering::Acquire) == session_epoch
            && lock_ids(&self.joined_rooms).contains(&room_id)
        {
            let mut poll_tasks = lock_ids(&self.poll_tasks);
            let already_polling = poll_tasks
                .get(&poll_key)
                .is_some_and(|handle| !handle.is_finished());
            if !already_polling {
                let poll_http = self.http.clone();
                let poll_joined_rooms = self.joined_rooms.clone();
                let poll_subscriptions = self.subscriptions.clone();
                let poll_ws_state = self.ws_state.clone();
                let poll_connections = self.ws_connections.clone();
                let poll_reconnect_notify = self.reconnect_notify.clone();
                let poll_notify = self.poll_notify.clone();
                let poll_host = effective_host;
                let poll_message_box = message_box.to_string();
                let poll_identity_key = identity_key;
                let poll_wallet = self.wallet.clone();
                let poll_originator = self.originator.clone();
                let poll_room_id = room_id.clone();
                let mut cadence = PollCadence::new(
                    self.poll_interval,
                    self.ws_connections.load(Ordering::Acquire),
                );

                let handle = tokio::spawn(async move {
                    loop {
                        // Arm the reconnect catch-up notification BEFORE checking
                        // `ws_connections` / `cadence.due` so no wakeup is lost.
                        let poll_woke = poll_notify.notified();
                        tokio::pin!(poll_woke);
                        poll_woke.as_mut().enable();

                        // Stop when the room is no longer active (leave_room / disconnect was called)
                        if !lock_ids(&poll_joined_rooms).contains(&poll_room_id) {
                            break;
                        }

                        let connected = poll_ws_state
                            .lock()
                            .await
                            .as_ref()
                            .is_some_and(|ws| ws.is_connected());
                        if !connected {
                            // Wake the event-driven reconnect supervisor immediately
                            // upon observing a dead/half-open socket.
                            poll_reconnect_notify.notify_one();
                        }
                        let live = connected.then(|| poll_connections.load(Ordering::Acquire));
                        if !cadence.due(tokio::time::Instant::now(), live) {
                            tokio::select! {
                                _ = tokio::time::sleep(POLL_TICK) => {}
                                _ = poll_woke => {}
                            }
                            continue;
                        }

                        // Fan out to every registered subscriber on this room; each
                        // subscriber's own `exactly_once` wrapper suppresses anything
                        // WS already delivered.
                        let listed = poll_list_messages(
                            &poll_http,
                            &poll_host,
                            &poll_message_box,
                            &poll_identity_key,
                            &poll_wallet,
                            poll_originator.as_deref(),
                        )
                        .await;
                        let failure = match listed {
                            Ok(messages) => {
                                let callbacks: Vec<SubscriptionCallback> = {
                                    let guard = lock_ids(&poll_subscriptions);
                                    guard
                                        .get(&poll_room_id)
                                        .map(|list| list.iter().map(|(_, cb)| cb.clone()).collect())
                                        .unwrap_or_default()
                                };
                                for msg in messages {
                                    if let Some((last, rest)) = callbacks.split_last() {
                                        for cb in rest {
                                            let msg_clone = msg.clone();
                                            let cb_ref = cb.clone();
                                            if let Err(payload) = std::panic::catch_unwind(
                                                std::panic::AssertUnwindSafe(move || {
                                                    cb_ref(msg_clone);
                                                }),
                                            ) {
                                                let panic_msg =
                                                    crate::websocket::format_panic_payload(
                                                        payload.as_ref(),
                                                    );
                                                tracing::error!(
                                                    room_id = %poll_room_id,
                                                    panic = panic_msg,
                                                    "poll subscriber callback panicked; isolated from poll loop"
                                                );
                                            }
                                        }
                                        let cb_ref = last.clone();
                                        if let Err(payload) = std::panic::catch_unwind(
                                            std::panic::AssertUnwindSafe(move || {
                                                cb_ref(msg);
                                            }),
                                        ) {
                                            let panic_msg = crate::websocket::format_panic_payload(
                                                payload.as_ref(),
                                            );
                                            tracing::error!(
                                                room_id = %poll_room_id,
                                                panic = panic_msg,
                                                "poll subscriber callback panicked; isolated from poll loop"
                                            );
                                        }
                                    }
                                }
                                None
                            }
                            Err(e) => {
                                // Only the list-size bound fails as Validation: the
                                // box holds more than one list may carry, and the
                                // relay does not paginate.
                                if matches!(e, MessageBoxError::Validation(_)) {
                                    tracing::error!(
                                        room_id = %poll_room_id,
                                        error = %e,
                                        "poll backstop cannot list this box; live delivery continues"
                                    );
                                } else {
                                    tracing::warn!(
                                        room_id = %poll_room_id,
                                        error = %e,
                                        "poll backstop failed; message catch-up delayed"
                                    );
                                }
                                Some(e)
                            }
                        };
                        cadence.listed(
                            tokio::time::Instant::now(),
                            live.is_some(),
                            failure.as_ref(),
                        );
                    }
                });
                poll_tasks.insert(poll_key, handle);
            }
        }

        Ok(SubscriptionHandle {
            room_id,
            sub_id,
            detached: false,
            subscriptions: self.subscriptions.clone(),
            joined_rooms: self.joined_rooms.clone(),
            poll_tasks: self.poll_tasks.clone(),
            live_request_tasks: self.live_request_tasks.clone(),
            ws_state: self.ws_state.clone(),
            reconnect_notify: self.reconnect_notify.clone(),
        })
    }

    /// Send a message via WebSocket with 10-second ack timeout and HTTP fallback.
    ///
    /// Mirrors TS `sendLiveMessage`: auto-connects if needed, joins the sender's
    /// own room, then emits. Falls back to HTTP, with the same message id, if
    /// the connection cannot be established, the emit fails, the relay refuses
    /// the send (`messageFailed`), or no ack names this message within 10 s.
    /// A pinned client whose socket meets a relay that proves another key
    /// returns [`MessageBoxError::RelayIdentityMismatch`] and sends nothing
    /// over HTTP.
    ///
    /// Rate limit: the call sets one deadline when it starts,
    /// [`with_rate_limit_wait`](Self::with_rate_limit_wait) from then. The
    /// wait for a rate-limit hold before the emit and the waits in the HTTP
    /// fallback all end by it; a hold that would outlast it returns
    /// [`MessageBoxError::RateLimited`]. The 10 s ack wait and network time
    /// are on top, so the call can run that much longer than the wait. The
    /// wait before the emit, and the hold a refusal on the socket sets, are on
    /// the relay the socket is open to.
    ///
    /// TS parity: HTTP fallback resolves recipient's host via overlay before sending.
    /// If `override_host` names a different host than an already-connected
    /// WebSocket, the message is sent directly over HTTP to `override_host`
    /// instead of emitting on the wrong relay.
    ///
    /// Mirrors TS `sendLiveMessage(params, overrideHost?)` which accepts the full
    /// `SendMessageParams` including `skipEncryption`, `checkPermissions`, and `messageId`.
    ///
    /// - `skip_encryption`: when true, sends body as-is without BRC-78 encryption.
    /// - `check_permissions`: when true, the HTTP fallback path fetches quotes and pays fees.
    /// - `message_id`: when Some, uses caller-supplied ID instead of HMAC-derived ID.
    /// - `override_host`: when Some, targets that host directly.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_live_message(
        &self,
        recipient: &str,
        message_box: &str,
        body: &str,
        skip_encryption: bool,
        check_permissions: bool,
        message_id: Option<&str>,
        override_host: Option<&str>,
    ) -> Result<DeliveryMode, MessageBoxError> {
        if body.len() > crate::http_ops::MAX_MESSAGE_BODY_BYTES {
            return Err(MessageBoxError::Validation(format!(
                "message body ({} bytes) exceeds maximum allowed size ({} bytes)",
                body.len(),
                crate::http_ops::MAX_MESSAGE_BODY_BYTES
            )));
        }
        // Validate relay host policy up front so a pinned client rejects an
        // alien `override_host` before any network work.
        let validated_override = self.relay_host(override_host)?.to_string();
        // Every rate-limit wait in this send, on the socket or over HTTP,
        // ends by this one deadline.
        let rate_deadline = self.http.rate_limit_deadline();

        // Determine the effective target host unconditionally. When
        // `override_host` is `None`, resolve the recipient's advertised host
        // via overlay (falling back to `self.host()`).
        let target_host = if override_host.is_some() {
            validated_override
        } else {
            self.resolve_host_for_recipient(recipient)
                .await
                .unwrap_or_else(|_| self.host().to_string())
        };

        // Route directly over persisted HTTP whenever:
        // 1. No override was requested and the recipient's overlay-resolved
        //    host differs from `self.host()`, OR
        // 2. The client's WebSocket is already connected to a DIFFERENT host
        //    than `target_host`, OR
        // 3. Active rooms/subscriptions are pinned to a DIFFERENT `ws_target_host`.
        // This guarantees a single-socket client never emits on the wrong relay
        // and never hijacks `ws_target_host` away from active listeners.
        let ws_bound_to_other_host = {
            let ws_guard = self.ws_state.lock().await;
            let connected_other = ws_guard.as_ref().is_some_and(|ws| {
                ws.is_connected() && !crate::transport::same_host(ws.url(), &target_host)
            });
            let active_rooms_other = (!lock_ids(&self.subscriptions).is_empty()
                || !lock_ids(&self.joined_rooms).is_empty())
                && !crate::transport::same_host(&lock_ids(&self.ws_target_host), &target_host);
            connected_other || active_rooms_other
        };
        if (override_host.is_none() && !crate::transport::same_host(&target_host, self.host()))
            || ws_bound_to_other_host
        {
            let msg_id = self
                .send_persisted(
                    Some(target_host.as_str()),
                    recipient,
                    message_box,
                    body,
                    skip_encryption,
                    check_permissions,
                    message_id,
                    rate_deadline,
                )
                .await?;
            return Ok(DeliveryMode::Persisted { message_id: msg_id });
        }

        // Auto-connect or reconnect — a disconnected socket is replaced with a
        // fresh one and a new BRC-103 handshake. This handles proxy timeouts
        // and server restarts without falling through to the slower HTTP
        // fallback path.
        if let Err(e) = self.ensure_ws_connected(override_host).await {
            // A pinned client named another host, the server at this host is
            // not the pinned relay, or socket_options failed validation: the
            // send ends here with nothing sent over HTTP.
            if matches!(
                e,
                MessageBoxError::RelayIdentityMismatch(_)
                    | MessageBoxError::RelayHostRefused(_)
                    | MessageBoxError::Validation(_)
            ) {
                return Err(e);
            }
            tracing::warn!(error = %e, "WebSocket connection failed, falling back to HTTP");
            // Returns Persisted because no WS ack was received.
            let msg_id = self
                .send_persisted(
                    Some(target_host.as_str()),
                    recipient,
                    message_box,
                    body,
                    skip_encryption,
                    check_permissions,
                    message_id,
                    rate_deadline,
                )
                .await?;
            return Ok(DeliveryMode::Persisted { message_id: msg_id });
        }

        // Join sender's own room before send — TS calls joinRoom(messageBox) which
        // joins `${myIdentityKey}-${messageBox}`. Clone Arc before awaiting and
        // ALWAYS verify `same_host(ws.url(), &target_host)` (even when
        // `override_host` is `None`) so a concurrent connect to another host
        // cannot misroute the send.
        let identity_key = self.get_identity_key().await?;
        let my_room = format!("{identity_key}-{message_box}");
        let ws = self.ws_state.lock().await.clone();
        let active_ws = match ws {
            Some(ws) if crate::transport::same_host(ws.url(), &target_host) => {
                ws.join_room(&my_room).await.ok().map(|()| ws)
            }
            _ => None,
        };
        let Some(ws) = active_ws else {
            let msg_id = self
                .send_persisted(
                    Some(target_host.as_str()),
                    recipient,
                    message_box,
                    body,
                    skip_encryption,
                    check_permissions,
                    message_id,
                    rate_deadline,
                )
                .await?;
            return Ok(DeliveryMode::Persisted { message_id: msg_id });
        };
        let socket_host = ws.url().to_string();

        // Encrypt (unless skip_encryption) and resolve message ID for the WebSocket path
        let encrypted = if skip_encryption {
            body.to_string()
        } else {
            crate::encryption::encrypt_body(self.wallet(), body, recipient, self.originator())
                .await?
        };
        if encrypted.len() > crate::http_ops::MAX_MESSAGE_BODY_BYTES {
            return Err(MessageBoxError::Validation(format!(
                "encrypted message body ({} bytes) exceeds maximum allowed size ({} bytes)",
                encrypted.len(),
                crate::http_ops::MAX_MESSAGE_BODY_BYTES
            )));
        }
        let message_id = if let Some(id) = message_id {
            id.to_string()
        } else {
            crate::encryption::generate_message_id(
                self.wallet(),
                body,
                recipient,
                self.originator(),
            )
            .await?
        };

        // The relay lowercases the HTTP recipient but compares the WS room key
        // with the recipient exactly, and rooms are joined lowercase. Send both
        // lowercase so a mixed-case key reaches the recipient's room.
        let recipient_key = recipient.trim().to_ascii_lowercase();
        let data = WsSendMessageData {
            room_id: format!("{recipient_key}-{message_box}"),
            message: WsSendMessagePayload {
                message_id: message_id.clone(),
                recipient: recipient_key,
                body: encrypted,
            },
        };

        // A live send spends the same relay budget as HTTP, and a refusal on
        // the socket fails every pending live send, so wait out a known hold
        // on the socket's relay.
        self.http
            .wait_for_rate_limit(&socket_host, rate_deadline)
            .await?;

        // Emit on the same `ws` (or a replacement socket on the SAME host if
        // `ws` disconnected during the rate-limit wait).
        let emit_ws = if ws.is_connected() {
            Some(ws)
        } else {
            self.ws_state.lock().await.clone().filter(|cur| {
                cur.is_connected() && crate::transport::same_host(cur.url(), &socket_host)
            })
        };
        let emitted = match emit_ws {
            Some(ws) => ws.emit_send_message(&data).await,
            None => Err(MessageBoxError::WebSocket("not connected".to_string())),
        };
        let outcome = match emitted {
            Ok(ack) => ack.wait(LIVE_ACK_TIMEOUT).await,
            Err(e) => Err(e),
        };
        self.finish_live_send(
            outcome,
            &socket_host,
            override_host,
            recipient,
            message_box,
            body,
            skip_encryption,
            check_permissions,
            message_id,
            rate_deadline,
        )
        .await
    }

    /// Turn the relay's answer to a live send into the delivery result.
    ///
    /// Accepted: [`DeliveryMode::Live`]. Anything else (refused, no answer in
    /// time, emit failed): send over HTTP with the SAME id already emitted
    /// over the WebSocket. The live push may have reached the receiver even
    /// though its answer was lost, and receivers dedup by message id, so a
    /// fresh id would arrive as a second logical message. The relay is not
    /// exactly-once: it collapses a resend only while the first row still
    /// exists (INSERT IGNORE), and an ack deletes that row.
    ///
    /// A rate-limit refusal holds `socket_host`, the relay the socket is open
    /// to. The HTTP send waits on the rate limit only until `rate_deadline`,
    /// the live send's own deadline.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn finish_live_send(
        &self,
        outcome: Result<(), MessageBoxError>,
        socket_host: &str,
        override_host: Option<&str>,
        recipient: &str,
        message_box: &str,
        body: &str,
        skip_encryption: bool,
        check_permissions: bool,
        message_id: String,
        rate_deadline: tokio::time::Instant,
    ) -> Result<DeliveryMode, MessageBoxError> {
        if let Err(reason) = outcome {
            tracing::debug!(%reason, %message_id, "live send not accepted; sending over HTTP");
            // A rate-limit refusal holds the socket's relay, so an HTTP send
            // below to that relay waits it out instead of being refused too.
            self.http.hold_for_rate_limit(socket_host, &reason);
            let http_id = self
                .send_persisted(
                    override_host,
                    recipient,
                    message_box,
                    body,
                    skip_encryption,
                    check_permissions,
                    Some(&message_id),
                    rate_deadline,
                )
                .await?;
            return Ok(DeliveryMode::Persisted {
                message_id: http_id,
            });
        }
        Ok(DeliveryMode::Live { message_id })
    }

    /// The HTTP send behind every live-send fallback: to `override_host` when
    /// given, else to the recipient's overlay-resolved host (as
    /// [`send_message`](Self::send_message) does). Its rate-limit waits end by
    /// `rate_deadline`.
    #[allow(clippy::too_many_arguments)]
    async fn send_persisted(
        &self,
        override_host: Option<&str>,
        recipient: &str,
        message_box: &str,
        body: &str,
        skip_encryption: bool,
        check_permissions: bool,
        message_id: Option<&str>,
        rate_deadline: tokio::time::Instant,
    ) -> Result<String, MessageBoxError> {
        let host = match override_host {
            Some(host) => host.to_string(),
            None => {
                self.assert_initialized(None).await?;
                self.resolve_host_for_recipient(recipient).await?
            }
        };
        self.send_message_to_host_until(
            &host,
            recipient,
            message_box,
            body,
            skip_encryption,
            check_permissions,
            message_id,
            None,
            rate_deadline,
        )
        .await
    }

    /// Leave a Socket.IO room and remove its subscriptions and poll tasks.
    ///
    /// Mirrors TS `leaveRoom(messageBox)`. Constructs the room ID as
    /// `{identityKey}-{messageBox}` and emits `leaveRoom` to the server.
    /// No-op if the WebSocket is not connected.
    /// `override_host` is reserved for future multi-host WS routing; a pinned
    /// client refuses another host, as everywhere else.
    pub async fn leave_room(
        &self,
        message_box: &str,
        override_host: Option<&str>,
    ) -> Result<(), MessageBoxError> {
        self.relay_host(override_host)?;
        let session_epoch = self.ws_session_epoch.load(Ordering::Acquire);
        let identity_key = self.get_identity_key().await?;
        let room_id = format!("{identity_key}-{message_box}");
        // Tear down LOCAL subscription state FIRST and UNCONDITIONALLY, before the
        // WS emit. The HTTP poll backstop loop breaks when `joined_rooms` no
        // longer contains the room (and its handle is aborted immediately), and
        // reconnect-replay is driven by `subscriptions` / `joined_rooms`.
        let rooms_empty = {
            let mut joined = lock_ids(&self.joined_rooms);
            joined.remove(&room_id);
            shrink_set_if_oversized(&mut joined);
            joined.is_empty()
        };
        let subs_empty = {
            let mut subs = lock_ids(&self.subscriptions);
            subs.remove(&room_id);
            shrink_map_if_oversized(&mut subs);
            subs.is_empty()
        };
        abort_room_tasks(&self.poll_tasks, &self.live_request_tasks, &room_id);
        if subs_empty && rooms_empty {
            self.reconnect_notify.notify_one();
        }
        // Best-effort server-side leave. The local teardown above already stopped
        // the poll loop; the server also drops the room on disconnect. A failed
        // emit is surfaced to the caller but no longer leaves a leak behind.
        let ws = self.ws_state.lock().await.clone();
        let is_live = if let Some(ws) = ws {
            ws.leave_room(&room_id).await?;
            ws.is_connected()
        } else {
            false
        };
        if is_live {
            emit_live_status_if_active(
                &self.on_live_status,
                LiveConnectionState::Live,
                &self.joined_rooms,
                &self.reconnect_active,
                &self.ws_session_epoch,
                session_epoch,
                None,
            );
        }
        Ok(())
    }

    /// Disconnect the WebSocket connection and tear down all joined rooms,
    /// subscriptions, reconnect supervisor, re-ack worker, HTTP poll backstop
    /// tasks, and live payment request listener tasks.
    ///
    /// Serializes with any in-flight connect/reconnect via `ws_dial_lock`,
    /// bumps `ws_session_epoch` and clears `reconnect_active` first so no
    /// zombie socket or stale `Live` status can race past disconnect, and emits
    /// [`LiveConnectionState::Closed`]. Registered `on_live_status` and
    /// `certificate_provider` callbacks are preserved so subsequent reconnects
    /// keep receiving status updates and answering certificate requests; call
    /// [`clear_callbacks`](Self::clear_callbacks) explicitly if user closures
    /// hold strong `Arc<MessageBoxClient>` cycles. Safe to call when no
    /// connection is active (no-op).
    pub async fn disconnect_web_socket(&self) -> Result<(), MessageBoxError> {
        // Phase 1: Atomically bump `ws_session_epoch`, disarm reconnects, take
        // any currently-installed socket, and clear local room/task state while
        // holding `ws_state` (zero `.await` inside). This immediately invalidates
        // any in-flight `reconnect_ws_locked` dial so it closes on arrival, and
        // ensures a concurrent `ensure_ws_connected` either sees `reconnect_active
        // == false` and starts a brand-new epoch, or aborts its older-epoch dial.
        let (disconnect_epoch, early_ws) = {
            let mut ws_guard = self.ws_state.lock().await;
            let epoch = self.ws_session_epoch.fetch_add(1, Ordering::AcqRel) + 1;
            self.reconnect_active.store(false, Ordering::Release);
            let early_ws = ws_guard.take();
            self.reconnect_notify.notify_waiters();
            self.poll_notify.notify_waiters();
            if let Some(handle) = lock_ids(&self.reconnect_supervisor).take() {
                handle.abort();
            }
            self.reack.stop();
            {
                let mut joined = lock_ids(&self.joined_rooms);
                joined.clear();
                joined.shrink_to(0);
            }
            {
                let mut subs = lock_ids(&self.subscriptions);
                subs.clear();
                subs.shrink_to(0);
            }
            {
                let mut poll_tasks = lock_ids(&self.poll_tasks);
                for (_, handle) in poll_tasks.drain() {
                    handle.abort();
                }
                poll_tasks.shrink_to(0);
            }
            {
                let mut live_tasks = lock_ids(&self.live_request_tasks);
                for (_, handles) in live_tasks.drain() {
                    for handle in handles {
                        handle.abort();
                    }
                }
                live_tasks.shrink_to(0);
            }
            (epoch, early_ws)
        };

        // Phase 2: Wait for any in-flight dial to finish tearing down under
        // `ws_dial_lock`. Only touch `ws_state` or emit `Closed` if a newer
        // `ensure_ws_connected` session has NOT already superseded
        // `disconnect_epoch`.
        let _dialing = self.ws_dial_lock.lock().await;
        let still_disconnected = || {
            !self.reconnect_active.load(Ordering::Acquire)
                && self.ws_session_epoch.load(Ordering::Acquire) == disconnect_epoch
        };
        let late_ws = {
            let mut ws_guard = self.ws_state.lock().await;
            if still_disconnected() {
                ws_guard.take()
            } else {
                None
            }
        };

        let mut result = Ok(());
        if let Some(ws) = early_ws {
            if let Err(err) = ws.disconnect().await {
                result = Err(err);
            }
        }
        if let Some(ws) = late_ws {
            if let Err(err) = ws.disconnect().await {
                if result.is_ok() {
                    result = Err(err);
                }
            }
        }

        if still_disconnected() {
            emit_live_status(
                &self.on_live_status,
                LiveConnectionState::Closed,
                &self.joined_rooms,
                Some("disconnected".to_string()),
            );
        }
        result
    }

    // -----------------------------------------------------------------------
    // Internal HTTP helpers
    // -----------------------------------------------------------------------

    /// GET `url` using BRC-31 authenticated transport. A non-2xx status is an
    /// error. The caller builds the full URL including query string.
    pub(crate) async fn get_json(&self, url: &str) -> Result<RelayResponse, MessageBoxError> {
        self.http.fetch_ok(url, "GET", None).await
    }
}

// ---------------------------------------------------------------------------
// Delivery callback wrappers
// ---------------------------------------------------------------------------

/// How long a live send waits for the relay to accept or refuse it before
/// it falls back to HTTP.
const LIVE_ACK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Wrap a subscriber callback so each `message_id` is delivered **at most once**,
/// no matter which path produced it: the WS primary dispatcher, the WS `on_any`
/// fallback, or the HTTP poll backstop. Without this, a server that both pushes
/// and is polled (or an `on_any`/dispatcher race) fires the callback twice.
///
/// Dedup is bounded to `DEFAULT_LISTENER_DEDUP_IDS` (2,048) distinct ids (FIFO
/// eviction) by default, configurable via
/// [`MessageBoxClient::with_listener_dedup_capacity`]. This suppresses
/// duplicates only; delivery liveness comes from the WS + poll paths, not from
/// this wrapper.
///
/// An id in `acked` is never delivered again:
/// - While the client's own ack of it is in flight, a copy is dropped. That
///   ack is about to delete the row.
/// - Once that ack has answered, failed or been cancelled, `reack`
///   acknowledges a copy. The row is either one the ack did not delete, or a
///   later send of the same id, and either way it would otherwise stay in the
///   box.
///
/// A repeat of an id the consumer has not acknowledged is only dropped: the
/// consumer may still need that row.
#[cfg(test)]
fn exactly_once(
    inner: Arc<dyn Fn(AuthenticatedPeerMessage) + Send + Sync>,
    acked: Arc<std::sync::Mutex<AckLedger>>,
    reack: Arc<dyn Fn(String) + Send + Sync>,
) -> Arc<dyn Fn(AuthenticatedPeerMessage) + Send + Sync> {
    exactly_once_with_capacity(inner, acked, reack, DEFAULT_LISTENER_DEDUP_IDS)
}

fn exactly_once_with_capacity(
    inner: Arc<dyn Fn(AuthenticatedPeerMessage) + Send + Sync>,
    acked: Arc<std::sync::Mutex<AckLedger>>,
    reack: Arc<dyn Fn(String) + Send + Sync>,
    dedup_capacity: usize,
) -> Arc<dyn Fn(AuthenticatedPeerMessage) + Send + Sync> {
    let seen = Arc::new(std::sync::Mutex::new(BoundedIdSet::new(
        dedup_capacity.max(1),
    )));
    Arc::new(move |msg: AuthenticatedPeerMessage| {
        let state = lock_ids(&acked).state(&msg.message_id);
        match state {
            AckState::InFlight => return,
            AckState::Acked => {
                reack(msg.message_id);
                return;
            }
            AckState::Unacked => {}
        }
        if lock_ids(&seen).insert(&msg.message_id) {
            inner(msg);
        }
    })
}

/// Recover rather than panic on poison: a poisoned id set is harmless (worst
/// case one duplicate delivery or ack), whereas panicking would kill the WS
/// dispatcher or the spawned poll task and stop delivery entirely.
pub(crate) fn lock_ids<T>(ids: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    ids.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// How often the poll backstop wakes to decide whether to list.
const POLL_TICK: Duration = Duration::from_secs(1);
/// Default for [`MessageBoxClient::with_poll_interval`].
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(15);
/// The shortest interval [`MessageBoxClient::with_poll_interval`] takes.
const POLL_INTERVAL_MIN: Duration = Duration::from_secs(1);
/// Without a connected WebSocket the poll lists after `POLL_OFFLINE_MIN`,
/// doubling up to `POLL_OFFLINE_MAX`.
const POLL_OFFLINE_MIN: Duration = Duration::from_secs(1);
const POLL_OFFLINE_MAX: Duration = Duration::from_secs(8);
/// After a failed list the poll waits `POLL_ERROR_MIN`, doubling up to
/// `POLL_ERROR_MAX`, on top of its usual cadence; after an oversize list,
/// `POLL_ERROR_MAX` at once.
const POLL_ERROR_MIN: Duration = Duration::from_secs(2);
const POLL_ERROR_MAX: Duration = Duration::from_secs(60);

/// When the poll backstop lists next.
///
/// Every list costs the relay rate budget that sends also spend (10 a
/// minute for an uncertified key), so the poll lists only:
/// - first thing, and once after every WebSocket connect or reconnect, to
///   catch up on what arrived while the socket was down;
/// - while the socket is connected, `live_interval` after the last list;
/// - with no connected socket, `POLL_OFFLINE_MIN` after the last list,
///   doubling to `POLL_OFFLINE_MAX`;
/// - never before a rate-limit refusal's `retry_after` has passed, before a
///   growing back-off after a failed list, or within 60 s of an oversize
///   list, connected or not.
struct PollCadence {
    live_interval: Duration,
    /// The connection count at the last catch-up.
    connections: u64,
    last_list: Option<tokio::time::Instant>,
    /// Lists in a row made with no connected socket.
    offline_streak: u32,
    error_wait: Option<Duration>,
    not_before: Option<tokio::time::Instant>,
}

impl PollCadence {
    fn new(live_interval: Duration, connections: u64) -> Self {
        Self {
            live_interval,
            connections,
            last_list: None,
            offline_streak: 0,
            error_wait: None,
            not_before: None,
        }
    }

    /// Whether to list now. `live` is the connection count while the
    /// WebSocket is connected, `None` while it is not.
    fn due(&mut self, now: tokio::time::Instant, live: Option<u64>) -> bool {
        if self.not_before.is_some_and(|t| now < t) {
            return false;
        }
        let Some(last) = self.last_list else {
            return true;
        };
        match live {
            Some(connections) if connections != self.connections => {
                self.connections = connections;
                true
            }
            Some(_) => now >= last + self.live_interval,
            None => now >= last + self.offline_wait(),
        }
    }

    /// The wait before the next list with no connected socket: 1 s after a
    /// connected list (or the first), then doubling up to `POLL_OFFLINE_MAX`.
    fn offline_wait(&self) -> Duration {
        let doublings = self.offline_streak.saturating_sub(1).min(31);
        POLL_OFFLINE_MIN
            .saturating_mul(1 << doublings)
            .min(POLL_OFFLINE_MAX)
    }

    /// Record a list made at `now` while the socket was `live`, and how it
    /// failed, if it did.
    fn listed(&mut self, now: tokio::time::Instant, live: bool, failure: Option<&MessageBoxError>) {
        self.last_list = Some(now);
        self.offline_streak = if live {
            0
        } else {
            self.offline_streak.saturating_add(1)
        };
        self.not_before = match failure {
            None => {
                self.error_wait = None;
                None
            }
            Some(MessageBoxError::RateLimited(r)) => Some(now + r.retry_after),
            // The box is over the list bound and stays so until messages are
            // acknowledged; a reconnect does not shorten the wait.
            Some(MessageBoxError::Validation(_)) => Some(now + POLL_ERROR_MAX),
            Some(_) => {
                let wait = self
                    .error_wait
                    .map_or(POLL_ERROR_MIN, |w| (w * 2).min(POLL_ERROR_MAX));
                self.error_wait = Some(wait);
                Some(now + wait)
            }
        };
    }
}

// ---------------------------------------------------------------------------
// Bounded dedup set
// ---------------------------------------------------------------------------

/// What a client has acknowledged, and what it is acknowledging now.
pub(crate) struct AckLedger {
    acked: BoundedIdSet,
    /// How many `acknowledge_message` calls hold each id right now.
    in_flight: HashMap<String, usize>,
}

/// Where a message id stands with this client's acknowledgements
/// ([`MessageBoxClient::acknowledgement`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckState {
    /// No `acknowledge_message` call for it, or not among the last 10,000.
    Unacked,
    /// An `acknowledge_message` call for it has not finished. A copy of the
    /// message seen now is dropped: that call is deleting the row.
    InFlight,
    /// An `acknowledge_message` call for it has answered, failed or been
    /// cancelled. A copy of the message seen now is a row the relay still
    /// holds, and should be acknowledged again.
    Acked,
}

impl AckLedger {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            acked: BoundedIdSet::new(capacity),
            in_flight: HashMap::new(),
        }
    }

    pub(crate) fn state(&self, id: &str) -> AckState {
        if self.in_flight.contains_key(id) {
            AckState::InFlight
        } else if self.acked.contains(id) {
            AckState::Acked
        } else {
            AckState::Unacked
        }
    }

    fn finish(&mut self, ids: &[String]) {
        for id in ids {
            if let Some(count) = self.in_flight.get_mut(id) {
                *count -= 1;
                if *count == 0 {
                    self.in_flight.remove(id);
                }
            }
            self.acked.insert(id.as_str());
        }
        shrink_map_if_oversized(&mut self.in_flight);
    }
}

/// Holds ids in flight for one `acknowledge_message` call. Dropping it
/// records them as acknowledged, so they are recorded whether the call
/// answers, fails or is cancelled.
pub(crate) struct AckInFlight {
    ledger: Arc<std::sync::Mutex<AckLedger>>,
    ids: Vec<String>,
    /// Every id was already acknowledged, or held by another call, when this
    /// call began.
    pub(crate) repeat: bool,
}

impl AckInFlight {
    pub(crate) fn begin(ledger: &Arc<std::sync::Mutex<AckLedger>>, ids: &[String]) -> Self {
        let mut guard = lock_ids(ledger);
        let repeat = !ids.is_empty() && ids.iter().all(|id| guard.state(id) != AckState::Unacked);
        for id in ids {
            *guard.in_flight.entry(id.clone()).or_default() += 1;
        }
        drop(guard);
        Self {
            ledger: ledger.clone(),
            ids: ids.to_vec(),
            repeat,
        }
    }
}

impl Drop for AckInFlight {
    fn drop(&mut self) {
        lock_ids(&self.ledger).finish(&self.ids);
    }
}

/// A bounded set with FIFO eviction for deduplicating message IDs.
///
/// Prevents unbounded memory growth in the HTTP polling fallback task and
/// acknowledgement ledger. Each ID is stored once behind an `Arc<str>` shared
/// between the hash set and FIFO queue (eliminating the duplicate `String`
/// allocation per entry).
pub(crate) struct BoundedIdSet {
    set: HashSet<Arc<str>>,
    order: VecDeque<Arc<str>>,
    capacity: usize,
}

impl BoundedIdSet {
    pub(crate) fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "BoundedIdSet capacity must be at least 1");
        let initial = capacity.min(64);
        Self {
            set: HashSet::with_capacity(initial),
            order: VecDeque::with_capacity(initial),
            capacity,
        }
    }

    /// Insert an ID. Returns `true` if the ID was new (not previously seen).
    pub(crate) fn insert(&mut self, id: impl AsRef<str>) -> bool {
        let id_str = id.as_ref();
        if self.set.contains(id_str) {
            return false;
        }
        if self.order.len() >= self.capacity {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        let shared: Arc<str> = Arc::from(id_str);
        self.set.insert(Arc::clone(&shared));
        self.order.push_back(shared);
        debug_assert_eq!(
            self.set.len(),
            self.order.len(),
            "BoundedIdSet internal invariant violated: set/deque size mismatch"
        );
        true
    }

    /// Clear all entries and release oversized backing buffers.
    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.set.clear();
        self.set.shrink_to(0);
        self.order.clear();
        self.order.shrink_to(0);
    }

    /// Returns the number of IDs currently tracked.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.order.len()
    }

    /// Returns true if the given ID is currently in the set.
    pub(crate) fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }
}

/// Bounded FIFO map storing already-minted PeerPay [`crate::types::PaymentToken`]s
/// whose relay delivery failed, so in-process retries re-deliver the exact same
/// transaction instead of minting and broadcasting a duplicate on-chain spend.
pub(crate) struct BoundedPendingTokens {
    map: HashMap<String, crate::types::PaymentToken>,
    order: VecDeque<String>,
    capacity: usize,
}

impl BoundedPendingTokens {
    pub(crate) fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            map: HashMap::with_capacity(cap.min(16)),
            order: VecDeque::with_capacity(cap.min(16)),
            capacity: cap,
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<crate::types::PaymentToken> {
        self.map.get(key).cloned()
    }

    pub(crate) fn contains(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    pub(crate) fn insert(&mut self, key: String, token: crate::types::PaymentToken) {
        if let std::collections::hash_map::Entry::Occupied(mut entry) = self.map.entry(key.clone())
        {
            entry.insert(token);
            return;
        }
        while self.order.len() >= self.capacity {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, token);
    }

    pub(crate) fn remove(&mut self, key: &str) -> Option<crate::types::PaymentToken> {
        let removed = self.map.remove(key);
        if removed.is_some() {
            if let Some(pos) = self.order.iter().position(|k| k == key) {
                self.order.remove(pos);
            }
            shrink_map_if_oversized(&mut self.map);
        }
        removed
    }
}

// ---------------------------------------------------------------------------
// Standalone helpers
// ---------------------------------------------------------------------------

/// Poll `/listMessages` for a given message box using a shared authenticated HTTP client.
///
/// This is used by the background polling task spawned in `listen_for_live_messages`
/// to deliver messages as a fallback when the server does not broadcast via WS push.
///
/// Returns a `Vec<AuthenticatedPeerMessage>` with decrypted bodies (and their
/// authenticated-decrypt provenance), or an empty vec on error.
/// `accept_payments` is always false — the polling path does not handle delivery fees.
async fn poll_list_messages<W>(
    http: &RelayHttp,
    host: &str,
    message_box: &str,
    identity_key: &str,
    wallet: &W,
    originator: Option<&str>,
) -> Result<Vec<AuthenticatedPeerMessage>, MessageBoxError>
where
    W: WalletInterface + Clone + Send + Sync + 'static,
{
    let params = ListMessagesParams {
        message_box: message_box.to_string(),
        offset: None,
        limit: None,
        message_id: None,
    };
    let body_bytes = serde_json::to_vec(&params)?;
    let url = crate::host::message_box_endpoint(host, "/listMessages")?;
    let response = http
        .fetch_budgeted(host, &url, body_bytes, http.rate_limit_deadline())
        .await?;

    // Apply the same pre-deserialization page cap and single-pass success parser
    // as the public full/lite list paths.
    let list_response = crate::http_ops::parse_bounded_list_response(&response.body)?;

    let mut result = Vec::with_capacity(list_response.messages.len());
    for msg in list_response.messages {
        if msg.body.len() > crate::http_ops::MAX_LIST_MESSAGE_BODY_BYTES {
            result.push(AuthenticatedPeerMessage {
                message_id: msg.message_id,
                sender: msg.sender,
                recipient: identity_key.to_string(),
                message_box: message_box.to_string(),
                authenticated_decrypt: false,
                body: crate::http_ops::OVERSIZED_MESSAGE_BODY.to_string(),
            });
            continue;
        }
        // Typed decrypt unwraps any `{"message": ...}` payment envelope in a single
        // pass without building a full `serde_json::Value` DOM, and carries
        // authenticated-decrypt provenance so fail-closed callers match WS push.
        let outcome = crate::encryption::try_decrypt_message_typed(
            wallet,
            &msg.body,
            &msg.sender,
            originator,
        )
        .await;

        result.push(AuthenticatedPeerMessage {
            message_id: msg.message_id,
            sender: msg.sender,
            recipient: identity_key.to_string(),
            message_box: message_box.to_string(),
            authenticated_decrypt: outcome.is_authenticated(),
            body: outcome.into_body(),
        });
    }

    Ok(result)
}

/// Check if a successful (2xx) HTTP response body contains a server-level
/// error indicator (`{"status": "error", "description": "..."}`).
///
/// The MessageBox server can return HTTP 200 with a logical error payload —
/// this helper normalises that into `MessageBoxError::Auth`.
pub(crate) fn check_status_error(body: &[u8]) -> Result<(), MessageBoxError> {
    // Attempt a lightweight parse — ignore failures (malformed JSON is not
    // a server error in this sense).
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
        if v.get("status").and_then(|s| s.as_str()) == Some("error") {
            let description = v
                .get("description")
                .and_then(|d| d.as_str())
                .unwrap_or("unknown error")
                .to_string();
            return Err(MessageBoxError::Auth(description));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod ws_loopback_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use bsv::primitives::private_key::PrivateKey;
    use bsv::services::overlay_tools::Network;
    use bsv::wallet::error::WalletError;
    use bsv::wallet::interfaces::*;
    use bsv::wallet::proto_wallet::ProtoWallet;
    use std::sync::Arc;

    /// Thin Arc wrapper that makes ProtoWallet clone-able for test purposes.
    ///
    /// ProtoWallet does not implement Clone because it holds a non-Clone
    /// KeyDeriver.  Wrapping in Arc satisfies the Clone bound while sharing
    /// the same underlying wallet across the clone and the AuthFetch instance.
    #[derive(Clone)]
    pub(super) struct ArcWallet(
        Arc<ProtoWallet>,
        Option<Arc<CertificateProbe>>,
        Arc<std::sync::atomic::AtomicUsize>,
    );

    /// One certificate the wallet lists, and a count of the proofs asked of
    /// it. A proof is counted, then refused.
    pub(super) struct CertificateProbe {
        certificate: Certificate,
        pub(super) proofs: std::sync::atomic::AtomicUsize,
    }

    impl ArcWallet {
        fn new() -> Self {
            let key = PrivateKey::from_random().expect("random key");
            ArcWallet(Arc::new(ProtoWallet::new(key)), None, Arc::default())
        }

        /// A wallet for a fixed private key (64 hex characters).
        pub(super) fn from_key_hex(key_hex: &str) -> Self {
            let key = PrivateKey::from_hex(key_hex).expect("private key hex");
            ArcWallet(Arc::new(ProtoWallet::new(key)), None, Arc::default())
        }

        /// How many signatures this wallet (or a clone) has made.
        pub(super) fn signatures(&self) -> usize {
            self.2.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// A wallet for a fixed key that holds `certificate` and counts the
        /// proofs asked of it.
        pub(super) fn holding(
            key_hex: &str,
            certificate: Certificate,
        ) -> (Self, Arc<CertificateProbe>) {
            let probe = Arc::new(CertificateProbe {
                certificate,
                proofs: Default::default(),
            });
            let mut wallet = Self::from_key_hex(key_hex);
            wallet.1 = Some(probe.clone());
            (wallet, probe)
        }
    }

    // Delegate every WalletInterface method to the inner ProtoWallet.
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
            self.2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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
            match &self.1 {
                Some(probe) => Ok(ListCertificatesResult {
                    total_certificates: 1,
                    certificates: vec![CertificateResult {
                        certificate: probe.certificate.clone(),
                        keyring: None,
                        verifier: None,
                    }],
                }),
                None => self.0.list_certificates(args, orig).await,
            }
        }
        async fn prove_certificate(
            &self,
            args: ProveCertificateArgs,
            orig: Option<&str>,
        ) -> Result<ProveCertificateResult, WalletError> {
            if let Some(probe) = &self.1 {
                probe
                    .proofs
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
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

    /// `new()` must trim leading/trailing whitespace from the host URL.
    #[tokio::test]
    async fn new_trims_host_url() {
        let wallet = ArcWallet::new();
        let client = MessageBoxClient::new(
            "https://example.com ".to_string(),
            wallet,
            None,
            Network::Mainnet,
        );
        assert_eq!(client.host(), "https://example.com");
    }

    /// `get_identity_key` returns a non-empty hex string.
    #[tokio::test]
    async fn get_identity_key_returns_non_empty_hex() {
        let wallet = ArcWallet::new();
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            Network::Mainnet,
        );
        let key = client.get_identity_key().await.expect("get_identity_key");
        assert!(!key.is_empty(), "identity key must be non-empty");
        assert!(
            key.chars().all(|c| c.is_ascii_hexdigit()),
            "identity key must be hex"
        );
    }

    /// `get_json` exists — compile check via type coercion to async fn pointer.
    ///
    /// We verify the method resolves without calling it (no live network needed).
    #[allow(dead_code)]
    fn get_json_compiles(client: &MessageBoxClient<ArcWallet>) {
        // If get_json does not exist or has wrong signature, this fn fails to compile.
        let _fut = client.get_json("https://example.com/test");
    }

    // -----------------------------------------------------------------------
    // Fix 2: Subscription registry tests
    // -----------------------------------------------------------------------

    /// Subscription registry starts empty on construction.
    #[tokio::test]
    async fn subscription_registry_starts_empty() {
        let wallet = ArcWallet::new();
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            Network::Mainnet,
        );
        let subs = lock_ids(&client.subscriptions);
        assert!(subs.is_empty(), "subscriptions must be empty on new client");
    }

    /// Subscription registry can be populated and queried directly.
    ///
    /// This exercises the same path as listen_for_live_messages inserting into
    /// the registry. Full reconnect replay requires a live Socket.IO server.
    #[tokio::test]
    async fn subscription_registry_insert_and_lookup() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let wallet = ArcWallet::new();
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet.clone(),
            None,
            Network::Mainnet,
        );
        let identity_key = client.get_identity_key().await.expect("identity key");

        // Simulate what listen_for_live_messages does: build room_id and insert callback.
        let room_id = format!("{identity_key}-test_inbox");
        let fired = Arc::new(AtomicBool::new(false));
        let fired_clone = fired.clone();
        let callback: Arc<dyn Fn(crate::types::AuthenticatedPeerMessage) + Send + Sync> =
            Arc::new(move |_msg| {
                fired_clone.store(true, Ordering::SeqCst);
            });

        lock_ids(&client.subscriptions)
            .entry(room_id.clone())
            .or_default()
            .push((1, callback.clone()));

        // Verify it was stored
        let subs = lock_ids(&client.subscriptions);
        assert!(subs.contains_key(&room_id), "room_id must be in registry");
        assert_eq!(subs.len(), 1, "registry must have exactly one entry");

        // Verify the stored callback is callable
        let cbs = subs.get(&room_id).cloned().expect("callbacks must exist");
        drop(subs);
        assert_eq!(cbs.len(), 1);
        (cbs[0].1)(crate::types::AuthenticatedPeerMessage {
            message_id: "test".to_string(),
            sender: "03sender".to_string(),
            recipient: identity_key.clone(),
            message_box: "test_inbox".to_string(),
            body: "hello".to_string(),
            authenticated_decrypt: true,
        });
        assert!(
            fired.load(Ordering::SeqCst),
            "callback must have been invoked"
        );
    }

    /// Subscription registry entry is removed when leave_room is called — compile check.
    ///
    /// Full removal requires ws_state to be Some (live connection). Here we verify
    /// the direct remove path on the registry in isolation.
    #[tokio::test]
    async fn subscription_registry_remove_on_leave() {
        let wallet = ArcWallet::new();
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            Network::Mainnet,
        );
        let identity_key = client.get_identity_key().await.expect("identity key");
        let room_id = format!("{identity_key}-inbox");

        // Insert a dummy callback
        let cb: Arc<dyn Fn(crate::types::AuthenticatedPeerMessage) + Send + Sync> =
            Arc::new(|_| {});
        lock_ids(&client.subscriptions)
            .entry(room_id.clone())
            .or_default()
            .push((1, cb));
        assert_eq!(lock_ids(&client.subscriptions).len(), 1, "inserted");

        // Remove it directly (simulates what leave_room does)
        lock_ids(&client.subscriptions).remove(&room_id);
        assert!(lock_ids(&client.subscriptions).is_empty(), "removed");
    }

    /// P0-4: `get_joined_rooms()` must never panic when called inside a Tokio async runtime.
    #[tokio::test]
    async fn get_joined_rooms_is_safe_inside_async_tokio_runtime() {
        let wallet = ArcWallet::new();
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            Network::Local,
        );
        lock_ids(&client.joined_rooms).insert("02abc-inbox".to_string());
        let rooms = client.get_joined_rooms();
        assert!(rooms.contains("02abc-inbox"));
    }

    /// P1-8 & P2-3: `disconnect_web_socket()` clears rooms, subscriptions, aborts poll tasks,
    /// and notifies `on_live_status` with `LiveConnectionState::Closed`.
    #[tokio::test]
    async fn disconnect_web_socket_clears_state_and_emits_closed_status() {
        let statuses = Arc::new(std::sync::Mutex::new(Vec::<LiveStatus>::new()));
        let statuses_clone = statuses.clone();
        let wallet = ArcWallet::new();
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            Network::Local,
        )
        .with_on_live_status(Arc::new(move |status| {
            statuses_clone.lock().unwrap().push(status);
        }));

        lock_ids(&client.joined_rooms).insert("02abc-inbox".to_string());
        let cb: SubscriptionCallback = Arc::new(|_| {});
        lock_ids(&client.subscriptions)
            .entry("02abc-inbox".to_string())
            .or_default()
            .push((1, cb));
        let poll_handle = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        lock_ids(&client.poll_tasks).insert(
            ("https://example.com".to_string(), "02abc-inbox".to_string()),
            poll_handle,
        );

        client.disconnect_web_socket().await.unwrap();

        assert!(client.get_joined_rooms().is_empty());
        assert!(lock_ids(&client.subscriptions).is_empty());
        assert!(lock_ids(&client.poll_tasks).is_empty());
        let recorded = statuses.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].state, LiveConnectionState::Closed);
        assert!(recorded[0].rooms.is_empty());
    }

    /// P1-5 / Issue #10: `init()` caches identity key without auto-anointing on-chain.
    #[tokio::test]
    async fn init_does_not_auto_anoint_on_chain() {
        let wallet = ArcWallet::new();
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            Network::Mainnet,
        );
        // Should succeed offline without attempting any overlay query or create_action.
        client.init(None).await.unwrap();
        assert!(client.init_once.get().is_some());
    }

    /// `check_status_error` returns Ok for success body.
    #[test]
    fn check_status_error_passes_success_body() {
        use super::check_status_error;
        let body = br#"{"status":"success","data":{}}"#;
        assert!(check_status_error(body).is_ok());
    }

    /// `check_status_error` returns Err for server error body.
    #[test]
    fn check_status_error_returns_err_for_error_body() {
        use super::check_status_error;
        let body = br#"{"status":"error","description":"permission denied"}"#;
        let err = check_status_error(body).unwrap_err();
        assert!(matches!(err, crate::error::MessageBoxError::Auth(_)));
        assert_eq!(err.to_string(), "auth error: permission denied");
    }

    /// `get_identity_key` returns the same value on a second call (OnceCell cache).
    #[tokio::test]
    async fn get_identity_key_caches_result() {
        let wallet = ArcWallet::new();
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            Network::Mainnet,
        );
        let key1 = client.get_identity_key().await.expect("first call");
        let key2 = client.get_identity_key().await.expect("second call");
        assert_eq!(key1, key2, "OnceCell must return the same value on re-call");
    }

    /// `init_once` field is of type `OnceCell<()>` — compile check.
    ///
    /// The init_once field must be retained so assert_initialized can be wired
    /// through it in Phase 5. This test verifies the field type and existence.
    #[test]
    fn test_init_compiles() {
        let wallet = ArcWallet::new();
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            wallet,
            None,
            Network::Mainnet,
        );
        // Verify the init_once field can be referenced and the public init() method exists.
        // If init_once were removed or its type changed, this compile-check fails.
        let _cell: &OnceCell<()> = &client.init_once;
        // Public init() must exist — verified by type resolution.
        // Verify init() exists and returns a Future — drop without awaiting.
        drop(client.init(None));
    }

    // -----------------------------------------------------------------------
    // BoundedIdSet tests
    // -----------------------------------------------------------------------

    /// BoundedIdSet rejects duplicate inserts.
    #[test]
    fn bounded_id_set_rejects_duplicates() {
        let mut set = super::BoundedIdSet::new(100);
        assert!(set.insert("a"), "first insert returns true");
        assert!(!set.insert("a"), "duplicate returns false");
        assert_eq!(set.len(), 1);
    }

    /// BoundedIdSet evicts oldest entries when at capacity.
    #[test]
    fn bounded_id_set_evicts_oldest() {
        let mut set = super::BoundedIdSet::new(3);
        set.insert("a");
        set.insert("b");
        set.insert("c");
        // At capacity — next insert should evict "a"
        assert!(set.insert("d"));
        assert!(!set.contains("a"), "oldest entry must be evicted");
        assert!(set.contains("b"));
        assert!(set.contains("c"));
        assert!(set.contains("d"));
        // "a" is now unknown — should be insertable again
        assert!(set.insert("a"), "evicted entry can be re-inserted");
    }

    /// BoundedIdSet panics on capacity=0.
    #[test]
    #[should_panic(expected = "capacity must be at least 1")]
    fn bounded_id_set_rejects_zero_capacity() {
        super::BoundedIdSet::new(0);
    }

    fn peer_msg(id: &str) -> crate::types::AuthenticatedPeerMessage {
        crate::types::AuthenticatedPeerMessage {
            message_id: id.to_string(),
            sender: "03sender".to_string(),
            recipient: "02recipient".to_string(),
            message_box: "inbox".to_string(),
            body: "body".to_string(),
            authenticated_decrypt: true,
        }
    }

    #[test]
    fn exactly_once_delivers_each_message_id_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let count = Arc::new(AtomicUsize::new(0));
        let c = count.clone();
        let inner: Arc<dyn Fn(crate::types::AuthenticatedPeerMessage) + Send + Sync> =
            Arc::new(move |_m| {
                c.fetch_add(1, Ordering::SeqCst);
            });
        let deduped = super::exactly_once(inner, no_acked_ids(), Arc::new(|_| {}));

        // Same id arriving on three "paths" (WS dispatcher, WS on_any, poll).
        deduped(peer_msg("m1"));
        deduped(peer_msg("m1"));
        deduped(peer_msg("m1"));
        // A distinct id still gets through.
        deduped(peer_msg("m2"));

        assert_eq!(count.load(Ordering::SeqCst), 2, "m1 once + m2 once");
    }

    fn no_acked_ids() -> Arc<std::sync::Mutex<super::AckLedger>> {
        Arc::new(std::sync::Mutex::new(super::AckLedger::new(16)))
    }

    /// A copy of an acknowledged id is acknowledged, never delivered. A copy
    /// of an id whose ack is still in flight is dropped: that ack deletes the
    /// row, and a re-ack racing it would make it miss. A repeat of an id the
    /// consumer has not acknowledged is only dropped, so its row stays.
    #[test]
    fn a_repeat_of_an_acknowledged_id_is_acknowledged_not_delivered() {
        let delivered = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let reacked = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let d = delivered.clone();
        let r = reacked.clone();
        let acked = no_acked_ids();
        let deduped = super::exactly_once(
            Arc::new(move |m: crate::types::AuthenticatedPeerMessage| {
                d.lock().unwrap().push(m.message_id)
            }),
            acked.clone(),
            Arc::new(move |id| r.lock().unwrap().push(id)),
        );

        deduped(peer_msg("held"));
        deduped(peer_msg("done"));
        // Acked from a list, never delivered here: dropped while in flight.
        let flying = super::AckInFlight::begin(&acked, &["listed".to_string()]);
        deduped(peer_msg("listed"));
        // A second ack of a held id is a repeat: one attempt, no grace.
        assert!(super::AckInFlight::begin(&acked, &["listed".to_string()]).repeat);
        drop(flying);
        drop(super::AckInFlight::begin(&acked, &["done".to_string()]));
        deduped(peer_msg("held"));
        deduped(peer_msg("done"));

        assert_eq!(*delivered.lock().unwrap(), ["held", "done"]);
        assert_eq!(*reacked.lock().unwrap(), ["done"]);
    }

    /// While the socket is connected the poll lists first thing, then once
    /// per reconnect, and otherwise only every `live_interval`, which is
    /// never under 1 s.
    #[test]
    fn a_connected_poll_lists_on_each_connect_then_every_interval() {
        let s = std::time::Duration::from_secs;
        let t0 = tokio::time::Instant::now();
        let mut cadence = super::PollCadence::new(s(15), 1);

        assert!(cadence.due(t0, Some(1)), "first thing");
        cadence.listed(t0, true, None);
        assert!(!cadence.due(t0 + s(14), Some(1)));
        assert!(cadence.due(t0 + s(15), Some(1)), "the safety net");
        cadence.listed(t0 + s(15), true, None);
        assert!(cadence.due(t0 + s(16), Some(2)), "a reconnect catches up");
        cadence.listed(t0 + s(16), true, None);
        assert!(!cadence.due(t0 + s(17), Some(2)), "once per reconnect");

        // An interval set to zero lists at most once a second.
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            ArcWallet::new(),
            None,
            Network::Local,
        )
        .with_poll_interval(std::time::Duration::ZERO);
        let mut cadence = super::PollCadence::new(client.poll_interval, 1);
        cadence.listed(t0, true, None);
        assert!(!cadence.due(t0 + std::time::Duration::from_millis(999), Some(1)));
        assert!(cadence.due(t0 + s(1), Some(1)));
    }

    /// Without a socket the poll backs off 1 s doubling to 8 s; it waits out
    /// a rate-limit refusal. One oversize list holds it 60 s, through a
    /// reconnect.
    #[test]
    fn a_poll_backs_off_offline_after_refusals_and_after_failures() {
        let s = std::time::Duration::from_secs;
        let just_before = |t: tokio::time::Instant| t - std::time::Duration::from_millis(1);
        let mut t = tokio::time::Instant::now();
        let mut cadence = super::PollCadence::new(s(15), 0);
        assert!(cadence.due(t, None));
        cadence.listed(t, false, None);
        for wait in [1, 2, 4, 8, 8] {
            assert!(!cadence.due(just_before(t + s(wait)), None), "{wait}s");
            t += s(wait);
            assert!(cadence.due(t, None), "{wait}s");
            cadence.listed(t, false, None);
        }

        let refused = MessageBoxError::rate_limited(s(30), None);
        cadence.listed(t, false, Some(&refused));
        assert!(!cadence.due(just_before(t + s(30)), None));
        t += s(30);
        assert!(cadence.due(t, None));

        let too_big = MessageBoxError::Validation("listMessages response too large".into());
        cadence.listed(t, true, Some(&too_big));
        assert!(!cadence.due(just_before(t + s(60)), Some(0)));
        assert!(!cadence.due(just_before(t + s(60)), Some(1)), "a reconnect");
        assert!(cadence.due(t + s(60), Some(1)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn exactly_once_is_safe_under_concurrent_delivery() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // The deduped callback is shared across the WS dispatcher, on_any, and
        // the poll task concurrently. Hammer the same ids from many tasks and
        // assert each id is delivered exactly once.
        let count = Arc::new(AtomicUsize::new(0));
        let c = count.clone();
        let inner: Arc<dyn Fn(crate::types::AuthenticatedPeerMessage) + Send + Sync> =
            Arc::new(move |_m| {
                c.fetch_add(1, Ordering::SeqCst);
            });
        let deduped = super::exactly_once(inner, no_acked_ids(), Arc::new(|_| {}));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let cb = deduped.clone();
            handles.push(tokio::spawn(async move {
                for i in 0..100 {
                    cb(peer_msg(&format!("m{i}")));
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        // 100 distinct ids, each delivered exactly once despite 8 racing tasks.
        assert_eq!(count.load(Ordering::SeqCst), 100);
    }

    /// A pinned client advertises only its own host: `init` or `anoint_host`
    /// naming another host is refused before the advertisement is built or
    /// signed. Its own
    /// host spelled another way is its own host.
    #[tokio::test]
    async fn a_pinned_client_advertises_no_other_host() {
        use crate::transport::scripted::RELAY_KEY;
        let wallet = ArcWallet::new();
        let pinned = MessageBoxClient::new(
            "https://relay.example".to_string(),
            wallet.clone(),
            None,
            Network::Mainnet,
        )
        .with_expected_relay_key(RELAY_KEY);

        let err = pinned
            .init(Some("https://other.example"))
            .await
            .expect_err("another host");
        assert!(
            matches!(&err, MessageBoxError::RelayHostRefused(r) if r.requested == "https://other.example"),
            "{err:?}"
        );
        assert_eq!(wallet.signatures(), 0, "no advertisement was signed");
        assert!(pinned.init_once.get().is_none());

        let err = pinned
            .anoint_host("https://other.example")
            .await
            .expect_err("another host");
        assert!(
            matches!(&err, MessageBoxError::RelayHostRefused(_)),
            "{err:?}"
        );
        assert_eq!(wallet.signatures(), 0, "no advertisement was signed");

        // init() validates the target host and completes without auto-anointing (#10).
        pinned
            .init(Some("HTTPS://Relay.Example:443"))
            .await
            .expect("the pinned host");
        assert_eq!(wallet.signatures(), 0, "init must not auto-anoint");

        // Explicit anoint_host is permitted for the pinned host and reaches PushDrop signing
        // (ProtoWallet then fails at create_action).
        let _ = pinned.anoint_host("HTTPS://Relay.Example:443").await;
        assert!(
            wallet.signatures() > 0,
            "explicit anoint_host signed the advertisement"
        );
    }

    #[test]
    fn try_new_rejects_invalid_host() {
        let wallet = ArcWallet::new();
        assert!(MessageBoxClient::try_new(
            "ftp://example.com".to_string(),
            wallet.clone(),
            None,
            Network::Mainnet,
        )
        .is_err());
        assert!(MessageBoxClient::try_new(
            "https://user:pass@example.com".to_string(),
            wallet.clone(),
            None,
            Network::Mainnet,
        )
        .is_err());
        let client = MessageBoxClient::try_new(
            "HTTPS://Example.COM:443/".to_string(),
            wallet,
            None,
            Network::Mainnet,
        )
        .expect("valid host");
        assert_eq!(client.host(), "https://example.com");
    }

    #[tokio::test]
    async fn drop_aborts_background_tasks() {
        let (sup_tx, sup_rx) = tokio::sync::oneshot::channel::<()>();
        let (poll_tx, poll_rx) = tokio::sync::oneshot::channel::<()>();
        let (live_tx, live_rx) = tokio::sync::oneshot::channel::<()>();

        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            ArcWallet::new(),
            None,
            Network::Local,
        );
        *lock_ids(&client.reconnect_supervisor) = Some(tokio::spawn(async move {
            let _guard = sup_tx;
            tokio::time::sleep(Duration::from_secs(60)).await;
        }));
        lock_ids(&client.poll_tasks).insert(
            ("https://example.com".to_string(), "room-1".to_string()),
            tokio::spawn(async move {
                let _guard = poll_tx;
                tokio::time::sleep(Duration::from_secs(60)).await;
            }),
        );
        client.register_live_request_task(
            "https://example.com".to_string(),
            "room-1".to_string(),
            tokio::spawn(async move {
                let _guard = live_tx;
                tokio::time::sleep(Duration::from_secs(60)).await;
            }),
        );

        drop(client);

        // When aborted, all three tasks drop their oneshot senders immediately.
        tokio::time::timeout(Duration::from_secs(2), async {
            assert!(sup_rx.await.is_err(), "supervisor task must be aborted");
            assert!(poll_rx.await.is_err(), "poll task must be aborted");
            assert!(live_rx.await.is_err(), "live request task must be aborted");
        })
        .await
        .expect("Drop must abort background tasks promptly");
    }

    #[tokio::test]
    async fn oversized_live_send_rejected_before_ws() {
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            ArcWallet::new(),
            None,
            Network::Local,
        );
        let huge_body = "x".repeat(crate::http_ops::MAX_MESSAGE_BODY_BYTES + 1);
        let err = client
            .send_live_message(
                "020000000000000000000000000000000000000000000000000000000000000001",
                "inbox",
                &huge_body,
                true,
                false,
                Some("oversized-1"),
                Some("https://example.com"),
            )
            .await
            .expect_err("oversized live body must be rejected");
        assert!(matches!(err, MessageBoxError::Validation(_)), "{err:?}");
    }

    // -----------------------------------------------------------------------
    // Memory-leak & cloud-RAM regression tests (F-02, F-04, F-05, F-08, F-09, F-10)
    // -----------------------------------------------------------------------

    /// F-02 & P0-3: `disconnect_web_socket()` breaks subscription cycles while
    /// preserving `on_live_status` and `certificate_provider` for subsequent
    /// reconnects; `clear_callbacks()` breaks the remaining callback cycles so
    /// `Weak::strong_count() == 0`.
    #[tokio::test]
    async fn disconnect_web_socket_preserves_callbacks_and_clear_callbacks_breaks_cycles() {
        let cycle_slot: Arc<OnceLock<Arc<MessageBoxClient<ArcWallet>>>> = Arc::new(OnceLock::new());
        let status_slot = cycle_slot.clone();
        let cert_slot = cycle_slot.clone();
        let sub_slot = cycle_slot.clone();

        let client = Arc::new(
            MessageBoxClient::new(
                "https://example.com".to_string(),
                ArcWallet::new(),
                None,
                Network::Local,
            )
            .with_on_live_status(Arc::new(move |_status| {
                let _ = status_slot.get();
            }))
            .with_certificate_provider(Arc::new(move |_verifier, _req| {
                let slot = cert_slot.clone();
                Box::pin(async move {
                    let _ = slot.get();
                    Ok(Vec::new())
                })
            })),
        );

        // Form a real Arc<MessageBoxClient> cycle through all three callback slots.
        cycle_slot
            .set(Arc::clone(&client))
            .ok()
            .expect("set cycle slot");
        lock_ids(&client.subscriptions)
            .entry("02abc-inbox".to_string())
            .or_default()
            .push((
                1,
                Arc::new(move |_msg| {
                    let _ = sub_slot.get();
                }),
            ));

        let weak = Arc::downgrade(&client);
        // Drop our external OnceLock handle; only the callbacks hold `cycle_slot` now.
        drop(cycle_slot);
        assert!(
            weak.strong_count() >= 2,
            "cycle must exist before disconnect"
        );

        client.disconnect_web_socket().await.expect("disconnect");
        assert!(
            lock_ids(&client.subscriptions).is_empty(),
            "disconnect must clear subscriptions"
        );
        assert!(
            lock_ids(&client.on_live_status).is_some(),
            "disconnect must preserve on_live_status for subsequent reconnects"
        );
        assert!(
            lock_ids(&client.certificate_provider).is_some(),
            "disconnect must preserve certificate_provider for subsequent reconnects"
        );

        client.clear_callbacks();
        drop(client);

        assert_eq!(
            weak.strong_count(),
            0,
            "clear_callbacks must break all Arc<MessageBoxClient> callback cycles"
        );
    }

    /// P0-3: a stale session epoch cannot emit `Live` after `disconnect_web_socket()`
    /// bumps `ws_session_epoch` and emits `Closed`.
    #[tokio::test]
    async fn stale_session_epoch_cannot_emit_live_after_disconnect() {
        let statuses = Arc::new(std::sync::Mutex::new(Vec::<LiveConnectionState>::new()));
        let statuses_clone = statuses.clone();
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            ArcWallet::new(),
            None,
            Network::Local,
        )
        .with_on_live_status(Arc::new(move |status| {
            statuses_clone.lock().unwrap().push(status.state);
        }));

        let stale_epoch = client.ws_session_epoch.load(Ordering::Acquire);
        client.disconnect_web_socket().await.expect("disconnect");

        // Even if reconnect_active were flipped back on in a new session, the
        // old session's epoch must never emit a stale Live event.
        emit_live_status_if_active(
            &client.on_live_status,
            LiveConnectionState::Live,
            &client.joined_rooms,
            &client.reconnect_active,
            &client.ws_session_epoch,
            stale_epoch,
            None,
        );
        client.reconnect_active.store(true, Ordering::Release);
        emit_live_status_if_active(
            &client.on_live_status,
            LiveConnectionState::Live,
            &client.joined_rooms,
            &client.reconnect_active,
            &client.ws_session_epoch,
            stale_epoch,
            None,
        );

        assert_eq!(
            statuses.lock().unwrap().as_slice(),
            &[LiveConnectionState::Closed],
            "stale epoch must not emit Live after Closed"
        );
    }

    /// P1-1: after `ReackQueue::stop()`, late `enqueue()` calls do not respawn
    /// an orphan background worker until `resume()` is called.
    #[tokio::test]
    async fn reack_queue_stop_prevents_worker_respawn_until_resume() {
        let client = MessageBoxClient::new(
            "https://relay.example".to_string(),
            ArcWallet::new(),
            None,
            Network::Local,
        );
        client.reack.stop();
        client
            .reack
            .enqueue("https://relay.example".to_string(), "late-id".to_string());
        {
            let state = lock_ids(&client.reack.state);
            assert!(
                state.worker.is_none(),
                "stopped ReackQueue must not spawn a worker"
            );
            assert!(
                state.queued.is_empty(),
                "stopped ReackQueue must not enqueue late IDs"
            );
        }
    }

    /// P1-10: `with_listener_dedup_capacity` configures the per-listener dedup window.
    #[test]
    fn with_listener_dedup_capacity_respects_custom_window() {
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            ArcWallet::new(),
            None,
            Network::Local,
        )
        .with_listener_dedup_capacity(4);
        assert_eq!(client.listener_dedup_capacity, 4);

        let delivered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let d = delivered.clone();
        let acked = Arc::new(std::sync::Mutex::new(AckLedger::new(16)));
        let cb = exactly_once_with_capacity(
            Arc::new(move |_| {
                d.fetch_add(1, Ordering::SeqCst);
            }),
            acked,
            Arc::new(|_| {}),
            2,
        );
        cb(peer_msg("m1"));
        cb(peer_msg("m1")); // suppressed within window of 2
        cb(peer_msg("m2"));
        cb(peer_msg("m3")); // evicts m1
        cb(peer_msg("m1")); // delivered again after eviction
        assert_eq!(delivered.load(Ordering::SeqCst), 4);
    }

    /// F-04: `ReackQueue` deduplicates and batches a storm of duplicate acked
    /// message IDs through a single bounded worker instead of spawning one task
    /// per duplicate, and `disconnect_web_socket()` aborts the worker cleanly.
    #[tokio::test]
    async fn reack_queue_deduplicates_and_batches_storm() {
        use crate::transport::scripted::ScriptedTransport;
        use serde_json::json;

        let transport = ScriptedTransport::new();
        for _ in 0..16 {
            transport.push(200, &[], json!({ "status": "success" }));
        }
        let client = MessageBoxClient::new(
            "https://relay.example".to_string(),
            ArcWallet::new(),
            None,
            Network::Local,
        )
        .with_transport(transport.clone());

        // Enqueue 500 re-acks across only 85 distinct IDs (heavy duplication storm).
        for round in 0..5 {
            for i in 0..80 {
                client
                    .reack
                    .enqueue("https://relay.example".to_string(), format!("dup-{i}"));
            }
            // Extra burst of identical ID in the same batch.
            for _ in 0..20 {
                client
                    .reack
                    .enqueue("https://relay.example".to_string(), format!("hot-{round}"));
            }
        }

        // Wait for the single worker to drain all queued batches.
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let pending_empty = lock_ids(&client.reack.state).queued.is_empty();
                let sent_count = transport.sent().len();
                if pending_empty && sent_count >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("reack worker must drain promptly");

        let sent = transport.sent();
        assert!(
            sent.len() <= 10,
            "500 re-ack triggers must coalesce into a handful of batched requests, got {}",
            sent.len()
        );
        assert!(
            sent.iter()
                .all(|req| req.url.ends_with("/acknowledgeMessage")),
            "all requests must target /acknowledgeMessage"
        );

        // disconnect_web_socket must stop the re-ack worker cleanly.
        client.disconnect_web_socket().await.expect("disconnect");
        assert!(
            lock_ids(&client.reack.state).worker.is_none(),
            "reack worker handle must be cleared on disconnect"
        );
    }

    /// F-05: `leave_room` aborts live request tasks belonging to the left room
    /// without disturbing tasks registered for other rooms.
    #[tokio::test]
    async fn leave_room_aborts_live_request_tasks_for_room_only() {
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            ArcWallet::new(),
            None,
            Network::Local,
        );
        let id_key = client.get_identity_key().await.expect("identity key");
        let room_a = format!("{id_key}-payment_requests");
        let room_b = format!("{id_key}-other_box");

        let (tx_a, rx_a) = tokio::sync::oneshot::channel::<()>();
        let (tx_b, mut rx_b) = tokio::sync::oneshot::channel::<()>();

        client.register_live_request_task(
            "https://example.com".to_string(),
            room_a,
            tokio::spawn(async move {
                let _guard = tx_a;
                tokio::time::sleep(Duration::from_secs(60)).await;
            }),
        );
        client.register_live_request_task(
            "https://example.com".to_string(),
            room_b,
            tokio::spawn(async move {
                let _guard = tx_b;
                tokio::time::sleep(Duration::from_secs(60)).await;
            }),
        );

        client
            .leave_room("payment_requests", None)
            .await
            .expect("leave_room");

        // Room A's live request task must abort immediately; Room B must stay alive.
        tokio::time::timeout(Duration::from_secs(2), async {
            assert!(rx_a.await.is_err(), "room A task must be aborted");
        })
        .await
        .expect("abort timeout");
        assert!(
            matches!(
                rx_b.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ),
            "room B task must remain alive"
        );

        client.disconnect_web_socket().await.expect("disconnect");
        assert!(rx_b.await.is_err(), "disconnect must abort remaining tasks");
    }

    /// F-08: `MessageBoxClient::new` must NOT eagerly initialize the overlay
    /// `LookupResolver` or `TopicBroadcaster` (avoids ~200-400 KiB of unused
    /// reqwest/TLS/SHIP state per client).
    #[test]
    fn overlay_clients_are_lazily_initialized() {
        let client = MessageBoxClient::new(
            "https://example.com".to_string(),
            ArcWallet::new(),
            None,
            Network::Mainnet,
        );
        assert!(
            client.lookup_resolver.get().is_none(),
            "LookupResolver must be initialized lazily on first overlay lookup"
        );
        assert!(
            !client.topic_broadcaster.initialized(),
            "TopicBroadcaster must be initialized lazily on first overlay broadcast"
        );
    }

    /// F-09: `HostResolutionCache` shrinks its backing HashMap capacity after
    /// churn/invalidation and `clear()`.
    #[test]
    fn host_resolution_cache_shrinks_after_churn() {
        let cache = HostResolutionCache::new();
        for i in 0..200 {
            cache.insert(format!("02{i:064x}"), Some(format!("https://h{i}.example")));
        }
        let peak_cap = cache.capacity();
        assert!(peak_cap >= 200, "peak capacity {peak_cap} should cover 200");

        for i in 0..200 {
            cache.invalidate(&format!("02{i:064x}"));
        }
        assert_eq!(cache.len(), 0);
        let shrunk_cap = cache.capacity();
        assert!(
            shrunk_cap < peak_cap,
            "capacity must shrink after draining (peak={peak_cap}, now={shrunk_cap})"
        );

        for i in 0..100 {
            cache.insert(format!("03{i:064x}"), Some(format!("https://r{i}.example")));
        }
        cache.clear();
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.capacity(), 0, "clear() must shrink capacity to 0");
    }

    /// F-09 & F-10: `BoundedIdSet` shares a single `Arc<str>` allocation
    /// between `set` and `order` (zero duplicate String per entry), and
    /// `clear()` releases backing storage.
    #[test]
    fn bounded_id_set_shares_arc_and_clear_shrinks() {
        let mut set = BoundedIdSet::new(512);
        for i in 0..512 {
            assert!(set.insert(format!("msg-{i:04}")));
        }
        let front = set.order.front().expect("non-empty");
        assert_eq!(
            Arc::strong_count(front),
            2,
            "each ID must be shared via Arc<str> between set and order"
        );
        set.clear();
        assert_eq!(set.len(), 0);
        assert_eq!(set.set.capacity(), 0);
        assert_eq!(set.order.capacity(), 0);
    }

    /// F-10: `poll_list_messages` enforces `MAX_LIST_MESSAGE_BODY_BYTES`
    /// identically to `list_messages_from_host`, replacing oversized bodies
    /// with `OVERSIZED_MESSAGE_BODY` and `authenticated_decrypt: false`.
    #[tokio::test]
    async fn poll_list_messages_caps_oversized_body_without_decrypt() {
        use crate::transport::scripted::ScriptedTransport;
        use serde_json::json;

        let transport = ScriptedTransport::new();
        let oversized = "a".repeat(crate::http_ops::MAX_LIST_MESSAGE_BODY_BYTES + 1);
        transport.push(
            200,
            &[],
            json!({
                "status": "success",
                "messages": [
                    {
                        "messageId": "big-1",
                        "body": oversized,
                        "sender": "03sender"
                    },
                    {
                        "messageId": "ok-1",
                        "body": "{\"message\":\"hello\"}",
                        "sender": "03sender"
                    }
                ]
            }),
        );

        let wallet = ArcWallet::new();
        let client = MessageBoxClient::new(
            "https://relay.example".to_string(),
            wallet.clone(),
            None,
            Network::Local,
        )
        .with_transport(transport);

        let msgs = poll_list_messages(
            &client.http,
            "https://relay.example",
            "inbox",
            "02me",
            &wallet,
            None,
        )
        .await
        .expect("poll_list_messages");

        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].message_id, "big-1");
        assert_eq!(msgs[0].body, crate::http_ops::OVERSIZED_MESSAGE_BODY);
        assert!(!msgs[0].authenticated_decrypt);
        assert_eq!(msgs[1].message_id, "ok-1");
        assert_eq!(msgs[1].body, "hello");
        assert!(!msgs[1].authenticated_decrypt);
    }
}
