//! The client's WebSocket guards against a real relay socket: authsocket's own
//! server (socketioxide behind axum) on a loopback port, as authsocket's
//! end-to-end tests boot it. The server stands in for the relay: it runs the
//! BRC-103 handshake and the joinRoom rule, records each `sendMessage` and
//! acks it, or refuses it for the rate limit, the way the relay does.
//!
//! The pinned HTTP handshake runs against a stand-in for the relay's
//! `/.well-known/auth` door: an SDK `Peer` behind axum.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use authsocket::peer_session::VerifiedEvent;
use authsocket::server::{
    AuthSocketServer, CertificateAuthorizationDecision, SharedAuthSocketServer,
};
use authsocket::server_io::{attach, emit_signed_to_socket, AppDispatcher};
use bsv::auth::certificates::master::default_get_revocation_outpoint;
use bsv::auth::certificates::{MasterCertificate, VerifiableCertificate};
use bsv::auth::peer::Peer;
use bsv::auth::transports::Transport;
use bsv::auth::types::{AuthMessage, MessageType, RequestedCertificateSet};
use bsv::auth::AuthError;
use bsv::primitives::private_key::PrivateKey;
use bsv::primitives::public_key::PublicKey;
use bsv::services::overlay_tools::Network;
use bsv::wallet::interfaces::{CertificateType, GetPublicKeyArgs, SerialNumber, WalletInterface};
use bsv::wallet::proto_wallet::ProtoWallet;
use serde_json::{json, Value};
use socketioxide::extract::SocketRef;
use socketioxide::SocketIo;
use tokio::sync::mpsc;

use super::tests::ArcWallet;
use super::{reconnect_ws, MessageBoxClient};
use crate::delivery::DeliveryMode;
use crate::error::MessageBoxError;
use crate::transport::scripted::ScriptedTransport;
use crate::types::{WsSendMessageData, WsSendMessagePayload};
use crate::websocket::CertificateProvider;

const SERVER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000011";
const CLIENT_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000022";
const OTHER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000033";

/// How long a negative check waits for something that should not arrive.
const SETTLE: Duration = Duration::from_millis(300);

async fn identity_of(key_hex: &str) -> String {
    ProtoWallet::new(PrivateKey::from_hex(key_hex).expect("key"))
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
        .expect("identity")
        .public_key
        .to_der_hex()
}

/// Fail the test instead of hanging when the socket never answers.
async fn within<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), work)
        .await
        .expect("timed out")
}

fn client(url: &str) -> MessageBoxClient<ArcWallet> {
    MessageBoxClient::new(
        url.to_string(),
        ArcWallet::from_key_hex(CLIENT_KEY),
        None,
        Network::Local,
    )
}

/// How the loopback relay answers a live send.
enum Answer {
    /// `sendMessageAck-{roomId}`, as the relay does for an accepted send.
    Ack,
    /// `messageFailed` with this body, as the relay does over its rate limit.
    Refuse(Value),
    /// Nothing.
    Silent,
}

/// Records every `sendMessage` and answers it as `answer` says.
struct AckSends {
    sends: mpsc::UnboundedSender<Value>,
    answer: Answer,
}

#[async_trait::async_trait]
impl AppDispatcher<ProtoWallet> for AckSends {
    async fn dispatch(
        &self,
        _io: &SocketIo,
        server: &AuthSocketServer<ProtoWallet>,
        socket: &SocketRef,
        event: VerifiedEvent,
    ) {
        if event.event_name != "sendMessage" {
            return;
        }
        let room = event.data["roomId"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let ack = json!({ "status": "success", "messageId": event.data["message"]["messageId"] });
        let _ = self.sends.send(event.data);
        let (event, answer) = match &self.answer {
            Answer::Ack => (format!("sendMessageAck-{room}"), &ack),
            Answer::Refuse(refusal) => ("messageFailed".to_string(), refusal),
            Answer::Silent => return,
        };
        emit_signed_to_socket(socket, server, &event, answer).await;
    }
}

struct Relay {
    url: String,
    core: SharedAuthSocketServer<ProtoWallet>,
    io: SocketIo,
    sends: mpsc::UnboundedReceiver<Value>,
}

impl Relay {
    /// Serve `core` on an ephemeral loopback port, proving `SERVER_KEY`.
    async fn boot(core: AuthSocketServer<ProtoWallet>) -> Self {
        Self::boot_answering(core, Answer::Ack).await
    }

    /// [`boot`](Self::boot), answering every send as `answer` says.
    async fn boot_answering(core: AuthSocketServer<ProtoWallet>, answer: Answer) -> Self {
        let core = Arc::new(core);
        let (layer, io) = SocketIo::new_layer();
        let (sends_tx, sends) = mpsc::unbounded_channel();
        attach(
            &io,
            core.clone(),
            || {
                Ok(ProtoWallet::new(
                    PrivateKey::from_hex(SERVER_KEY).expect("server key"),
                ))
            },
            Arc::new(AckSends {
                sends: sends_tx,
                answer,
            }),
        );
        let app = axum::Router::new().layer(layer);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        Relay {
            url: format!("http://{addr}"),
            core,
            io,
            sends,
        }
    }

    /// Wait until the server has admitted a socket to `room`.
    async fn wait_for_member(&self, room: &str) {
        within(async {
            while self.core.room_members(room).is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }

    /// The next send the relay has recorded, after giving a stray one time
    /// to land.
    async fn settled_send(&mut self) -> Option<Value> {
        tokio::time::sleep(SETTLE).await;
        self.sends.try_recv().ok()
    }

    /// Push a signed `sendMessage-{room}` event to every socket currently
    /// admitted to `room`.
    async fn push_to_room(&self, room: &str, message_id: &str, sender: &str, body: &str) {
        let payload = json!({
            "messageId": message_id,
            "sender": sender,
            "body": body,
        });
        let event = format!("sendMessage-{room}");
        let members = self.core.room_members(room);
        for socket in self.io.sockets().expect("sockets") {
            if members.contains(&socket.id.to_string()) {
                emit_signed_to_socket(&socket, &self.core, &event, &payload).await;
            }
        }
    }
}

/// A client pinned to another key refuses the relay that proves `SERVER_KEY`
/// and never joins a room on it. Pinned to `SERVER_KEY`, it joins.
#[tokio::test]
async fn ws_pin_refuses_a_relay_that_proves_another_key() {
    let relay = Relay::boot(AuthSocketServer::new()).await;
    let server_key = identity_of(SERVER_KEY).await;
    let room = format!("{}-inbox", identity_of(CLIENT_KEY).await);

    let pinned_elsewhere = client(&relay.url).with_expected_relay_key(identity_of(OTHER_KEY).await);
    match within(pinned_elsewhere.join_room("inbox")).await {
        Err(MessageBoxError::RelayIdentityMismatch(m)) => {
            assert_eq!(m.observed.as_deref(), Some(server_key.as_str()));
        }
        other => panic!("expected RelayIdentityMismatch, got {other:?}"),
    }
    // joinRoom is fire-and-forget: give a stray one time to land.
    tokio::time::sleep(SETTLE).await;
    assert!(
        relay.core.room_members(&room).is_empty(),
        "the refused relay admitted a joinRoom"
    );

    let pinned_here = client(&relay.url).with_expected_relay_key(&server_key);
    within(pinned_here.join_room("inbox"))
        .await
        .expect("pinned to the key the relay proves");
    relay.wait_for_member(&room).await;
    pinned_here
        .disconnect_web_socket()
        .await
        .expect("disconnect");
}

/// A live send to a mixed-case recipient key reaches the relay with the key
/// lowercased, in the room id and in the message.
#[tokio::test]
async fn ws_send_lowercases_the_recipient() {
    let mut relay = Relay::boot(AuthSocketServer::new()).await;
    let recipient = identity_of(OTHER_KEY).await;
    let sender = client(&relay.url);

    let mode = within(sender.send_live_message(
        &recipient.to_ascii_uppercase(),
        "inbox",
        "hello",
        true,
        false,
        Some("id-upper"),
        Some(&relay.url),
    ))
    .await
    .expect("live send");
    assert!(matches!(mode, DeliveryMode::Live { .. }), "{mode:?}");

    let sent = relay.sends.try_recv().expect("the relay saw the send");
    assert_eq!(sent["roomId"], format!("{recipient}-inbox"));
    assert_eq!(sent["message"]["recipient"], recipient);
    sender.disconnect_web_socket().await.expect("disconnect");
}

/// A pinned live send whose socket meets a relay that proves another key
/// ends with the mismatch and sends nothing over HTTP.
#[tokio::test]
async fn a_pinned_live_send_stops_at_a_relay_that_proves_another_key() {
    let mut relay = Relay::boot(AuthSocketServer::new()).await;
    let http = ScriptedTransport::new();
    let sender = client(&relay.url)
        .with_expected_relay_key(identity_of(OTHER_KEY).await)
        .with_transport(http.clone());

    let result = within(sender.send_live_message(
        &identity_of(OTHER_KEY).await,
        "inbox",
        "hello",
        true,
        false,
        Some("id-pinned"),
        Some(&relay.url),
    ))
    .await;
    assert!(
        matches!(result, Err(MessageBoxError::RelayIdentityMismatch(_))),
        "{result:?}"
    );
    assert!(
        http.sent().is_empty(),
        "resent over HTTP: {:?}",
        http.sent()
    );
    assert!(relay.settled_send().await.is_none(), "emitted to the relay");
}

/// A pinned client with its socket open at its own relay connects to and
/// sends to no other host: a call that names one is refused, and nothing
/// goes out on the open socket or over HTTP. Its own host spelled another
/// way is its own host, dialed as configured.
#[tokio::test]
async fn a_pinned_client_uses_no_socket_for_another_host() {
    let mut relay = Relay::boot(AuthSocketServer::new()).await;
    let http = ScriptedTransport::new();
    let sender = client(&relay.url)
        .with_expected_relay_key(identity_of(SERVER_KEY).await)
        .with_transport(http.clone());
    let spelled = format!("{}/", relay.url.to_ascii_uppercase());
    within(sender.initialize_connection(Some(&spelled)))
        .await
        .expect("the pinned relay");
    let dialed = sender
        .ws_state
        .lock()
        .await
        .as_ref()
        .map(|ws| ws.url().to_string());
    assert_eq!(dialed.as_deref(), Some(relay.url.as_str()));

    let other = "http://127.0.0.1:9";
    let connected = within(sender.initialize_connection(Some(other))).await;
    assert!(
        matches!(connected, Err(MessageBoxError::RelayHostRefused(_))),
        "{connected:?}"
    );
    let sent = within(sender.send_live_message(
        &identity_of(OTHER_KEY).await,
        "inbox",
        "hello",
        true,
        false,
        Some("id-elsewhere"),
        Some(other),
    ))
    .await;
    assert!(
        matches!(sent, Err(MessageBoxError::RelayHostRefused(_))),
        "{sent:?}"
    );
    assert!(http.sent().is_empty(), "sent over HTTP: {:?}", http.sent());
    assert!(
        relay.settled_send().await.is_none(),
        "sent on the pinned socket"
    );
    sender.disconnect_web_socket().await.expect("disconnect");
}

/// A live send first waits out a known rate-limit hold on the relay. When
/// the hold outlasts the rate-limit wait it returns `RateLimited` and emits
/// nothing.
#[tokio::test]
async fn ws_send_emits_nothing_while_the_relay_is_held() {
    let mut relay = Relay::boot(AuthSocketServer::new()).await;
    let recipient = identity_of(OTHER_KEY).await;
    let sender = client(&relay.url).with_rate_limit_wait(Duration::ZERO);
    sender.http.hold_for_rate_limit(
        &relay.url,
        &MessageBoxError::rate_limited(Duration::from_secs(60), None),
    );

    let result = within(sender.send_live_message(
        &recipient,
        "inbox",
        "hello",
        true,
        false,
        Some("id-held"),
        Some(&relay.url),
    ))
    .await;
    assert!(
        matches!(result, Err(MessageBoxError::RateLimited(_))),
        "{result:?}"
    );
    assert!(
        relay.settled_send().await.is_none(),
        "a held send reached the relay"
    );
    sender.disconnect_web_socket().await.expect("disconnect");
}

/// One live send waits on the rate limit until one deadline. The send first
/// waits out a 1 s hold; the relay then refuses it for 1 s more, which ends
/// past the send's 1.5 s deadline, so the HTTP fallback is not sent and the
/// send is `RateLimited`. A fallback with a fresh deadline would wait and send.
#[tokio::test]
async fn a_live_send_and_its_fallback_share_one_rate_deadline() {
    let mut relay = Relay::boot_answering(
        AuthSocketServer::new(),
        Answer::Refuse(json!({ "reason": "rate_limited", "retry_after": 1 })),
    )
    .await;
    let http = ScriptedTransport::new();
    let sender = client(&relay.url)
        .with_rate_limit_wait(Duration::from_millis(1500))
        .with_transport(http.clone());
    let held = MessageBoxError::rate_limited(Duration::from_secs(1), None);
    sender.http.hold_for_rate_limit(&relay.url, &held);

    let result = within(sender.send_live_message(
        &identity_of(OTHER_KEY).await,
        "inbox",
        "hello",
        true,
        false,
        Some("id-deadline"),
        Some(&relay.url),
    ))
    .await;
    assert!(
        matches!(result, Err(MessageBoxError::RateLimited(_))),
        "{result:?}"
    );
    assert!(
        relay.settled_send().await.is_some(),
        "the live send was emitted"
    );
    assert!(http.sent().is_empty(), "sent over HTTP: {:?}", http.sent());
    sender.disconnect_web_socket().await.expect("disconnect");
}

/// P1-3: A socket open to one relay MUST NOT be used for a live send that
/// explicitly targets a different `override_host` (routing directly via HTTP
/// instead of leaking metadata/ciphertext onto the wrong relay). For live sends
/// targeting the socket's own relay, a rate refusal holds that relay and stops
/// the next live send before it reaches the socket.
#[tokio::test]
async fn a_live_send_spends_the_budget_of_the_relay_its_socket_serves() {
    let mut relay = Relay::boot_answering(
        AuthSocketServer::new(),
        Answer::Refuse(json!({ "reason": "rate_limited", "retry_after": 30 })),
    )
    .await;
    let other = "http://127.0.0.1:9";
    let http = ScriptedTransport::new();
    // 1st HTTP call: direct persisted route to `other` (bypasses `relay` socket).
    http.push(
        200,
        &[],
        json!({"status":"success","message":"sent","results":[{"messageId":"id-other"}]}),
    );
    // 2nd HTTP call: fallback to `relay.url` after `relay` refuses over WS.
    http.push(
        200,
        &[],
        json!({"status":"success","message":"sent","results":[{"messageId":"id-a"}]}),
    );
    let sender = client(&relay.url)
        .with_rate_limit_wait(Duration::ZERO)
        .with_transport(http.clone());
    within(sender.initialize_connection(None))
        .await
        .expect("socket at the relay");
    let recipient = identity_of(OTHER_KEY).await;

    // Different `override_host` MUST NOT touch `relay`'s socket.
    let to_other = within(sender.send_live_message(
        &recipient,
        "inbox",
        "hello-other",
        true,
        false,
        Some("id-other"),
        Some(other),
    ))
    .await;
    assert!(
        matches!(to_other, Ok(DeliveryMode::Persisted { .. })),
        "{to_other:?}"
    );
    assert!(
        relay.settled_send().await.is_none(),
        "live send targeting a different override_host must not emit onto relay's socket"
    );
    assert_eq!(http.sent().len(), 1);
    assert!(http.sent()[0].url.starts_with(other));

    // Same-host live send hits `relay`'s socket, gets refused with `rate_limited`,
    // holds `relay.url`, so with `rate_limit_wait == 0` even the HTTP fallback
    // on `relay.url` immediately fails with `RateLimited` without hitting HTTP.
    let relay_url = relay.url.clone();
    let send_same = |id| {
        sender.send_live_message(
            &recipient,
            "inbox",
            "hello",
            true,
            false,
            Some(id),
            Some(relay_url.as_str()),
        )
    };
    let first = within(send_same("id-a")).await;
    assert!(
        matches!(first, Err(MessageBoxError::RateLimited(_))),
        "{first:?}"
    );
    assert!(relay.settled_send().await.is_some(), "sent on the socket");
    let now = tokio::time::Instant::now();
    assert!(
        sender
            .http
            .wait_for_rate_limit(&relay.url, now)
            .await
            .is_err(),
        "the socket's relay is held"
    );

    // Subsequent live send to `relay.url` is blocked by the rate gate before emitting.
    let second = within(send_same("id-b")).await;
    assert!(
        matches!(second, Err(MessageBoxError::RateLimited(_))),
        "{second:?}"
    );
    assert!(relay.settled_send().await.is_none(), "sent to a held relay");
    assert_eq!(http.sent().len(), 1, "{:?}", http.sent());
    sender.disconnect_web_socket().await.expect("disconnect");
}

/// Two live sends on a client with no socket open one socket between them,
/// and the relay acks both on it.
#[tokio::test]
async fn concurrent_live_sends_open_one_socket() {
    let relay = Relay::boot(AuthSocketServer::new()).await;
    let recipient = identity_of(OTHER_KEY).await;
    let sender = client(&relay.url);
    let send = |id| {
        sender.send_live_message(
            &recipient,
            "inbox",
            "hello",
            true,
            false,
            Some(id),
            Some(&relay.url),
        )
    };

    let (a, b) = within(async { tokio::join!(send("id-a"), send("id-b")) }).await;
    for mode in [a, b] {
        assert!(matches!(mode, Ok(DeliveryMode::Live { .. })), "{mode:?}");
    }
    assert_eq!(sender.ws_connections.load(Ordering::Acquire), 1);
    tokio::time::sleep(SETTLE).await;
    assert_eq!(relay.io.sockets().expect("sockets").len(), 1);
    sender.disconnect_web_socket().await.expect("disconnect");
}

/// A reconnect that replaces a dead socket fails the sends still waiting on
/// it at once: no answer can reach them there, and each should take its
/// HTTP fallback now, not after its ack timeout.
#[tokio::test]
async fn a_reconnect_fails_the_sends_waiting_on_the_old_socket() {
    let mut relay = Relay::boot_answering(AuthSocketServer::new(), Answer::Silent).await;
    let sender = client(&relay.url);
    within(sender.initialize_connection(None))
        .await
        .expect("socket");
    let recipient = identity_of(OTHER_KEY).await;
    let data = WsSendMessageData {
        room_id: format!("{recipient}-inbox"),
        message: WsSendMessagePayload {
            message_id: "id-a".to_string(),
            recipient,
            body: "hello".to_string(),
        },
    };
    let pending = {
        let guard = sender.ws_state.lock().await;
        let ws = guard.as_ref().expect("socket");
        within(ws.emit_send_message(&data)).await.expect("emitted")
    };
    assert!(
        relay.settled_send().await.is_some(),
        "the relay got the send"
    );
    relay.io.disconnect().expect("the relay drops the socket");
    within(async {
        while sender.is_ws_connected().await == Some(true) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    let epoch = sender
        .ws_session_epoch
        .load(std::sync::atomic::Ordering::Acquire);
    let identity_key = sender.get_identity_key().await.expect("identity");
    let dial = sender.ws_dial(identity_key, epoch).expect("dial");
    within(reconnect_ws(
        &sender.ws_state,
        &sender.subscriptions,
        &sender.joined_rooms,
        &sender.on_live_status,
        &sender.ws_connections,
        &sender.poll_notify,
        &sender.ws_dial_lock,
        &sender.reconnect_active,
        &sender.ws_session_epoch,
        epoch,
        &dial,
        true,
    ))
    .await
    .expect("reconnect");
    let outcome = pending.wait(Duration::from_secs(2)).await;
    assert!(
        matches!(&outcome, Err(MessageBoxError::WebSocket(why)) if why.contains("replaced")),
        "{outcome:?}"
    );
    sender.disconnect_web_socket().await.expect("disconnect");
}

/// The relay's certificate request on the WebSocket handshake is answered by
/// the configured provider, and the client then joins its room.
#[tokio::test]
async fn ws_answers_the_certificate_request_with_the_provider() {
    let server_key = identity_of(SERVER_KEY).await;
    let core = AuthSocketServer::new();
    core.set_certificates_to_request(membership_request(server_key));
    core.set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
    let relay = Relay::boot(core).await;
    let room = format!("{}-inbox", identity_of(CLIENT_KEY).await);

    let asked = Arc::new(AtomicBool::new(false));
    let asked_by_relay = asked.clone();
    let provider: CertificateProvider = Arc::new(move |verifier, _requested| {
        asked_by_relay.store(true, Ordering::SeqCst);
        Box::pin(async move {
            Ok(vec![
                membership_certificate(CLIENT_KEY, SERVER_KEY, &verifier).await,
            ])
        })
    });
    let member = client(&relay.url).with_certificate_provider(provider);

    within(member.join_room("inbox"))
        .await
        .expect("certificate-gated connect");
    assert!(asked.load(Ordering::SeqCst), "the provider was not asked");
    relay.wait_for_member(&room).await;
    member.disconnect_web_socket().await.expect("disconnect");
}

/// Counts the relay's certificate requests and answers them with a
/// membership certificate.
fn counting_provider(asked: Arc<AtomicUsize>) -> CertificateProvider {
    Arc::new(move |verifier, _requested| {
        asked.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(vec![
                membership_certificate(CLIENT_KEY, SERVER_KEY, &verifier).await,
            ])
        })
    })
}

/// A relay that proved another key never reaches the certificate provider of
/// a pinned client, whichever order the builders ran in; the connect fails as
/// a pin mismatch. Pinned to the key the relay proves, the provider answers.
#[tokio::test]
async fn a_pinned_ws_provider_answers_only_the_pinned_relay() {
    let server_key = identity_of(SERVER_KEY).await;
    let other_key = identity_of(OTHER_KEY).await;
    let core = AuthSocketServer::new();
    core.set_certificates_to_request(membership_request(server_key.clone()));
    core.set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
    let relay = Relay::boot(core).await;

    let asked = Arc::new(AtomicUsize::new(0));
    let pin_then_provider = client(&relay.url)
        .with_expected_relay_key(&other_key)
        .with_certificate_provider(counting_provider(asked.clone()));
    let provider_then_pin = client(&relay.url)
        .with_certificate_provider(counting_provider(asked.clone()))
        .with_expected_relay_key(&other_key);
    for pinned_elsewhere in [pin_then_provider, provider_then_pin] {
        match within(pinned_elsewhere.join_room("inbox")).await {
            Err(MessageBoxError::RelayIdentityMismatch(m)) => {
                assert_eq!(m.observed.as_deref(), Some(server_key.as_str()));
            }
            other => panic!("expected RelayIdentityMismatch, got {other:?}"),
        }
    }
    assert_eq!(
        asked.load(Ordering::SeqCst),
        0,
        "another relay reached the provider"
    );

    let pinned_here = client(&relay.url)
        .with_certificate_provider(counting_provider(asked.clone()))
        .with_expected_relay_key(&server_key);
    within(pinned_here.join_room("inbox"))
        .await
        .expect("the pinned relay's certificate request is answered");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    pinned_here
        .disconnect_web_socket()
        .await
        .expect("disconnect");
}

/// Without a provider the WebSocket handshake proves certificates from the
/// wallet. Pinned to another key, a pinned client's wallet is never asked
/// to prove one to this relay, and the connect fails as a pin mismatch.
/// Unpinned, the same wallet is asked.
#[tokio::test]
async fn a_pinned_ws_handshake_proves_nothing_to_another_relay() {
    let server_key = identity_of(SERVER_KEY).await;
    let core = AuthSocketServer::new();
    core.set_certificates_to_request(membership_request(server_key.clone()));
    core.set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
    let relay = Relay::boot(core).await;
    let certificate = issue_membership(CLIENT_KEY, SERVER_KEY)
        .await
        .certificate
        .clone();

    let (wallet, probe) = ArcWallet::holding(CLIENT_KEY, certificate.clone());
    let pinned = MessageBoxClient::new(relay.url.clone(), wallet, None, Network::Local)
        .with_expected_relay_key(identity_of(OTHER_KEY).await);
    match within(pinned.join_room("inbox")).await {
        Err(MessageBoxError::RelayIdentityMismatch(m)) => {
            assert_eq!(m.observed.as_deref(), Some(server_key.as_str()));
        }
        other => panic!("expected RelayIdentityMismatch, got {other:?}"),
    }
    assert_eq!(probe.proofs.load(Ordering::SeqCst), 0);

    let (wallet, probe) = ArcWallet::holding(CLIENT_KEY, certificate);
    let unpinned = MessageBoxClient::new(relay.url.clone(), wallet, None, Network::Local);
    // The probe refuses the proof, so this connect fails too.
    let _ = within(unpinned.join_room("inbox")).await;
    assert_eq!(probe.proofs.load(Ordering::SeqCst), 1);
}

/// What the stand-in HTTP relay's peer sends: its handshake answers.
#[derive(Default)]
struct Outbox {
    sent: std::sync::Mutex<Vec<AuthMessage>>,
    inbox: std::sync::Mutex<Option<mpsc::Sender<AuthMessage>>>,
}

#[async_trait::async_trait]
impl Transport for Outbox {
    async fn send(&self, message: AuthMessage) -> Result<(), AuthError> {
        self.sent.lock().expect("outbox").push(message);
        Ok(())
    }

    fn subscribe(&self) -> mpsc::Receiver<AuthMessage> {
        // Frames are dispatched straight into the peer; keep the sender so
        // its receive task stays up.
        let (sender, receiver) = mpsc::channel(1);
        *self.inbox.lock().expect("inbox") = Some(sender);
        receiver
    }
}

/// Serve the relay's HTTP handshake door, `/.well-known/auth`, proving
/// `SERVER_KEY` and asking for `requested`, on a loopback port. Any other
/// request is counted and gets an unauthenticated answer, so a client request
/// fails once its handshake is done. Returns the URL and that count.
async fn boot_http_handshake(requested: RequestedCertificateSet) -> (String, Arc<AtomicUsize>) {
    boot_http_handshake_proving(requested, Arc::new(std::sync::Mutex::new(SERVER_KEY))).await
}

/// [`boot_http_handshake`], proving the key `proves` holds when each
/// handshake starts.
async fn boot_http_handshake_proving(
    requested: RequestedCertificateSet,
    proves: Arc<std::sync::Mutex<&'static str>>,
) -> (String, Arc<AtomicUsize>) {
    let handshake = move |body: axum::body::Bytes| {
        let (requested, proves) = (requested.clone(), proves.clone());
        async move {
            let Ok(message) = serde_json::from_slice::<AuthMessage>(&body) else {
                return String::new();
            };
            if message.message_type != MessageType::InitialRequest {
                return String::new();
            }
            let key = *proves.lock().expect("key");
            let outbox = Arc::new(Outbox::default());
            let peer = Peer::new(
                ProtoWallet::new(PrivateKey::from_hex(key).expect("server key")),
                outbox.clone(),
            );
            peer.set_certificates_to_request(requested);
            peer.dispatch_message(message)
                .await
                .expect("initial request");
            let answer = outbox.sent.lock().expect("outbox").pop().expect("answer");
            serde_json::to_string(&answer).expect("answer json")
        }
    };
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = requests.clone();
    let app = axum::Router::new()
        .route("/.well-known/auth", axum::routing::post(handshake))
        .fallback(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            async { "not authenticated" }
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (format!("http://{addr}"), requests)
}

/// The HTTP handshake (`AuthFetch`) of a client pinned to another key never
/// asks the wallet to prove a certificate to this relay. Pinned to the key
/// the relay proves, it does.
#[tokio::test]
async fn a_pinned_http_handshake_proves_nothing_to_another_relay() {
    let server_key = identity_of(SERVER_KEY).await;
    let (url, _) = boot_http_handshake(membership_request(server_key.clone())).await;
    let certificate = issue_membership(CLIENT_KEY, SERVER_KEY)
        .await
        .certificate
        .clone();
    let list = format!("{url}/listMessages");

    for (pin, proofs) in [(identity_of(OTHER_KEY).await, 0), (server_key, 1)] {
        let (wallet, probe) = ArcWallet::holding(CLIENT_KEY, certificate.clone());
        let pinned = MessageBoxClient::new(url.clone(), wallet, None, Network::Local)
            .with_expected_relay_key(&pin);
        let answer = within(pinned.http.fetch_raw(&list, "POST", Some(b"{}".to_vec()))).await;
        assert!(
            answer.is_err(),
            "the stand-in answers no request: {answer:?}"
        );
        assert_eq!(
            probe.proofs.load(Ordering::SeqCst),
            proofs,
            "proofs asked with the pin on {pin}"
        );
    }
}

/// A refusal does not stick to the URL: once the relay there proves the
/// pinned key, the same client handshakes again and its request reaches the
/// relay. (The stand-in answers no request, so the request still fails.)
#[tokio::test]
async fn a_pinned_client_handshakes_again_after_a_refusal() {
    let proves = Arc::new(std::sync::Mutex::new(OTHER_KEY));
    let (url, requests) =
        boot_http_handshake_proving(RequestedCertificateSet::default(), proves.clone()).await;
    let pinned = client(&url).with_expected_relay_key(identity_of(SERVER_KEY).await);
    let list = format!("{url}/listMessages");

    let refused = within(pinned.http.fetch_raw(&list, "POST", Some(b"{}".to_vec()))).await;
    assert!(
        matches!(refused, Err(MessageBoxError::RelayIdentityMismatch(_))),
        "{refused:?}"
    );
    assert_eq!(requests.load(Ordering::SeqCst), 0);

    *proves.lock().expect("key") = SERVER_KEY;
    let _ = within(pinned.http.fetch_raw(&list, "POST", Some(b"{}".to_vec()))).await;
    assert_eq!(
        requests.load(Ordering::SeqCst),
        1,
        "the request reached the relay now proving the pin"
    );
}

/// A client pinned to another key never sends a request to the relay that
/// proves `SERVER_KEY`: its wallet signs nothing for that relay, so the send
/// fails as a pin mismatch and the relay's handler never runs. Pinned to
/// `SERVER_KEY`, the send reaches the handler.
#[tokio::test]
async fn a_pinned_send_never_reaches_a_relay_that_proves_another_key() {
    let server_key = identity_of(SERVER_KEY).await;
    let recipient = identity_of(OTHER_KEY).await;
    let (url, requests) = boot_http_handshake(RequestedCertificateSet::default()).await;
    let send = |pin: String| {
        let (url, recipient) = (url.clone(), recipient.clone());
        async move {
            let pinned = client(&url).with_expected_relay_key(pin);
            pinned.init_once.set(()).expect("skip the overlay");
            within(pinned.send_message(&recipient, "inbox", "hi", true, false, Some("id"), None))
                .await
        }
    };

    match send(identity_of(OTHER_KEY).await).await {
        Err(MessageBoxError::RelayIdentityMismatch(m)) => {
            assert_eq!(m.observed.as_deref(), Some(server_key.as_str()));
        }
        other => panic!("expected RelayIdentityMismatch, got {other:?}"),
    }
    assert_eq!(
        requests.load(Ordering::SeqCst),
        0,
        "the request reached the relay"
    );

    let reached = send(server_key).await;
    assert!(
        reached.is_err(),
        "the stand-in answers no request: {reached:?}"
    );
    assert_eq!(requests.load(Ordering::SeqCst), 1);
}

/// The WebSocket client signs each message for the server that proved its
/// key, through the same wallet call. Pinned to another key, a client signs
/// nothing for the relay that proves `SERVER_KEY`, not even the
/// `authenticated` event that ends the handshake, and the connect fails as a
/// pin mismatch. Pinned to `SERVER_KEY`, it signs.
#[tokio::test]
async fn a_pinned_ws_client_signs_nothing_for_another_relay() {
    let relay = Relay::boot(AuthSocketServer::new()).await;
    let server_key = identity_of(SERVER_KEY).await;

    let wallet = ArcWallet::from_key_hex(CLIENT_KEY);
    let pinned = MessageBoxClient::new(relay.url.clone(), wallet.clone(), None, Network::Local)
        .with_expected_relay_key(identity_of(OTHER_KEY).await);
    match within(pinned.join_room("inbox")).await {
        Err(MessageBoxError::RelayIdentityMismatch(m)) => {
            assert_eq!(m.observed.as_deref(), Some(server_key.as_str()));
        }
        other => panic!("expected RelayIdentityMismatch, got {other:?}"),
    }
    assert_eq!(wallet.signatures(), 0);

    let wallet = ArcWallet::from_key_hex(CLIENT_KEY);
    let pinned = MessageBoxClient::new(relay.url.clone(), wallet.clone(), None, Network::Local)
        .with_expected_relay_key(&server_key);
    within(pinned.join_room("inbox")).await.expect("join");
    assert!(wallet.signatures() > 0);
}

/// One `membership` field of certificate type `[7; 32]` from `certifier`.
fn membership_request(certifier: String) -> RequestedCertificateSet {
    let mut requested = RequestedCertificateSet {
        certifiers: vec![certifier],
        ..RequestedCertificateSet::default()
    };
    requested.insert(
        "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".to_string(),
        vec!["membership".to_string()],
    );
    requested
}

/// A `membership: active` certificate of type `[7; 32]` for `subject_key`,
/// signed by `certifier_key`.
async fn issue_membership(subject_key: &str, certifier_key: &str) -> MasterCertificate {
    let subject = PublicKey::from_string(&identity_of(subject_key).await).expect("subject key");
    let certifier_wallet =
        ProtoWallet::new(PrivateKey::from_hex(certifier_key).expect("certifier"));
    let fields = [("membership".to_string(), "active".to_string())]
        .into_iter()
        .collect();
    MasterCertificate::issue_certificate_for_subject(
        &CertificateType([7; 32]),
        &subject,
        fields,
        &certifier_wallet,
        default_get_revocation_outpoint,
        Some(SerialNumber([9; 32])),
    )
    .await
    .expect("issue membership certificate")
}

/// A `membership: active` certificate for `subject_key`, signed by
/// `certifier_key`, with the field revealed to `verifier`.
async fn membership_certificate(
    subject_key: &str,
    certifier_key: &str,
    verifier: &str,
) -> VerifiableCertificate {
    let subject_wallet = ProtoWallet::new(PrivateKey::from_hex(subject_key).expect("subject"));
    let master = issue_membership(subject_key, certifier_key).await;
    let keyring = master
        .create_keyring_for_verifier(
            &PublicKey::from_string(verifier).expect("verifier key"),
            &["membership".to_string()],
            &master.certificate.certifier,
            &subject_wallet,
        )
        .await
        .expect("create verifier keyring");
    VerifiableCertificate::new(master.certificate.clone(), keyring)
}

// ---------------------------------------------------------------------------
// Memory-leak & lifecycle regression tests (F-01, F-05, F-06, F-07)
// ---------------------------------------------------------------------------

/// F-01: Dropping `MessageBoxClient` WITHOUT calling `disconnect_web_socket()`
/// tears down the live `MessageBoxWebSocket`, reclaims user callbacks, and
/// closes the underlying Socket.IO session on the relay.
#[tokio::test]
async fn bare_drop_reclaims_callbacks_and_disconnects_relay() {
    let relay = Relay::boot(AuthSocketServer::new()).await;
    let room = format!("{}-inbox", identity_of(CLIENT_KEY).await);

    let sub_probe = Arc::new(());
    let sub_weak = Arc::downgrade(&sub_probe);
    let status_probe = Arc::new(());
    let status_weak = Arc::downgrade(&status_probe);

    let c = client(&relay.url)
        .with_transport(ScriptedTransport::new())
        .with_poll_interval(Duration::from_secs(60))
        .with_on_live_status(Arc::new(move |_| {
            let _keep = &status_probe;
        }));

    let handle = within(c.listen_for_live_messages_scoped(
        "inbox",
        Arc::new(move |_| {
            let _keep = &sub_probe;
        }),
        None,
    ))
    .await
    .expect("listen");
    // Detach so cleanup must come strictly from dropping the client, not the handle.
    handle.detach();
    relay.wait_for_member(&room).await;

    // Bare drop — no `disconnect_web_socket()` call!
    drop(c);

    within(async {
        while sub_weak.strong_count() > 0
            || status_weak.strong_count() > 0
            || !relay.io.sockets().expect("sockets").is_empty()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    assert_eq!(sub_weak.strong_count(), 0, "subscription callback leaked");
    assert_eq!(status_weak.strong_count(), 0, "status callback leaked");
    assert!(
        relay.io.sockets().expect("sockets").is_empty(),
        "relay socket remained open after client drop"
    );
}

/// F-01: Dropping a client with a pending live send fails the pending waiter
/// immediately via `MessageBoxWebSocket::Drop` instead of waiting for timeout.
#[tokio::test]
async fn dropping_websocket_fails_pending_live_send_immediately() {
    let mut relay = Relay::boot_answering(AuthSocketServer::new(), Answer::Silent).await;
    let sender = client(&relay.url);
    within(sender.initialize_connection(None))
        .await
        .expect("socket");
    let recipient = identity_of(OTHER_KEY).await;
    let data = WsSendMessageData {
        room_id: format!("{recipient}-inbox"),
        message: WsSendMessagePayload {
            message_id: "id-drop".to_string(),
            recipient,
            body: "hello".to_string(),
        },
    };
    let pending = {
        let guard = sender.ws_state.lock().await;
        let ws = guard.as_ref().expect("socket");
        within(ws.emit_send_message(&data)).await.expect("emitted")
    };
    assert!(
        relay.settled_send().await.is_some(),
        "the relay got the send"
    );

    // Drop the client directly without calling disconnect_web_socket().
    drop(sender);

    let outcome = pending.wait(Duration::from_secs(2)).await;
    assert!(
        matches!(&outcome, Err(MessageBoxError::WebSocket(why)) if why.contains("dropped")),
        "expected immediate drop failure, got {outcome:?}"
    );
}

/// F-05: Removing a subscription while `reconnect_ws` is in flight must not
/// resurrect the room or its callback on the newly installed socket.
#[tokio::test]
async fn leave_room_during_reconnect_does_not_resurrect_subscription() {
    let relay = Relay::boot(AuthSocketServer::new()).await;
    let room = format!("{}-inbox", identity_of(CLIENT_KEY).await);
    let c = client(&relay.url)
        .with_transport(ScriptedTransport::new())
        .with_poll_interval(Duration::from_secs(60));

    let handle = within(c.listen_for_live_messages_scoped("inbox", Arc::new(|_| {}), None))
        .await
        .expect("listen");
    relay.wait_for_member(&room).await;

    // Drop the socket from the server side and stop the auto-supervisor so we
    // drive `reconnect_ws` deterministically against a concurrent unsubscribe.
    if let Some(sup) = super::lock_ids(&c.reconnect_supervisor).take() {
        sup.abort();
    }
    relay.io.disconnect().expect("drop socket");
    within(async {
        while c.is_ws_connected().await == Some(true) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    let epoch = c
        .ws_session_epoch
        .load(std::sync::atomic::Ordering::Acquire);
    let identity_key = c.get_identity_key().await.expect("identity");
    let dial = c.ws_dial(identity_key, epoch).expect("dial");
    // Drop the subscription handle right as reconnect runs.
    let reconnect_fut = reconnect_ws(
        &c.ws_state,
        &c.subscriptions,
        &c.joined_rooms,
        &c.on_live_status,
        &c.ws_connections,
        &c.poll_notify,
        &c.ws_dial_lock,
        &c.reconnect_active,
        &c.ws_session_epoch,
        epoch,
        &dial,
        true,
    );
    drop(handle);
    within(reconnect_fut).await.expect("reconnect");
    tokio::time::sleep(SETTLE).await;

    assert!(
        !super::lock_ids(&c.subscriptions).contains_key(&room),
        "subscription must not be resurrected"
    );
    assert!(
        !super::lock_ids(&c.joined_rooms).contains(&room),
        "joined_rooms must not resurrect left room"
    );
    assert!(
        relay.core.room_members(&room).is_empty(),
        "relay must not hold membership in a left room"
    );
    c.disconnect_web_socket().await.expect("disconnect");
}

/// F-06: Two scoped listeners on the same room receive messages independently;
/// dropping the first stops only the first and reclaims its closure while the
/// second keeps receiving; dropping the second cleans up the room, poll task,
/// and reconnect supervisor.
#[tokio::test]
async fn subscription_handle_unsubscribes_individually_and_cleans_up_last() {
    let relay = Relay::boot(AuthSocketServer::new()).await;
    let room = format!("{}-inbox", identity_of(CLIENT_KEY).await);
    let sender_key = identity_of(OTHER_KEY).await;

    let c = client(&relay.url)
        .with_transport(ScriptedTransport::new())
        .with_poll_interval(Duration::from_secs(60));

    let (tx1, mut rx1) = mpsc::unbounded_channel::<String>();
    let (tx2, mut rx2) = mpsc::unbounded_channel::<String>();
    let probe1 = Arc::new(());
    let weak1 = Arc::downgrade(&probe1);
    let probe2 = Arc::new(());
    let weak2 = Arc::downgrade(&probe2);

    let h1 = within(c.listen_for_live_messages_scoped(
        "inbox",
        Arc::new(move |msg| {
            let _keep = &probe1;
            let _ = tx1.send(msg.body);
        }),
        None,
    ))
    .await
    .expect("listen 1");

    let h2 = within(c.listen_for_live_messages_scoped(
        "inbox",
        Arc::new(move |msg| {
            let _keep = &probe2;
            let _ = tx2.send(msg.body);
        }),
        None,
    ))
    .await
    .expect("listen 2");

    relay.wait_for_member(&room).await;

    // First message must reach both subscribers.
    relay
        .push_to_room(&room, "m1", &sender_key, "hello-1")
        .await;
    assert_eq!(within(rx1.recv()).await.as_deref(), Some("hello-1"));
    assert_eq!(within(rx2.recv()).await.as_deref(), Some("hello-1"));

    // Unsubscribe listener 1 only.
    h1.unsubscribe();
    within(async {
        while weak1.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(weak1.strong_count(), 0, "listener 1 closure must be freed");
    assert!(
        c.get_joined_rooms().contains(&room),
        "room must stay joined while listener 2 is active"
    );

    // Second message must reach listener 2 only.
    relay
        .push_to_room(&room, "m2", &sender_key, "hello-2")
        .await;
    assert_eq!(within(rx2.recv()).await.as_deref(), Some("hello-2"));
    tokio::time::sleep(SETTLE).await;
    assert!(
        rx1.try_recv().is_err(),
        "unsubscribed listener 1 must not receive m2"
    );

    // Unsubscribe the last listener: cleans up room, poll tasks, and supervisor.
    h2.unsubscribe_async().await.expect("unsubscribe last");
    within(async {
        while weak2.strong_count() > 0
            || !super::lock_ids(&c.subscriptions).is_empty()
            || !super::lock_ids(&c.poll_tasks).is_empty()
            || super::lock_ids(&c.reconnect_supervisor)
                .as_ref()
                .is_some_and(|h| !h.is_finished())
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert_eq!(weak2.strong_count(), 0, "listener 2 closure must be freed");
    assert!(c.get_joined_rooms().is_empty());
    assert!(super::lock_ids(&c.poll_tasks).is_empty());

    c.disconnect_web_socket().await.expect("disconnect");
}

/// F-06: `subscribe_live_messages` delivers live messages over a bounded channel
/// and cleans up cleanly when the handle is dropped.
#[tokio::test]
async fn subscribe_live_messages_streams_and_stops_on_drop() {
    let relay = Relay::boot(AuthSocketServer::new()).await;
    let room = format!("{}-inbox", identity_of(CLIENT_KEY).await);
    let sender_key = identity_of(OTHER_KEY).await;

    let c = client(&relay.url)
        .with_transport(ScriptedTransport::new())
        .with_poll_interval(Duration::from_secs(60));

    let (handle, mut rx) = within(c.subscribe_live_messages("inbox", 8, None))
        .await
        .expect("subscribe");
    relay.wait_for_member(&room).await;

    relay
        .push_to_room(&room, "stream-1", &sender_key, "ping")
        .await;
    let msg = within(rx.recv()).await.expect("received message");
    assert_eq!(msg.message_id, "stream-1");
    assert_eq!(msg.body, "ping");

    drop(handle);
    drop(rx);

    assert!(super::lock_ids(&c.subscriptions).is_empty());
    assert!(super::lock_ids(&c.poll_tasks).is_empty());
    c.disconnect_web_socket().await.expect("disconnect");
}

/// F-07: A send-only client (no active subscriptions) must NOT spawn the
/// background `reconnect_supervisor` task.
#[tokio::test]
async fn send_only_client_spawns_no_reconnect_supervisor() {
    let relay = Relay::boot(AuthSocketServer::new()).await;
    let recipient = identity_of(OTHER_KEY).await;
    let sender = client(&relay.url);

    let mode = within(sender.send_live_message(
        &recipient,
        "inbox",
        "hello",
        true,
        false,
        Some("send-only-1"),
        Some(&relay.url),
    ))
    .await
    .expect("live send");
    assert!(matches!(mode, DeliveryMode::Live { .. }), "{mode:?}");
    assert!(
        super::lock_ids(&sender.reconnect_supervisor).is_none(),
        "send-only client must not spawn an idle reconnect supervisor"
    );

    sender.disconnect_web_socket().await.expect("disconnect");
}

/// P0-2: Dropping a `SubscriptionHandle` while `ws_state` is locked (causing
/// `try_lock()` to fail) MUST spawn async cleanup to detach the callback and
/// leave the room once `ws_state` is released, rather than leaking a zombie
/// callback on the socket.
#[tokio::test]
async fn subscription_handle_drop_under_ws_state_contention_still_detaches_callback() {
    let relay = Relay::boot(AuthSocketServer::new()).await;
    let room = format!("{}-inbox", identity_of(CLIENT_KEY).await);
    let sender_key = identity_of(OTHER_KEY).await;

    let c = client(&relay.url)
        .with_transport(ScriptedTransport::new())
        .with_poll_interval(Duration::from_secs(60));

    let sentinel = Arc::new(());
    let weak = Arc::downgrade(&sentinel);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    let handle = within(c.listen_for_live_messages_scoped(
        "inbox",
        Arc::new(move |msg: bsv::remittance::types::PeerMessage| {
            let _hold = &sentinel;
            let _ = tx.send(msg.body);
        }),
        None,
    ))
    .await
    .expect("listen");
    relay.wait_for_member(&room).await;

    // Hold `ws_state` across the synchronous drop so `try_lock()` fails!
    let ws_guard = c.ws_state.lock().await;
    drop(handle);
    drop(ws_guard);

    // Wait for the spawned async teardown task to release the callback closure.
    within(async {
        while weak.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await;
    assert_eq!(
        weak.strong_count(),
        0,
        "callback must be detached even when ws_state was contended during Drop"
    );

    relay
        .push_to_room(&room, "after-drop", &sender_key, "should-not-deliver")
        .await;
    tokio::time::sleep(SETTLE).await;
    assert!(
        rx.try_recv().is_err(),
        "detached subscriber must not receive messages after Drop under contention"
    );

    c.disconnect_web_socket().await.expect("disconnect");
}

/// P1-1: When a client's WebSocket is connected to `relay_b` via `override_host`,
/// calling `ensure_ws_connected(None)` MUST fail with a host mismatch without
/// hijacking `ws_target_host`, and `send_live_message(..., override_host = None)`
/// MUST route via HTTP to `self.host()` instead of emitting on `relay_b`.
#[tokio::test]
async fn p1_1_override_host_ws_does_not_misroute_default_send_or_hijack_target_host() {
    let relay_b = Relay::boot(AuthSocketServer::new()).await;
    let recipient = identity_of(OTHER_KEY).await;
    let primary_host = "https://relay-a.example";

    let transport = ScriptedTransport::new();
    let c = client(primary_host)
        .with_transport(transport.clone())
        .with_poll_interval(Duration::from_secs(60));
    // Cache recipient's advertised host as `primary_host` so no overlay call occurs.
    c.host_cache
        .insert(recipient.clone(), Some(primary_host.to_string()));

    // Open the client's WS to `relay_b` via `override_host`.
    let handle =
        within(c.listen_for_live_messages_scoped("inbox", Arc::new(|_| {}), Some(&relay_b.url)))
            .await
            .expect("listen on relay_b");

    // Attempting to connect to `self.host()` (`None`) while connected to `relay_b`
    // must fail and preserve `ws_target_host == relay_b.url`.
    let mismatch = c
        .ensure_ws_connected(None)
        .await
        .expect_err("ensure_ws_connected(None) must reject host mismatch");
    assert!(
        matches!(mismatch, MessageBoxError::WebSocket(_)),
        "expected WebSocket host mismatch error, got {mismatch:?}"
    );
    assert_eq!(
        super::lock_ids(&c.ws_target_host).as_str(),
        relay_b.url.as_str(),
        "ws_target_host must not be hijacked to self.host()"
    );

    // Sending with `override_host = None` (targeting `primary_host`) must NOT emit
    // on `relay_b`; it must route directly to `primary_host/sendMessage` over HTTP.
    transport.push(
        200,
        &[],
        serde_json::json!({
            "status": "success",
            "results": [{"recipient": recipient, "messageId": "msg-a-1"}]
        }),
    );
    let mode = within(c.send_live_message(
        &recipient,
        "inbox",
        "to-relay-a",
        true,
        false,
        Some("msg-a-1"),
        None,
    ))
    .await
    .expect("send_live_message falls back to HTTP on primary_host");
    assert!(
        matches!(mode, DeliveryMode::Persisted { ref message_id } if message_id == "msg-a-1"),
        "expected Persisted delivery to relay-a, got {mode:?}"
    );

    let send_reqs: Vec<_> = transport
        .sent()
        .into_iter()
        .filter(|r| r.url.ends_with("/sendMessage"))
        .collect();
    assert_eq!(
        send_reqs.len(),
        1,
        "expected exactly one HTTP /sendMessage request"
    );
    assert_eq!(
        send_reqs[0].url,
        format!("{primary_host}/sendMessage"),
        "HTTP send must target primary_host, not relay_b"
    );
    assert_eq!(
        super::lock_ids(&c.ws_target_host).as_str(),
        relay_b.url.as_str(),
        "send_live_message must not hijack ws_target_host"
    );

    drop(handle);
    c.disconnect_web_socket().await.expect("disconnect");
}

/// P1-4: Concurrent `disconnect_web_socket()` and `initialize_connection()` calls
/// must serialize cleanly without emitting `LiveConnectionState::Closed` over an
/// active `Live` session or leaving an orphaned socket after disconnect wins.
#[tokio::test]
async fn p1_4_concurrent_disconnect_and_connect_never_emits_closed_over_live_session() {
    use crate::types::{LiveConnectionState, LiveStatus};
    use std::sync::atomic::Ordering;

    let relay = Relay::boot(AuthSocketServer::new()).await;
    let events: Arc<std::sync::Mutex<Vec<(LiveConnectionState, bool)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));

    let c = Arc::new(client(&relay.url));
    let events_cb = events.clone();
    let reconnect_active_ref = c.reconnect_active.clone();
    *super::lock_ids(&c.on_live_status) = Some(Arc::new(move |status: LiveStatus| {
        let active_now = reconnect_active_ref.load(Ordering::Acquire);
        events_cb
            .lock()
            .expect("events lock")
            .push((status.state, active_now));
    }));

    for round in 0..6 {
        // Start from a connected state on even rounds and disconnected on odd rounds.
        if round % 2 == 0 {
            within(c.initialize_connection(None))
                .await
                .expect("pre-connect");
        }
        events.lock().expect("events").clear();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let c1 = c.clone();
        let b1 = barrier.clone();
        let t_disc = tokio::spawn(async move {
            b1.wait().await;
            c1.disconnect_web_socket().await
        });

        let c2 = c.clone();
        let b2 = barrier.clone();
        let t_conn = tokio::spawn(async move {
            b2.wait().await;
            c2.initialize_connection(None).await
        });

        let (disc_res, conn_res) = within(async { tokio::join!(t_disc, t_conn) }).await;
        disc_res.expect("disconnect join").expect("disconnect ok");
        // Connect may either succeed (won the race) or fail with "disconnected" (lost the race).
        let conn_ok = conn_res.expect("connect join").is_ok();

        let active_after = c.reconnect_active.load(Ordering::Acquire);
        let ws_after = c.is_ws_connected().await;
        let recorded = events.lock().expect("events").clone();

        for &(state, active_during_cb) in &recorded {
            if state == LiveConnectionState::Closed {
                assert!(
                    !active_during_cb,
                    "round {round}: Closed MUST NOT be emitted while reconnect_active == true (events={recorded:?})"
                );
            }
        }

        if active_after {
            assert!(
                conn_ok,
                "round {round}: active session must correspond to successful connect"
            );
            assert_eq!(
                ws_after,
                Some(true),
                "round {round}: active session must hold a connected socket"
            );
            assert_eq!(
                recorded.last().map(|(s, _)| *s),
                Some(LiveConnectionState::Live),
                "round {round}: final status of surviving live session must be Live (events={recorded:?})"
            );
        } else {
            assert!(
                ws_after.is_none(),
                "round {round}: disconnected session must not leave an orphaned socket (ws={ws_after:?})"
            );
            assert_eq!(
                recorded.last().map(|(s, _)| *s),
                Some(LiveConnectionState::Closed),
                "round {round}: final status after disconnect wins must be Closed (events={recorded:?})"
            );
        }
    }

    c.disconnect_web_socket().await.expect("final disconnect");
}
