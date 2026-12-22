//! Conformance test suite for the official BSV MessageBox HTTP API vectors.
//!
//! Vectors vendored from `bsv-blockchain/ts-stack@7adb874651059388195df550611fa05f13d1a674`
//! (`conformance/vectors/messaging/message-box-http.json`).
//!
//! Asserts all 21 vectors against `bsv_messagebox_client`'s wire types,
//! serialization/deserialization shapes, URL normalization, and client-side
//! validation rules.

use std::collections::HashSet;

use bsv::primitives::private_key::PrivateKey;
use bsv::primitives::public_key::PublicKey;
use bsv::wallet::proto_wallet::ProtoWallet;
use bsv_messagebox_client::host::message_box_endpoint;
use bsv_messagebox_client::types::{
    AcknowledgeMessageParams, ListMessagesParams, ListMessagesResponse, MessageBoxPermission,
    PaymentToken, SendBatchBody, SendBatchMessageParams, SendBatchMessageRequest,
    SendMessageParams, SendMessageRequest, SendMessageResponse, SetPermissionParams,
};
use bsv_messagebox_client::MessageBoxError;
use serde::Deserialize;
use serde_json::{json, Value};

const CONFORMANCE_JSON: &str = include_str!("conformance/message-box-http.json");

#[derive(Debug, Deserialize)]
struct ConformanceFile {
    id: String,
    version: String,
    vectors: Vec<ConformanceVector>,
}

#[derive(Debug, Deserialize)]
struct ConformanceVector {
    id: String,
    description: String,
    input: VectorInput,
    expected: VectorExpected,
}

#[derive(Debug, Deserialize)]
struct VectorInput {
    method: String,
    path: String,
    #[serde(default)]
    headers: serde_json::Map<String, Value>,
    #[serde(default)]
    body: Option<Value>,
    #[serde(rename = "queryParams", default)]
    query_params: Option<serde_json::Map<String, Value>>,
}

#[derive(Debug, Deserialize)]
struct VectorExpected {
    status: u16,
    body: Value,
}

#[derive(Debug, Deserialize)]
struct GetPermissionEnvelope {
    status: String,
    permission: Option<MessageBoxPermission>,
}

#[derive(Debug, Deserialize)]
struct ListPermissionsEnvelope {
    status: String,
    permissions: Vec<MessageBoxPermission>,
}

#[derive(Debug, Deserialize)]
struct StatusEnvelope {
    status: String,
    #[serde(default)]
    code: Option<String>,
}

fn load_suite() -> ConformanceFile {
    serde_json::from_str(CONFORMANCE_JSON).expect("conformance JSON must parse")
}

#[test]
fn conformance_suite_metadata_and_vector_count() {
    let suite = load_suite();
    assert_eq!(suite.id, "messaging.messagebox-http");
    assert_eq!(suite.version, "1.0.0");
    assert_eq!(
        suite.vectors.len(),
        21,
        "expected all 21 official MessageBox HTTP conformance vectors"
    );
}

#[tokio::test]
async fn all_21_messagebox_http_conformance_vectors() {
    let suite = load_suite();
    assert_eq!(suite.vectors.len(), 21);

    let host = "https://messagebox.babbage.systems";
    let mut executed = HashSet::new();

    for vec in &suite.vectors {
        assert!(
            executed.insert(vec.id.clone()),
            "duplicate vector id {}",
            vec.id
        );

        match vec.id.as_str() {
            // ---------------------------------------------------------------
            // sendMessage vectors (1..=6)
            // ---------------------------------------------------------------
            "messaging.messagebox-http.sendmessage.1" => {
                assert_eq!(vec.input.method, "POST");
                assert_eq!(
                    message_box_endpoint(host, &vec.input.path).unwrap(),
                    format!("{host}/sendMessage")
                );
                let input_body = vec.input.body.as_ref().expect("input body");
                let msg = &input_body["message"];
                let req = SendMessageRequest {
                    message: SendMessageParams {
                        recipient: msg["recipient"].as_str().unwrap().to_string(),
                        message_box: msg["messageBox"].as_str().unwrap().to_string(),
                        message_id: msg["messageId"].as_str().unwrap().to_string(),
                        body: msg["body"].as_str().unwrap().to_string(),
                    },
                    payment: None,
                };
                assert_eq!(
                    serde_json::to_value(&req).unwrap(),
                    *input_body,
                    "{}: single-recipient request wire format mismatch",
                    vec.description
                );

                assert_eq!(vec.expected.status, 200);
                let resp: SendMessageResponse =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(resp.status, "success");
                let results = resp.results.expect("results present");
                assert_eq!(results.len(), 1);
                assert_eq!(results[0].recipient, msg["recipient"].as_str().unwrap());
                assert_eq!(results[0].message_id, "msg-001");
            }

            "messaging.messagebox-http.sendmessage.2" => {
                assert_eq!(vec.input.method, "POST");
                assert_eq!(vec.input.path, "/sendMessage");
                let input_body = vec.input.body.as_ref().expect("input body");
                let msg = &input_body["message"];
                let recipients: Vec<String> = msg["recipients"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                let message_ids: Vec<String> = msg["messageId"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();

                let req = SendBatchMessageRequest {
                    message: SendBatchMessageParams {
                        recipients: recipients.clone(),
                        message_box: msg["messageBox"].as_str().unwrap().to_string(),
                        message_id: message_ids.clone(),
                        body: SendBatchBody::Shared(msg["body"].as_str().unwrap().to_string()),
                    },
                    payment: None,
                };
                assert_eq!(
                    serde_json::to_value(&req).unwrap(),
                    *input_body,
                    "{}: multi-recipient batch request wire format mismatch",
                    vec.description
                );

                assert_eq!(vec.expected.status, 200);
                let resp: SendMessageResponse =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(resp.status, "success");
                let results = resp.results.expect("results present");
                assert_eq!(results.len(), 2);
                assert_eq!(results[0].recipient, recipients[0]);
                assert_eq!(results[0].message_id, message_ids[0]);
                assert_eq!(results[1].recipient, recipients[1]);
                assert_eq!(results[1].message_id, message_ids[1]);
            }

            "messaging.messagebox-http.sendmessage.3" => {
                assert_eq!(vec.input.method, "POST");
                assert_eq!(vec.input.path, "/sendMessage");
                let input_body = vec.input.body.as_ref().expect("input body");
                let msg = &input_body["message"];
                let req_msg = SendMessageParams {
                    recipient: msg["recipient"].as_str().unwrap().to_string(),
                    message_box: msg["messageBox"].as_str().unwrap().to_string(),
                    message_id: msg["messageId"].as_str().unwrap().to_string(),
                    body: msg["body"].as_str().unwrap().to_string(),
                };
                assert_eq!(serde_json::to_value(&req_msg).unwrap(), *msg);

                // The vector uses the PeerPay-style payment object shape; verify
                // PaymentToken deserializes its byte-array transaction & derivation keys.
                let pay = &input_body["payment"];
                let token_json = json!({
                    "customInstructions": {
                        "derivationPrefix": pay["derivationPrefix"],
                        "derivationSuffix": pay["derivationSuffix"]
                    },
                    "transaction": pay["transaction"],
                    "amount": 1000
                });
                let parsed_token: PaymentToken = serde_json::from_value(token_json).unwrap();
                assert_eq!(
                    parsed_token.custom_instructions.derivation_prefix,
                    "dGVzdHByZWZpeA=="
                );
                assert_eq!(
                    parsed_token.custom_instructions.derivation_suffix,
                    "dGVzdHN1ZmZpeA=="
                );
                assert_eq!(
                    parsed_token.transaction,
                    vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
                );

                assert_eq!(vec.expected.status, 200);
                let resp: SendMessageResponse =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(resp.status, "success");
                let results = resp.results.expect("results present");
                assert_eq!(results.len(), 1);
                assert_eq!(results[0].message_id, "msg-002");
            }

            "messaging.messagebox-http.sendmessage.4" => {
                assert_eq!(vec.input.method, "POST");
                assert_eq!(vec.input.path, "/sendMessage");
                assert!(!vec.input.headers.contains_key("x-bsv-auth-identity-key"));
                assert_eq!(vec.expected.status, 401);
                let err_env: StatusEnvelope =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(err_env.status, "error");
                assert_eq!(err_env.code.as_deref(), Some("ERR_AUTH_REQUIRED"));
            }

            "messaging.messagebox-http.sendmessage.5" => {
                assert_eq!(vec.input.method, "POST");
                assert_eq!(vec.input.path, "/sendMessage");
                let input_body = vec.input.body.as_ref().expect("input body");
                // Missing required fields (`recipient`, `messageId`, `body`) must fail
                // deserialization into SendMessageRequest.
                assert!(serde_json::from_value::<SendMessageRequest>(input_body.clone()).is_err());
                assert_eq!(vec.expected.status, 400);
                let err_env: StatusEnvelope =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(err_env.status, "error");
            }

            "messaging.messagebox-http.sendmessage.6" => {
                assert_eq!(vec.input.method, "POST");
                assert_eq!(vec.input.path, "/sendMessage");
                let input_body = vec.input.body.as_ref().expect("input body");
                let bad_recipient = input_body["message"]["recipient"].as_str().unwrap();
                assert!(
                    PublicKey::from_string(bad_recipient).is_err(),
                    "invalid recipient pubkey must fail PublicKey parsing"
                );
                // Client-side encrypted send must reject invalid recipient pubkey before HTTP.
                let wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
                let err = bsv_messagebox_client::encryption::encrypt_body(
                    &wallet,
                    "test",
                    bad_recipient,
                    None,
                )
                .await
                .expect_err("invalid recipient pubkey must be rejected");
                assert!(
                    matches!(err, MessageBoxError::Encryption(_)),
                    "unexpected error for invalid recipient: {err:?}"
                );
                assert_eq!(vec.expected.status, 400);
                let err_env: StatusEnvelope =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(err_env.status, "error");
            }

            // ---------------------------------------------------------------
            // listMessages vectors (1..=4)
            // ---------------------------------------------------------------
            "messaging.messagebox-http.listmessages.1"
            | "messaging.messagebox-http.listmessages.4" => {
                assert_eq!(vec.input.method, "POST");
                assert_eq!(vec.input.path, "/listMessages");
                let input_body = vec.input.body.as_ref().expect("input body");
                let params = ListMessagesParams {
                    message_box: input_body["messageBox"].as_str().unwrap().to_string(),
                    offset: None,
                    limit: None,
                    message_id: None,
                };
                assert_eq!(serde_json::to_value(&params).unwrap(), *input_body);

                assert_eq!(vec.expected.status, 200);
                let resp: ListMessagesResponse =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(resp.status, "success");
                assert!(resp.messages.is_empty());
            }

            "messaging.messagebox-http.listmessages.2" => {
                assert_eq!(vec.input.method, "POST");
                assert_eq!(vec.input.path, "/listMessages");
                let input_body = vec.input.body.as_ref().expect("input body");
                let params = ListMessagesParams {
                    message_box: input_body["messageBox"].as_str().unwrap().to_string(),
                    offset: None,
                    limit: None,
                    message_id: None,
                };
                assert_eq!(serde_json::to_value(&params).unwrap(), *input_body);

                assert_eq!(vec.expected.status, 200);
                // Crucial conformance check: vector omits `updated_at` on each message.
                let resp: ListMessagesResponse =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(resp.status, "success");
                assert_eq!(resp.messages.len(), 1);
                let m = &resp.messages[0];
                assert_eq!(m.message_id, "msg-001");
                assert_eq!(m.body, "{\"amount\":1000}");
                assert_eq!(
                    m.sender,
                    "028d37b941208cd6b8a4c28288eda5f2f16c2b3ab0fcb6d13c18b47fe37b971fc1"
                );
                assert_eq!(m.created_at, "2025-01-01T00:00:00.000Z");
                assert_eq!(m.updated_at, "");
            }

            "messaging.messagebox-http.listmessages.3" => {
                assert_eq!(vec.input.method, "POST");
                assert_eq!(vec.input.path, "/listMessages");
                assert!(!vec.input.headers.contains_key("x-bsv-auth-identity-key"));
                assert_eq!(vec.expected.status, 401);
                let err_env: StatusEnvelope =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(err_env.status, "error");
                assert_eq!(err_env.code.as_deref(), Some("ERR_AUTH_REQUIRED"));
            }

            // ---------------------------------------------------------------
            // acknowledgeMessage vectors (1..=4)
            // ---------------------------------------------------------------
            "messaging.messagebox-http.acknowledgemessage.1"
            | "messaging.messagebox-http.acknowledgemessage.2"
            | "messaging.messagebox-http.acknowledgemessage.3" => {
                assert_eq!(vec.input.method, "POST");
                assert_eq!(vec.input.path, "/acknowledgeMessage");
                let input_body = vec.input.body.as_ref().expect("input body");
                let ids: Vec<String> = input_body["messageIds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                let params = AcknowledgeMessageParams {
                    message_ids: ids.clone(),
                };
                let serialized = serde_json::to_value(&params).unwrap();
                assert_eq!(serialized["messageIds"], input_body["messageIds"]);

                assert_eq!(vec.expected.status, 200);
                let resp: StatusEnvelope =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(resp.status, "success");
            }

            "messaging.messagebox-http.acknowledgemessage.4" => {
                assert_eq!(vec.input.method, "POST");
                assert_eq!(vec.input.path, "/acknowledgeMessage");
                assert!(!vec.input.headers.contains_key("x-bsv-auth-identity-key"));
                assert_eq!(vec.expected.status, 401);
                let err_env: StatusEnvelope =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(err_env.status, "error");
                assert_eq!(err_env.code.as_deref(), Some("ERR_AUTH_REQUIRED"));
            }

            // ---------------------------------------------------------------
            // setPermission vectors (1..=3)
            // ---------------------------------------------------------------
            "messaging.messagebox-http.setpermission.1"
            | "messaging.messagebox-http.setpermission.2"
            | "messaging.messagebox-http.setpermission.3" => {
                assert_eq!(vec.input.method, "POST");
                assert_eq!(vec.input.path, "/permissions/set");
                let input_body = vec.input.body.as_ref().expect("input body");
                let params = SetPermissionParams {
                    message_box: input_body["messageBox"].as_str().unwrap().to_string(),
                    sender: input_body
                        .get("sender")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    recipient_fee: input_body["recipientFee"].as_i64().unwrap(),
                };
                assert_eq!(
                    serde_json::to_value(&params).unwrap(),
                    *input_body,
                    "{}: setPermission request wire format mismatch",
                    vec.description
                );

                assert_eq!(vec.expected.status, 200);
                let resp: StatusEnvelope =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(resp.status, "success");
            }

            // ---------------------------------------------------------------
            // getPermission vectors (1..=2)
            // ---------------------------------------------------------------
            "messaging.messagebox-http.getpermission.1" => {
                assert_eq!(vec.input.method, "GET");
                assert!(vec.input.path.starts_with("/permissions/get?"));
                let qp = vec.input.query_params.as_ref().expect("queryParams");
                let recipient = vec
                    .input
                    .headers
                    .get("x-bsv-auth-identity-key")
                    .and_then(Value::as_str)
                    .expect("auth identity key");
                let message_box = qp["messageBox"].as_str().expect("messageBox");
                let sender = qp.get("sender").and_then(Value::as_str);
                let built = bsv_messagebox_client::permissions::build_get_permission_url(
                    host,
                    recipient,
                    message_box,
                    sender,
                )
                .expect("build_get_permission_url");
                let parsed = url::Url::parse(&built).expect("valid built URL");
                assert_eq!(parsed.path(), "/permissions/get");
                let built_qp: std::collections::HashMap<String, String> = parsed
                    .query_pairs()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                for (k, v) in qp {
                    assert_eq!(
                        built_qp.get(k).map(String::as_str),
                        v.as_str(),
                        "production getPermission URL must emit vector query param `{k}`: {built}"
                    );
                }
                assert_eq!(
                    built_qp.get("recipient").map(String::as_str),
                    Some(recipient)
                );

                assert_eq!(vec.expected.status, 200);
                // Crucial conformance check: vector omits `createdAt`/`updatedAt`.
                let resp: GetPermissionEnvelope =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(resp.status, "success");
                let perm = resp.permission.expect("permission must be Some");
                assert_eq!(perm.message_box, "inbox");
                assert_eq!(
                    perm.sender.as_deref(),
                    Some("028d37b941208cd6b8a4c28288eda5f2f16c2b3ab0fcb6d13c18b47fe37b971fc1")
                );
                assert_eq!(perm.recipient_fee, 500);
                assert_eq!(perm.status(), "payment_required");
                assert_eq!(perm.created_at, "");
                assert_eq!(perm.updated_at, "");
            }

            "messaging.messagebox-http.getpermission.2" => {
                assert_eq!(vec.input.method, "GET");
                assert!(vec.input.path.starts_with("/permissions/get?"));
                let qp = vec.input.query_params.as_ref().expect("queryParams");
                let recipient = vec
                    .input
                    .headers
                    .get("x-bsv-auth-identity-key")
                    .and_then(Value::as_str)
                    .expect("auth identity key");
                let message_box = qp["messageBox"].as_str().expect("messageBox");
                let built = bsv_messagebox_client::permissions::build_get_permission_url(
                    host,
                    recipient,
                    message_box,
                    None,
                )
                .expect("build_get_permission_url");
                let parsed = url::Url::parse(&built).expect("valid built URL");
                assert_eq!(parsed.path(), "/permissions/get");
                let built_qp: std::collections::HashMap<String, String> = parsed
                    .query_pairs()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                assert_eq!(
                    built_qp.get("messageBox").map(String::as_str),
                    Some("unset_box")
                );
                assert!(!built_qp.contains_key("sender"));
                assert!(!built_qp.contains_key("message_box"));

                assert_eq!(vec.expected.status, 200);
                let resp: GetPermissionEnvelope =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(resp.status, "success");
                assert!(resp.permission.is_none());
            }

            // ---------------------------------------------------------------
            // listPermissions vectors (1..=2)
            // ---------------------------------------------------------------
            "messaging.messagebox-http.listpermissions.1" => {
                assert_eq!(vec.input.method, "GET");
                let built = bsv_messagebox_client::permissions::build_list_permissions_url(
                    host, None, None, None,
                )
                .expect("build_list_permissions_url");
                assert_eq!(built, format!("{host}{}", vec.input.path));
                assert_eq!(vec.expected.status, 200);
                let resp: ListPermissionsEnvelope =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(resp.status, "success");
                assert!(resp.permissions.is_empty());
            }

            "messaging.messagebox-http.listpermissions.2" => {
                assert_eq!(vec.input.method, "GET");
                assert!(vec.input.path.starts_with("/permissions/list?"));
                let qp = vec.input.query_params.as_ref().expect("queryParams");
                let message_box = qp["messageBox"].as_str().expect("messageBox");
                let built = bsv_messagebox_client::permissions::build_list_permissions_url(
                    host,
                    Some(message_box),
                    None,
                    None,
                )
                .expect("build_list_permissions_url");
                assert_eq!(
                    built,
                    format!("{host}{}", vec.input.path),
                    "production listPermissions URL must match official conformance vector path"
                );
                let parsed = url::Url::parse(&built).expect("valid built URL");
                let built_qp: std::collections::HashMap<String, String> = parsed
                    .query_pairs()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                for (k, v) in qp {
                    assert_eq!(
                        built_qp.get(k).map(String::as_str),
                        v.as_str(),
                        "production listPermissions URL must emit vector query param `{k}`: {built}"
                    );
                }
                assert!(!built_qp.contains_key("message_box"));
                assert_eq!(vec.expected.status, 200);
                let resp: ListPermissionsEnvelope =
                    serde_json::from_value(vec.expected.body.clone()).unwrap();
                assert_eq!(resp.status, "success");
                assert!(resp.permissions.is_empty());
            }

            other => panic!("unhandled conformance vector id: {other}"),
        }
    }

    assert_eq!(
        executed.len(),
        21,
        "all 21 conformance vectors must be executed"
    );
}
