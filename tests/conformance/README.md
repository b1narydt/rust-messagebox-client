# Vendored MessageBox HTTP Conformance Vectors

This directory contains official BSV MessageBox HTTP conformance vectors vendored from `bsv-blockchain/ts-stack`.

## Provenance

- **Upstream repository:** `https://github.com/bsv-blockchain/ts-stack`
- **Pinned commit:** `7adb874651059388195df550611fa05f13d1a674`
- **Source path:** `conformance/vectors/messaging/message-box-http.json`
- **Vector suite ID:** `messaging.messagebox-http` (`version: 1.0.0`, `reference_impl: message-box-server@2.0.0`)
- **Vector count:** 21 vectors covering:
  - `sendMessage` (6 vectors: single recipient, multi-recipient batch, paid message, 401 auth required, 400 missing fields, 400 invalid pubkey)
  - `listMessages` (4 vectors: empty box, non-empty message shape, 401 auth required, non-existent box)
  - `acknowledgeMessage` (4 vectors: single, multiple, idempotent non-existent, 401 auth required)
  - `setPermission` (3 vectors: box-wide fee, sender-specific fee, zero fee)
  - `getPermission` (2 vectors: sender+box record without timestamps, null permission)
  - `listPermissions` (2 vectors: unfiltered, filtered by `messageBox`)

## Test Runner

Run the conformance test suite with:

```sh
cargo test --test conformance_http
```
