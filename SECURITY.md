# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Report vulnerabilities privately via GitHub Security Advisories on
`b1narydt/rust-messagebox-client` (or contact the repository maintainers directly)
with:

- Affected crate version / commit SHA
- Reproduction steps or proof of concept
- Impact assessment (e.g., key disclosure, payment spoofing, SSRF, DoS)

We aim to acknowledge reports within 48 hours and provide a remediation timeline
once verified.

## Security Model & Hardening Guarantees

`bsv-messagebox-client` operates as an authenticated client against potentially
untrusted MessageBox relays, overlay networks, and remote peers. The crate
enforces the following security boundaries:

1. **Relay Identity Pinning & TOFU (HTTP + WebSocket)**
   - **Strict single-relay pin** (`with_expected_relay_key`): locks the client to
     its configured host and key. Any other host is refused with
     `MessageBoxError::RelayHostRefused` prior to network/wallet work. Any relay
     proving another key fails pre-signature with
     `MessageBoxError::RelayIdentityMismatch` via `PinnedWallet` (no requests
     signed, no certificates proved, no `402` payments, no key-linkage reveals).
   - **Per-origin explicit pins & automatic TOFU**
     (`with_server_identity_key_for_host`, default `OriginPinnedFetch` + WS
     verification): enforces explicit pins per origin and records the first
     authenticated server key per origin across both HTTP and WebSocket
     channels, rejecting silent key changes with `RelayIdentityMismatch`.
   - Identity-key comparisons use constant-time equality (`subtle::ConstantTimeEq`).

2. **SSRF & Host URL Validation**
   - Explicit hosts are validated and normalized (`normalize_message_box_host`,
     `MessageBoxClient::try_new`): `https:` anywhere, `http:` on loopback only,
     rejecting embedded credentials, queries, fragments, and oversized URLs.
   - Untrusted overlay-discovered hosts pass `normalize_overlay_message_box_host`:
     strict `https:` only, rejecting loopback, RFC 1918 private ranges, CGNAT
     (`100.64.0.0/10`), link-local/metadata (`169.254.0.0/16`), IPv6 ULA/link-local
     and IPv4-mapped IPv6 equivalents, reserved TLDs, and internal hostnames.

3. **Cryptographic Payment & Envelope Verification**
   - Incoming PeerPay tokens and payment-request fulfillments validate
     sender/recipient identity keys, strict derivation prefix/suffix encoding,
     output bounds, and exact on-chain BRC-29 P2PKH locking scripts derived from
     the recipient's own wallet before acceptance or acknowledgement.
   - Outbound message bodies are bounded (`MAX_MESSAGE_BODY_BYTES`), and inbound
     list pages, pagination offsets, per-message envelopes, and WebSocket queues
     are strictly bounded against memory-exhaustion attacks.
   - Per-message payment mutation guards prevent concurrent double-accept or
     double-refund races on the same `message_id`.

4. **Log & Memory Hygiene**
   - Sensitive credentials (`fcm_token`, payment BEEF/transactions, message
     bodies, derivation material) are redacted in `Debug` output and never logged.
   - Background tasks (reconnect supervisor, deduplicated HTTP poll backstops,
     WebSocket dispatcher, live payment-request listeners) are aborted on
     `disconnect_web_socket()` and `Drop`.

## Known Upstream Constraints

- `bsv-sdk` `AuthFetch` buffers a full HTTP response before returning bytes to
  this crate. The 32 MiB list-response cap is enforced immediately before JSON
  deserialization; streaming pre-buffer enforcement awaits upstream SDK support.
