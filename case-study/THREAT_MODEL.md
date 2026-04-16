# THREAT MODEL

## Sensitive data and trust boundaries

Sensitive data in this filer includes:

- HMAC shared secret used for request signing
- Crew PII (name, DOB, passport number, nationality)
- Submitted manifests, receipts, and acknowledgments

Trust boundaries:

1. Local scenario input to filer process
2. Filer process to Authority API
3. Local storage/logging boundary for retained records

## Key risks and controls

### 1. Secret leakage

Risk: secret exposure via source control, logs, debug output, or local files.

Current controls:

- Secret loaded at runtime from `mock-customs/secrets.json`
- Signing isolated in one client module

Production controls:

- Use a managed secrets store, not repository files
- Redact auth headers/signature inputs from logs
- Rotate keys with overlap window support

### 2. Transport confidentiality/integrity

Risk: interception or tampering in transit.

Current controls:

- HMAC provides integrity and origin verification

Gap:

- Mock uses HTTP (assignment convenience), while spec calls for HTTPS

Production controls:

- Enforce TLS 1.2+, strict cert validation, optional mTLS

### 3. Replay and timing abuse

Risk: replay within timestamp tolerance window.

Current controls:

- Server-side timestamp drift check (+/-300s)

Production controls:

- Add nonce/idempotency tracking and reject duplicates
- Monitor clock drift with NTP health checks

### 4. PII exposure at rest

Risk: unauthorized local/system access to crew data.

Current controls:

- Minimal local outputs for exercise scope

Production controls:

- Encrypt at rest, enforce role-based access, retain only required duration

## Audit trail expectations

A security reviewer should be able to trace each manifest through:

1. Input scenario -> generated manifestId
2. Schema/rules outcomes (including warnings/rejections)
3. Transmission timestamp + receiptId
4. Terminal ack (`ACCEPTED`/`REJECTED`) and rejection details
5. Filer identity and signer metadata

For production, this should be captured in structured logs plus immutable retention storage.
