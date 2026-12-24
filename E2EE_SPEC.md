# LazyCoffee Ephemeral E2EE Specification (`lc_ai_grant_v1`)

This document describes the wire format used by the MCP process and the LazyCoffee phone and desktop apps.

## 1. Threat Model & Trust Boundaries

- The service distributes authenticated device and reply public keys and relays encrypted proposals and replies. The parties rely on the service for public-key integrity. The protocol provides no independent key transparency. The service sees the agent, domain, reason, requested field names, timing and decision.
- The user enables writes separately. After approval a default vault sends the selected plaintext patch to the storage API. With Credential Data Encryption enabled the app submits only the encrypted record and necessary update metadata. The server cannot inspect fields inside an encrypted record.
- A scoped read releases just the requested fields and applicable metadata to the agent. The code-only tool requests only the current 6- or 8-digit TOTP. The user makes one decision in the app. Concurrent requests or an explicit request for matching can add a two-digit number check.

---

## 2. Cryptographic Primitives

| Component | Algorithm / Parameter |
| :--- | :--- |
| Key Exchange | Ephemeral ECDH over NIST P-256 (`prime256v1` / `secp256r1`) |
| Public Key Format | Uncompressed 65-byte SEC1 point (`0x04 \|\| X \|\| Y`), Base64-encoded |
| Key Derivation | `aesKey = SHA-256(sharedSecret \|\| UTF8("lc_ai_grant_v1"))` (32 bytes) |
| Symmetric Cipher | `AES-256-CBC` with PKCS#7 padding and 16-byte CSPRNG IV |
| Integrity (Encrypt-then-MAC) | `HMAC-SHA256(aesKey, IV \|\| ciphertext)` |
| Verification | Constant-time equality (`crypto.timingSafeEqual`) checked **before** AES decryption |

---

## 3. Protocol Lifecycle

1. **Request Creation (`POST /api/ai-auth/requests`)**
   - The local `lazycoffee-mcp` process generates a fresh ephemeral P-256 keypair in memory (`privateKeyHex` stays strictly inside local process RAM).
   - It sends `ephemeralPubKey` (65-byte uncompressed Base64), `targetDomain`, `requestedScopes`, and `reason`.
   - The pending window is 360 seconds for a read. Defaults are 300 seconds for a write or external OTP and 600 seconds for a general approval. Only the agent sees the correct match code when one is required.
2. **Blind Pending Fetch (`GET /api/ai-auth/pending`)**
   - A request requiring number matching supplies three candidate numbers to the app. The app receives no indication of which is correct.
   - Submitting an incorrect `matchCode` fails closed and permanently transitions the request to `REJECTED`.
3. **App decision and sealing** (`POST /api/ai-auth/requests/:id/decision`)
   - After the user approves and authenticates locally, the app uses a new sender keypair and the request public key to seal a reply. Closing the sheet leaves the request pending. The first accepted decision resolves it on every device.
4. **Atomic Burn-After-Reading Consumption (`POST /api/ai-auth/requests/:id/consume`)**
   - Executed inside a PostgreSQL row-locked (`FOR UPDATE`) transaction.
   - Returns `encryptedGrantBundle` once for single-shot grants and immediately scrubs the stored ciphertext and transitions status to `CONSUMED`.
   - The credential grant window is 60 seconds from approval. Interactive receipts and write receipts have a 30-minute consumption window. Expired grants are unavailable immediately and a periodic sweep removes leftover ciphertext. Replaying a consumed approval returns a conflict. Rejection never releases a credential.

### Write proposals

A signed-in phone or desktop app registers a per-account installation public key using `PUT /api/ai-auth/write-device`. Its private half is stored locally wrapped by the device key. MCP uses `GET /api/ai-auth/write-keys` with an agent token scoped for `credential_write`. For each registered public key it seals the same proposal with a fresh ephemeral sender key. The map key is the hex SHA-256 of the Base64 public key string.

The sealed JSON contains `kind=save_credential`, `requestId`, `operation`, `targetDomain`, `reason`, `replyKey`, `fields` and `clearFields`. The app checks the immutable metadata against the pending request before offering an edit. Only the app resolves the local account. A write and its decision commit in one transaction. The service checks permissions, the deadline, the current vault mode and the selected record version. Expired or rejected proposals are discarded.

An approval seals `kind`, `requestId`, `operation`, `fields`, `editedFields` and `omittedFields`. The last three are lists of field names. A restarted MCP process can check `GET /api/ai-auth/requests/:id/write-status` with the original agent token. This lookup supplies commit status without replaying a grant or revealing which account was selected.

### Passkey Signing (`passkey_sign`)

Requires an agent scoped for `passkey` and a LazyCoffee App `>= v3.8.0`. The MCP process connects only to a loopback CDP endpoint, captures `navigator.credentials.create`/`get` from top-level frames only (iframe ceremonies are rejected with `NotAllowedError`), and reads `origin` strictly from CDP frame metadata — never from page JS or LLM arguments.

The App validates `origin` and `rpId` locally, displays the verified `origin`, requires biometric confirmation, constructs `clientDataJSON` itself, and signs using P-256 (ES256, `-7`, LazyCoffee AAGUID `6c63706b-3130-4b39-9a2f-7d41885ce301`). For `create`, the new credential is persisted into the vault before submitting `APPROVE`. The sealed reply contains `kind: 'passkey_sign'`, `requestId`, and WebAuthn public/assertion fields (never the private key) with a 60-second burn-after-reading consume window. MCP verifies `origin`, `challenge`, `type`, `crossOrigin: false`, `rpIdHash`, and flags before resolving the browser promise, and returns only a minimal summary (no signature bytes) to the LLM.

---

## 4. Wire Format (`encryptedGrantBundle`)

`encryptedGrantBundle` is a Base64-encoded UTF-8 JSON object:

```json
{
  "v": 1,
  "alg": "ECDH-P256+AES256-CBC-HMAC",
  "senderPubKey": "<65-byte uncompressed P-256 point in Base64>",
  "ciphertext": "<16-byte IV Base64>:<32-byte HMAC-SHA256 Base64>:<AES-256-CBC ciphertext Base64>"
}
```

### Encryption & Verification Equations

Let `Z = ECDH_P256(priv, peerPub)` be the raw 32-byte shared secret (`x`-coordinate):

```text
aesKey     = SHA256(Z || "lc_ai_grant_v1")
macInput   = IV || ciphertext
tag        = HMAC_SHA256(aesKey, macInput)
ciphertext = AES_256_CBC_PKCS7_Encrypt(aesKey, IV, UTF8(JSON(payload)))
```

On receipt, `unsealEnvelope()` MUST:
1. Split `ciphertext` by `:` and assert `parts.length === 3`.
2. Derive `aesKey` from `recipientPrivateKeyHex` and `envelope.senderPubKey`.
3. Recompute `computedMac = HMAC_SHA256(aesKey, IV || ciphertext)`.
4. Verify `expectedMac.length === computedMac.length && crypto.timingSafeEqual(expectedMac, computedMac)` **before** invoking AES decryption.
5. Decrypt and UTF-8 JSON parse `payload`.

---

## 5. Deterministic Test Vector

Anyone can reproduce and verify this vector independently using `node --test tests/e2ee_vectors.mjs` in this repository.

- **Recipient Private Key (hex, 32 bytes)**:
  `1111111111111111111111111111111111111111111111111111111111111111`
- **Recipient Public Key (Base64, 65 bytes uncompressed)**:
  `BAIX5hfwtkQ5KCePlpmeaaI6TywVK99tbN9m5bgCgtTtGUp968uXcS0t2jyoWqh2Wlb0X8dYWZZS8ol8ZTBuV5Q=`
- **Sender Ephemeral Private Key (hex, 32 bytes)**:
  `2222222222222222222222222222222222222222222222222222222222222222`
- **Sender Ephemeral Public Key (Base64, 65 bytes uncompressed)**:
  `BNZak5d8qj0bCBhS/1ennkZfFmBXcwS66tUF3TpIWJzzUBheiVNy32Ih6joTdVfkc/3bZ1XwW9UHw8Uz/OnJEoU=`
- **ECDH Shared Secret `Z` (hex)**:
  `ccfc261f58193c98ca4ad4a53bbac6f0ee29bc4d48438090446908622ca79af6`
- **Derived `aesKey` (hex)**:
  `425f602d1e01bae61288b545f7e606e58cd4d8d853ac1833c9a96fda2997e559`
- **IV (hex, 16 bytes)**:
  `000102030405060708090a0b0c0d0e0f`
- **Plaintext UTF-8 JSON**:
  ```json
  {"issuer":"GitHub","issuedAt":"2026-12-06T00:00:00.000Z","account":"alice@example.com","totp_code":"482910","totp_valid_for_seconds":24}
  ```
- **HMAC-SHA256 Tag (Base64)**:
  `afE/TE/NPWDnYb0MKmxTkoCCfcC7C23Rb7rrAPSw2EI=`
- **AES-256-CBC Ciphertext (Base64)**:
  `1pRQZ3ZDcRZ1lPIG/q6F8LDHPPLbe6nRNv9dEFYjB0lV1bh6swur7BFY1BrtQHOWSZTLcgFSiHqIlO2AfbMQbw4N8HIkGI2S4TOl4LsMzuM7n911dsfTMceOKonBZCduUeIgZUJyQakJ8CAfMfTPqXRnWmPOA//qy38iJzgohXmzAcfGsAYEoeSmLhu+Rrxv`
- **Sealed Wire `encryptedGrantBundle` (Base64)**:
  ```text
  eyJ2IjoxLCJhbGciOiJFQ0RILVAyNTYrQUVTMjU2LUNCQy1ITUFDIiwic2VuZGVyUHViS2V5IjoiQk5aYWs1ZDhxajBiQ0JoUy8xZW5ua1pmRm1CWGN3UzY2dFVGM1RwSVdKenpVQmhlaVZOeTMySWg2am9UZFZma2MvM2JaMVh3VzlVSHc4VXovT25KRW9VPSIsImNpcGhlcnRleHQiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R3PT06YWZFL1RFL05QV0RuWWIwTUtteFRrb0NDZmNDN0MyM1JiN3JyQVBTdzJFST06MXBSUVozWkRjUloxbFBJRy9xNkY4TERIUFBMYmU2blJOdjlkRUZZakIwbFYxYmg2c3d1cjdCRlkxQnJ0UUhPV1NaVExjZ0ZTaUhxSWxPMkFmYk1RYnc0TjhISWtHSTJTNFRPbDRMc016dU03bjkxMWRzZlRNY2VPS29uQlpDZHVVZUlnWlVKeVFha0o4Q0FmTWZUUHFYUm5XbVBPQS8vcXkzOGlKemdvaFhtekFjZkdzQVlFb2VTbUxodStScnh2In0=
  ```
