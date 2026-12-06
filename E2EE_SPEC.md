# LazyCoffee Ephemeral E2EE Specification (`lc_ai_grant_v1`)

This document defines the wire format, cryptographic primitives, key derivation, and security invariants implemented by `lazycoffee-mcp` and the LazyCoffee mobile/desktop/extension clients for Human-in-the-Loop AI Credential Delegation.

## 1. Threat Model & Trust Boundaries

- **Untrusted Relay Server**: `www.lazycoffee.com` acts strictly as a blind broker & ephemeral ciphertext mailbox. It coordinates request creation, pushes OS notifications, checks rate limits, and stores sealed ciphertexts temporarily. It **never** receives an ephemeral private key, vault master key, raw TOTP secret seed, or decrypted grant payload.
- **On-Demand Minimal Disclosure**: Credentials and approvals are granted per-request (`requestedScopes`), never via bulk vault export. Raw RFC 6238 TOTP seeds remain inside the user's vault; `lazycoffee_get_totp_code` returns only the current 6-digit code.
- **Anti-Phishing & Human Presence**: Requests require biometric/interactive user authorization in the LazyCoffee app, protected by blind 3-option 2-digit number matching (`matchCodeOptions`), domain blocklists, and an instant Global Freeze switch.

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
   - The server creates a `PENDING` record with a short TTL (default 90s for credentials, 300s for OTP relay, 600s for approvals) and returns `matchCode` **only** to the calling agent.
2. **Blind Pending Fetch (`GET /api/ai-auth/pending`)**
   - The relay strips the true `matchCode` and delivers 3 shuffled 2-digit candidates (`matchCodeOptions`) to the user's LazyCoffee client.
   - Submitting an incorrect `matchCode` fails closed and permanently transitions the request to `REJECTED`.
3. **Biometric Approval & Client Sealing (`POST /api/ai-auth/requests/:id/decision`)**
   - After local biometric unlock (and optional local vault decryption if Zero-Knowledge Vault Encryption is enabled), the LazyCoffee client generates its own fresh ephemeral P-256 sender keypair, derives `aesKey` with the agent's `ephemeralPubKey`, encrypts the grant JSON payload, computes the HMAC tag, and uploads `encryptedGrantBundle`.
4. **Atomic Burn-After-Reading Consumption (`POST /api/ai-auth/requests/:id/consume`)**
   - Executed inside a PostgreSQL row-locked (`FOR UPDATE`) transaction.
   - Returns `encryptedGrantBundle` once for single-shot grants and immediately scrubs the stored ciphertext and transitions status to `CONSUMED`.
   - Any replay attempt fails with HTTP `409 Conflict`. Relay ciphertexts also expire and purge automatically within 60 seconds.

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
