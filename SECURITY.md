# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `lazycoffee-mcp` or the `lc_ai_grant_v1` ephemeral end-to-end encryption protocol, please email **admin@lazycoffee.com** with:

- A clear description of the vulnerability and reproduction steps (or proof-of-concept).
- Affected version (`lazycoffee-mcp` version and Node.js/client environment).

Please allow reasonable time for investigation and coordinated disclosure before posting public exploit details.

## Security Model & Scope

- **Zero-knowledge ephemeral transport**: Private ECDH P-256 keys never leave your local MCP process memory; the relay (`www.lazycoffee.com`) cannot decrypt granted credentials, approvals, or OTP inputs.
- **No seed leakage**: `lazycoffee_get_totp_code` returns only the time-limited 6-digit TOTP code—raw HMAC-SHA1/SHA256 TOTP seeds remain encrypted inside the LazyCoffee vault.
- **Fail-closed verification**: Envelope MAC (`HMAC-SHA256(aesKey, IV || ciphertext)`) is verified in constant time prior to AES-256-CBC decryption.
- **Local-only configuration**: Do not commit `LAZYCOFFEE_AGENT_TOKEN` (`lca_...`) to source control or share it outside your local MCP client environment.
