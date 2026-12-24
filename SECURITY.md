# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `lazycoffee-mcp` or the `lc_ai_grant_v1` ephemeral end-to-end encryption protocol, please email **admin@lazycoffee.com** with:

- A clear description of the vulnerability and reproduction steps (or proof-of-concept).
- Affected version (`lazycoffee-mcp` version and Node.js/client environment).

Please allow reasonable time for investigation and coordinated disclosure before posting public exploit details.

## Security Model & Scope

- **Transport and storage.** The MCP process keeps an ephemeral private key in memory per request. The service relays encrypted proposals and replies and supplies the recipient public keys. Clients rely on authenticated key distribution. Metadata such as target and reason is visible to the service. Never include secrets in that metadata.
- **Vault settings.** After approval, writes use the existing vault storage mode. A default vault sends field values to the service for processing. With Credential Data Encryption enabled, the app sends an encrypted record. This setting is independent of proposal encryption.
- **Scoped access.** A read can disclose the requested data to the requesting agent. The code-only tool returns a current 6- or 8-digit code and timing metadata. It never returns a TOTP seed. A write receipt omits record IDs, account names and values. Passkey tools (`lazycoffee_passkey_*`) only attach to loopback CDP endpoints, read `origin` strictly from CDP top-level frame metadata (rejecting iframes and never trusting LLM-supplied origin/challenge), and return only status and metadata — private keys stay in the LazyCoffee App and signature bytes go only to the browser page.
- **Verification.** The MCP checks the envelope MAC before decrypting. The app requires confirmation and device authentication for approval. Devices share a single decision, including rejection.
- **Configuration.** Keep your scoped agent token out of prompts, logs and version control. Revoke a lost token in the app. Use a trusted HTTPS endpoint.
