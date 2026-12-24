# lazycoffee-mcp

[![License MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 18](https://img.shields.io/badge/Node.js-%3E%3D18-green.svg)](https://nodejs.org)

LazyCoffee lets an assistant ask for specific credentials, a verification code or a decision. The user reviews a request in the phone or desktop app. The browser extension and Web Vault do not handle approvals.

**Version 1.2+** supports cloud proposals for creating or updating a vault entry (including `multiline` custom fields) and proactive `accountHint` matching. This requires a compatible server and app. Check `tools/list` before using a new capability.

[Integration guide](https://www.lazycoffee.com/en/docs/guides/ai-auth) · [中文接入文档](https://www.lazycoffee.com/docs/guides/ai-auth) · [Wire format and test vectors](E2EE_SPEC.md)

## Connect a client

1. Install Node.js 18 or later. In the [app](https://www.lazycoffee.com/en/download), open Settings → AI Credential Broker. Create an assistant and allow only the scopes it needs. Copy its `lca_…` token to the client's protected configuration.
2. Configure a trusted MCP client. This example runs the published package. For a development build, run `bun run build` and use `node` with an absolute path to `dist/cli.js`. Point the client at a matching service.
3. To enable proposals, explicitly allow `credential_write` and open the signed-in app on each device that should receive future proposals. Writes require connectivity. Never put a token, password or seed in the reason, domain, notes to the assistant or a chat prompt.

```json
{
  "mcpServers": {
    "lazycoffee": {
      "command": "npx",
      "args": ["-y", "lazycoffee-mcp@latest"],
      "env": {
        "LAZYCOFFEE_AGENT_TOKEN": "lca_your_agent_token_here",
        "LAZYCOFFEE_API_URL": "https://www.lazycoffee.com"
      }
    }
  }
}
```

`LAZYCOFFEE_AGENT_TOKEN` identifies the assistant. Keep it separate from your user login token. `LAZYCOFFEE_API_URL` is optional and defaults to `https://www.lazycoffee.com`. For passkey tools (`lazycoffee_passkey_attach` / `lazycoffee_passkey_sign` / `lazycoffee_passkey_detach`), launch the browser with `--remote-debugging-port=9222` (Playwright pipe mode has no WebSocket endpoint) and optionally set `LAZYCOFFEE_CDP_ENDPOINT=http://127.0.0.1:9222`. Only loopback endpoints are accepted.

## Tools in this source tree

| Tool | Returned data or action |
| --- | --- |
| `lazycoffee_get_totp_code` | Current 6- or 8-digit TOTP and timing metadata. No account or seed. |
| `lazycoffee_request_credential` | Explicitly requested `account`, `password`, `totp_code` or `notes`. The app requires all requested fields to be available. |
| `lazycoffee_wait_for_credential` | Continue a credential request with its original ID. |
| `lazycoffee_request_approval` | Ask for a decision with an optional choice and note. |
| `lazycoffee_request_otp` | Ask for an external SMS, email or app code using `otp_relay`. |
| `lazycoffee_save_credential` | Propose `create` or `update`. The user selects the account in the app. Only the result and field names return to the agent. |
| `lazycoffee_passkey_attach` | Attach to a local loopback CDP browser endpoint (`127.0.0.1` / `localhost` / `::1`) and inject WebAuthn hook. |
| `lazycoffee_passkey_sign` | Approve and fulfill a captured top-level passkey registration or sign-in via the LazyCoffee App (`>= v3.8.0`, `passkey` scope). Returns summary only. |
| `lazycoffee_passkey_detach` | Remove injected hooks, cancel pending ceremonies with `NotAllowedError`, and close CDP. |
| `lazycoffee_wait_for_request` | Resume by request ID, including write status recovery and `passkey_sign` fulfillment. |

## Propose a vault update

A user with multiple GitHub accounts can ask to move one to a folder. Send one proposal. The app finds local matches, displays the proposed changes and asks the user to select the account before confirming. There is no preliminary read or list of accounts sent to the assistant. A vault edit does not change a password on the target website.

```json
{
  "operation": "update",
  "targetDomain": "github.com",
  "reason": "Organize the selected GitHub account for the current project",
  "fields": { "folder": "Work" }
}
```

- Use `create` with `fields.account` to add a new entry. On `update`, setting `account` renames the selected entry. Omitted fields are preserved. An update never creates a record on a failed match.
- Set `issuer`, `account`, `websiteUrl`, `password`, `notes`, `folder`, `totp` or `customFields`. To remove a supported value, put its name in `clearFields` instead. Account and custom fields cannot be cleared this way. Custom fields are merged by name, with at most 20 total. Password spaces matter.
- A TOTP object needs a valid Base32 `secret`. Supported options are `digits` of 6 or 8, `period` of 10–120 seconds and `algorithm` of SHA1, SHA256 or SHA512. Keep the proposal within 32 KiB including its context. File access, bulk search, archive, restore and deletion are unavailable.

## Decisions and retries

Keep the task description specific, brief and free of secrets. The service sees it. A user can compare it with their chat, but it cannot authenticate the sender.

Each user can have two pending requests and create five per rolling minute across assistants. A pending request cannot be repeated for the same assistant, target and request type. A refusal starts a 60-second cooldown for that combination. New requests pause when three created in the last 15 minutes are still pending, rejected or expired without approval. These limits do not prevent decisions or retrieval.

On HTTP 429, stop automatic retries. For `REQUEST_PENDING`, wait using the original request ID if available. For `RATE_LIMIT_EXCEEDED`, tell the user and wait for a fresh instruction. The server returns `Retry-After` in seconds. A throttled submission creates no new request or notification.

A close action defers the decision until the deadline. Approval or rejection on one device resolves the same ID everywhere. If a match code is returned, show it to the user. For `WAITING_TIMEOUT` or an interrupted write, resume with the same ID. Avoid creating a duplicate proposal. An approved write returns `committed`, `operation` and the field-name lists `fields`, `editedFields` and `omittedFields`. A restarted MCP process can recover the commit status of a write using the same agent token. A `statusOnly` response cannot recover the detailed receipt.

The service relays encrypted proposals and replies. It sees routing metadata and distributes public keys. The existing vault mode controls the approved save. In a default vault the service processes the changed values. With Credential Data Encryption enabled it receives an encrypted record. A read intentionally discloses the approved fields to the requesting agent. See [SECURITY.md](SECURITY.md) for the trust boundaries.

## Development and verification

```bash
bun run build
node tests/node_smoke.mjs
node --test tests/e2ee_vectors.mjs
```

## 中文说明

使用手机或电脑 App 审批。v1.2+ 支持云端新建与修改提案（含 `multiline` 多行文本自定义字段，需要单独开启写入权限）以及 `accountHint` 智能账号筛选预选。修改时在 App 内选择账号、核对字段并确认一次。助手不会拿到候选列表。关闭弹窗可稍后处理，同意或拒绝都只生效一次。超时请按原申请 ID 续等。该功能只修改保管库里的记录。
