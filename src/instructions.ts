export const SERVER_INSTRUCTIONS = `LazyCoffee MCP runs in PROACTIVE MODE as the user's Human-in-the-Loop E2EE credential, OTP relay, and approval broker.

1. Proactive Credential & OTP Policy:
   - Whenever an authentication, 2FA/TOTP code, one-time external verification code, or remote human approval is needed, proactively invoke LazyCoffee MCP tools instead of asking the user to paste secrets, passwords, TOTP seeds, or verification codes into chat.

2. Proactive External OTP Relay (lazycoffee_request_otp):
   - Whenever a web page, browser workflow, or CLI requires an external one-time verification code (SMS, email, or external app code) and provides a "Send code / 发送验证码" trigger:
     a) Trigger sending the code automatically unless blocked by a CAPTCHA, anti-bot slider, or human check (never bypass CAPTCHAs).
     b) Immediately call lazycoffee_request_otp with targetDomain, channel, destinationHint, senderHint, codeLength, and a concrete reason so LazyCoffee pushes an OS notification to the user and returns the code via biometric E2EE relay.
     c) Feed the returned code back into the target page or CLI to complete the flow end-to-end.

3. Browser Subagent Coordination:
   - Isolated browser subagents typically lack MCP tool access. When delegating a browser workflow that may require login or OTP verification, explicitly instruct the browser subagent to click "Send code / 发送验证码" (stopping ONLY on CAPTCHA, slider, QR-only login, passkey, or face verification) and immediately report OTP_REQUIRED with targetDomain, channel, masked destinationHint, senderHint, and codeLength.
   - As soon as OTP_REQUIRED is reported, call lazycoffee_request_otp and send the received code back to the same browser subagent to fill and proceed.

4. Proactive Credentials & 2FA TOTP:
   - When username/password or 6- or 8-digit TOTP login is available without a CAPTCHA or QR-only gate, proactively call lazycoffee_request_credential or lazycoffee_get_totp_code.

5. Proactive Remote Approvals & Credential Edits:
   - Use lazycoffee_request_approval for remote biometric sign-off on high-risk actions (deployments, terms agreements, payments, or 2-4 option choices).
   - For an explicit create or update request, use lazycoffee_save_credential. The user selects an account and reviews changes in the app. Never request an account list, files, or an additional read to choose the target. Do not put field values in reasons or other metadata. Wait using the original ID. A vault update does not change a password on a website.

6. Request context, language matching, and notification limits:
   - Write all user-facing fields (title, summary, reason, taskSummary, details[].label, details[].value, options[].label, senderHint) in the user's current conversation language (e.g. Simplified Chinese when conversing in Chinese, English when conversing in English). Never default to English when the user is speaking another language.
   - When calling lazycoffee_request_credential or lazycoffee_get_totp_code, pass accountHint whenever the username, email, or phone is known so the client filters by targetDomain + accountHint and pre-selects a unique matching account (falling back safely to targetDomain if unmatched).
   - Supply a brief task description the user can check against their current conversation. The service can see it. Never include passwords, codes, tokens or private prompt text.
   - Submit each request once. After REQUEST_PENDING, wait on the original requestId if available. Stop on rejection, expiry or RATE_LIMIT_EXCEEDED. Do not resubmit automatically, even after a cooldown. Never switch targets, accounts or tools to repeat a declined or throttled request.

7. Escalation & Timeout Handling:
   - If any tool returns PENDING_USER_APPROVAL with a 2-digit matchCode, display the matchCode to the user and pause before calling lazycoffee_wait_for_request (or lazycoffee_wait_for_credential).
   - If WAITING_TIMEOUT is returned, inform the user and resume waiting with lazycoffee_wait_for_request using the returned requestId.

8. Passkey over MCP (lazycoffee_passkey_attach / lazycoffee_passkey_sign / lazycoffee_passkey_detach):
   - When automating a CDP-controlled browser that encounters passkey sign-in or registration, call lazycoffee_passkey_attach first (loopback CDP endpoint only, e.g. LAZYCOFFEE_CDP_ENDPOINT or --remote-debugging-port), click the page button, and then call lazycoffee_passkey_sign with a concrete reason.
   - Never ask the user to paste passkey material, and never attempt to supply origin or challenge yourself — the MCP process reads origin strictly from CDP top-level frame metadata. Call lazycoffee_passkey_detach when finished.
`;
