// src/server.ts
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
// package.json
var package_default = {
  name: "lazycoffee-mcp",
  version: "1.1.0",
  description: "LazyCoffee Human-in-the-Loop AI Credential Broker MCP Server",
  keywords: [
    "mcp",
    "model-context-protocol",
    "lazycoffee",
    "2fa",
    "totp",
    "credential-broker",
    "ai-agent",
    "security",
    "e2ee"
  ],
  homepage: "https://github.com/lazycoffee/lazycoffee-mcp#readme",
  repository: {
    type: "git",
    url: "https://github.com/lazycoffee/lazycoffee-mcp.git"
  },
  bugs: {
    url: "https://github.com/lazycoffee/lazycoffee-mcp/issues"
  },
  author: "LazyCoffee",
  license: "MIT",
  type: "module",
  main: "./dist/index.js",
  exports: {
    ".": "./dist/index.js"
  },
  bin: {
    "lazycoffee-mcp": "./dist/cli.js"
  },
  files: [
    "dist",
    "README.md",
    "E2EE_SPEC.md",
    "SECURITY.md",
    "LICENSE"
  ],
  engines: {
    node: ">=18.0.0"
  },
  publishConfig: {
    registry: "https://registry.npmjs.org/",
    access: "public"
  },
  scripts: {
    build: "bun run scripts/build.ts",
    test: "bun test tests/mcp_e2ee.test.ts",
    "test:node": "node tests/node_smoke.mjs",
    prepublishOnly: "bun run build && bun run test:node",
    start: "bun run src/index.ts"
  }
};

// src/crypto.ts
import crypto from "node:crypto";
function generateEphemeralP256KeyPair() {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  return {
    publicKeyBase64: ecdh.getPublicKey("base64", "uncompressed"),
    privateKeyHex: ecdh.getPrivateKey("hex")
  };
}
function deriveSharedAesKey(privateKeyHex, peerPublicKeyBase64) {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.setPrivateKey(Buffer.from(privateKeyHex, "hex"));
  const peerBytes = Buffer.from(peerPublicKeyBase64.trim(), "base64");
  const sharedSecret = ecdh.computeSecret(peerBytes);
  return crypto.createHash("sha256").update(Buffer.concat([sharedSecret, Buffer.from("lc_ai_grant_v1", "utf8")])).digest();
}
function unsealEnvelope(sealedBundleBase64, recipientPrivateKeyHex) {
  const envelopeJson = Buffer.from(sealedBundleBase64.trim(), "base64").toString("utf8");
  const envelope = JSON.parse(envelopeJson);
  const parts = (envelope.ciphertext || "").trim().split(":");
  if (parts.length !== 3) {
    throw new Error("无效的密文信封格式");
  }
  const iv = Buffer.from(parts[0], "base64");
  const expectedMac = Buffer.from(parts[1], "base64");
  const ciphertext = Buffer.from(parts[2], "base64");
  const aesKey = deriveSharedAesKey(recipientPrivateKeyHex, envelope.senderPubKey);
  const computedMac = crypto.createHmac("sha256", aesKey).update(Buffer.concat([iv, ciphertext])).digest();
  if (expectedMac.length !== computedMac.length || !crypto.timingSafeEqual(expectedMac, computedMac)) {
    throw new Error("端到端密文信封 HMAC 验签失败");
  }
  const decipher = crypto.createDecipheriv("aes-256-cbc", aesKey, iv);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  return JSON.parse(plaintext);
}
function unsealGrantBundle(sealedBundleBase64, recipientPrivateKeyHex) {
  return unsealEnvelope(sealedBundleBase64, recipientPrivateKeyHex);
}
function sealEnvelopeForTesting(recipientPublicKeyBase64, payload) {
  const sender = generateEphemeralP256KeyPair();
  const aesKey = deriveSharedAesKey(sender.privateKeyHex, recipientPublicKeyBase64);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-cbc", aesKey, iv);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(payload), "utf8")),
    cipher.final()
  ]);
  const mac = crypto.createHmac("sha256", aesKey).update(Buffer.concat([iv, ciphertext])).digest();
  const envelope = {
    v: 1,
    alg: "ECDH-P256+AES256-CBC-HMAC",
    senderPubKey: sender.publicKeyBase64,
    ciphertext: `${iv.toString("base64")}:${mac.toString("base64")}:${ciphertext.toString("base64")}`
  };
  return Buffer.from(JSON.stringify(envelope), "utf8").toString("base64");
}
function sealGrantBundleForTesting(recipientPublicKeyBase64, payload) {
  return sealEnvelopeForTesting(recipientPublicKeyBase64, payload);
}

// src/notify.ts
import { execFile } from "node:child_process";
function notifyDesktopMatchCode(params) {
  if (process.env.LAZYCOFFEE_DISABLE_NOTIFY === "1" || false || process.platform !== "darwin") {
    return;
  }
  const cleanCode = params.matchCode.replace(/[^\dA-Za-z-]/g, "").slice(0, 12);
  const cleanDomain = params.targetDomain.replace(/[\r\n\t]/g, " ").trim().slice(0, 100);
  if (!cleanCode)
    return;
  const title = "LazyCoffee AI 授权确认码";
  const body = `请在客户端点选安全确认码：${cleanCode}（目标：${cleanDomain || "未知站点"}）`;
  const script = `on run argv
  display notification (item 1 of argv) with title (item 2 of argv) sound name "Glass"
end run`;
  try {
    const child = execFile("osascript", ["-e", script, body, title], { timeout: 3000 }, () => {});
    child.unref();
  } catch {}
}

// src/types.ts
class McpWaitTimeoutError extends Error {
  requestId;
  requestType;
  targetDomain;
  expiresAt;
  minClientVersion;
  clientVersionWarning;
  constructor(requestId, requestType = "credential", targetDomain = "", expiresAt = "", minClientVersion = null, clientVersionWarning = null, message = "等待用户审批超时") {
    super(message);
    this.requestId = requestId;
    this.requestType = requestType;
    this.targetDomain = targetDomain;
    this.expiresAt = expiresAt;
    this.minClientVersion = minClientVersion;
    this.clientVersionWarning = clientVersionWarning;
    this.name = "McpWaitTimeoutError";
  }
}

class McpHttpError extends Error {
  status;
  code;
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
    this.name = "McpHttpError";
  }
}

// src/client.ts
var LEASE_TTL_MS = 15 * 60 * 1000;
var PENDING_SESSION_TTL_MS = 10 * 60 * 1000;
var INTERACTIVE_CONSUME_GRACE_MS = 30 * 60 * 1000;

class LazyCoffeeMcpClient {
  baseUrl;
  agentToken;
  fetchFn;
  notifyOnMatchCode;
  leaseCache = new Map;
  pendingSessions = new Map;
  constructor(options) {
    this.baseUrl = (options.baseUrl || "https://www.lazycoffee.com").replace(/\/+$/, "");
    this.agentToken = options.agentToken.trim();
    this.fetchFn = options.fetchFn || fetch;
    this.notifyOnMatchCode = options.notifyOnMatchCode ?? !options.fetchFn;
  }
  leaseKey(domain, accountHint) {
    return `${domain.trim().toLowerCase()}::${(accountHint || "").trim().toLowerCase()}`;
  }
  tryReadLease(domain, scopes, accountHint) {
    const key = this.leaseKey(domain, accountHint);
    const entry = this.leaseCache.get(key);
    if (!entry)
      return null;
    const now = Date.now();
    if (entry.expiresAtMs <= now) {
      this.leaseCache.delete(key);
      return null;
    }
    if (scopes.includes("totp_code") && entry.grant.totp_valid_for_seconds != null) {
      const issuedMs = Date.parse(entry.grant.issuedAt);
      const validUntilMs = issuedMs + entry.grant.totp_valid_for_seconds * 1000;
      if (now >= validUntilMs) {
        return null;
      }
    }
    const coversAll = scopes.every((s) => entry.scopes.includes(s));
    return coversAll ? entry : null;
  }
  async requestJson(path, init) {
    const url = `${this.baseUrl}${path}`;
    const res = await this.fetchFn(url, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.agentToken}`,
        ...init?.headers || {}
      }
    });
    const text = await res.text();
    let payload;
    try {
      payload = JSON.parse(text);
    } catch {
      throw new McpHttpError(res.status, `HTTP ${res.status}: ${text.slice(0, 120) || res.statusText}`);
    }
    if (!res.ok || payload.success === false) {
      const errCode = payload.code ? `[${payload.code}] ` : "";
      throw new McpHttpError(res.status, `${errCode}${payload.error || `HTTP ${res.status}`}`, payload.code);
    }
    return payload.data;
  }
  pruneExpiredPendingSessions(now = Date.now()) {
    for (const [id, session] of this.pendingSessions.entries()) {
      const consumeGraceMs = session.requestType === "credential" ? 120000 : INTERACTIVE_CONSUME_GRACE_MS;
      const keepUntilMs = Math.max(session.createdAtMs + PENDING_SESSION_TTL_MS, session.expiresAtMs + consumeGraceMs);
      if (now > keepUntilMs) {
        this.pendingSessions.delete(id);
      }
    }
  }
  async createRemoteRequest(params) {
    const domain = params.targetDomain.trim().toLowerCase();
    const ephemeral = generateEphemeralP256KeyPair();
    const created = await this.requestJson("/api/ai-auth/requests", {
      method: "POST",
      body: JSON.stringify({
        requestType: params.requestType,
        targetDomain: domain,
        accountHint: params.accountHint,
        requestedScopes: params.scopes,
        reason: params.reason,
        requestPayload: params.requestPayload,
        ttlSeconds: params.ttlSeconds,
        workspace: params.workspace,
        taskSummary: params.taskSummary,
        ephemeralPubKey: ephemeral.publicKeyBase64,
        requireMatchCode: params.requireMatchCode
      })
    });
    const requestType = created.requestType ?? params.requestType;
    const minClientVersion = created.minClientVersion ?? (requestType === "credential" ? null : "3.4.0");
    const parsedExpires = Date.parse(created.expiresAt);
    const expiresAtMs = Number.isFinite(parsedExpires) ? parsedExpires : Date.now() + PENDING_SESSION_TTL_MS;
    this.pendingSessions.set(created.id, {
      requestId: created.id,
      requestType,
      targetDomain: created.targetDomain,
      accountHint: params.accountHint,
      otpChannel: params.otpChannel,
      scopes: created.requestedScopes ?? params.scopes ?? [],
      matchCode: created.matchCode,
      minClientVersion,
      clientVersionWarning: created.clientVersionWarning ?? null,
      ephemeralPrivateKeyHex: ephemeral.privateKeyHex,
      createdAtMs: Date.now(),
      expiresAtMs
    });
    if (created.matchCode && this.notifyOnMatchCode) {
      notifyDesktopMatchCode({
        targetDomain: created.targetDomain,
        matchCode: created.matchCode
      });
    }
    const pendingInfo = {
      requestId: created.id,
      requestType,
      targetDomain: created.targetDomain,
      matchCode: created.matchCode,
      expiresAt: created.expiresAt,
      minClientVersion,
      compatiblePushDevices: created.compatiblePushDevices,
      clientVersionWarning: created.clientVersionWarning ?? null
    };
    if (params.onPending) {
      params.onPending(pendingInfo);
    }
    return {
      status: "PENDING_APPROVAL",
      requestId: created.id,
      requestType,
      targetDomain: created.targetDomain,
      matchCode: created.matchCode,
      expiresAt: created.expiresAt,
      minClientVersion,
      compatiblePushDevices: created.compatiblePushDevices,
      clientVersionWarning: created.clientVersionWarning ?? null
    };
  }
  async initiateCredentialRequest(input) {
    this.pruneExpiredPendingSessions();
    const domain = input.targetDomain.trim().toLowerCase();
    const cached = this.tryReadLease(domain, input.scopes, input.accountHint);
    if (cached) {
      return {
        status: "CACHED",
        requestId: cached.requestId,
        requestType: "credential",
        targetDomain: domain,
        matchCode: null,
        minClientVersion: null,
        result: {
          requestId: cached.requestId,
          requestType: "credential",
          targetDomain: domain,
          fromLeaseCache: true,
          matchCode: null,
          grant: cached.grant
        }
      };
    }
    return this.createRemoteRequest({
      requestType: "credential",
      targetDomain: domain,
      scopes: input.scopes,
      reason: input.reason,
      workspace: input.workspace,
      taskSummary: input.taskSummary,
      accountHint: input.accountHint,
      requireMatchCode: input.requireMatchCode,
      onPending: input.onPending
    });
  }
  async initiateApprovalRequest(input) {
    this.pruneExpiredPendingSessions();
    return this.createRemoteRequest({
      requestType: "approval",
      targetDomain: input.targetDomain,
      scopes: ["approval"],
      reason: input.reason,
      ttlSeconds: input.ttlSeconds,
      workspace: input.workspace,
      taskSummary: input.taskSummary,
      requireMatchCode: input.requireMatchCode,
      onPending: input.onPending,
      requestPayload: {
        title: input.title,
        summary: input.summary,
        category: input.category ?? "action",
        ...input.riskLevel ? { riskLevel: input.riskLevel } : {},
        ...input.details ? { details: input.details } : {},
        ...input.options ? { options: input.options } : {},
        ...input.referenceUrl ? { referenceUrl: input.referenceUrl } : {},
        ...input.allowNote !== undefined ? { allowNote: input.allowNote } : {}
      }
    });
  }
  async initiateOtpRequest(input) {
    this.pruneExpiredPendingSessions();
    return this.createRemoteRequest({
      requestType: "otp_input",
      targetDomain: input.targetDomain,
      scopes: ["otp_relay"],
      reason: input.reason,
      ttlSeconds: input.ttlSeconds,
      workspace: input.workspace,
      taskSummary: input.taskSummary,
      otpChannel: input.channel,
      requireMatchCode: input.requireMatchCode,
      onPending: input.onPending,
      requestPayload: {
        channel: input.channel,
        ...input.title ? { title: input.title } : {},
        ...input.destinationHint ? { destinationHint: input.destinationHint } : {},
        ...input.senderHint ? { senderHint: input.senderHint } : {},
        ...input.codeLength !== undefined ? { codeLength: input.codeLength } : {},
        ...input.alphanumeric !== undefined ? { alphanumeric: input.alphanumeric } : {}
      }
    });
  }
  async waitAndConsumeAnyRequest(requestId, options) {
    this.pruneExpiredPendingSessions();
    const cleanId = requestId.trim();
    const session = this.pendingSessions.get(cleanId);
    if (!session) {
      throw new Error(`找不到待审批会话 (${cleanId})，可能已过期或已被消费，请重新发起申请`);
    }
    const defaultWaitMs = session.requestType === "credential" ? 300000 : 120000;
    const maxWaitMs = options?.maxWaitMs ?? defaultWaitMs;
    const pollTimeoutMs = options?.waitPollMs ?? 8000;
    const deadline = Date.now() + maxWaitMs;
    let finalStatus = "PENDING";
    let decidedAt = null;
    while (Date.now() < deadline) {
      try {
        const waitRes = await this.requestJson(`/api/ai-auth/requests/${cleanId}/wait?mode=poll&timeoutMs=${pollTimeoutMs}`, { method: "GET" });
        finalStatus = waitRes.status;
        decidedAt = waitRes.decidedAt ?? null;
        if (finalStatus !== "PENDING") {
          break;
        }
      } catch (err) {
        const isTransient = !(err instanceof McpHttpError) || err.status >= 500 || err.status === 429;
        if (!isTransient || Date.now() + 1000 >= deadline) {
          throw err;
        }
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }
    }
    if (finalStatus === "PENDING") {
      throw new McpWaitTimeoutError(cleanId, session.requestType, session.targetDomain, new Date(session.expiresAtMs).toISOString(), session.minClientVersion, session.clientVersionWarning ?? null);
    }
    if (finalStatus === "REJECTED") {
      this.pendingSessions.delete(cleanId);
      if (session.requestType === "credential") {
        throw new Error(`授权未通过，最终状态: ${finalStatus}`);
      }
      let rejectedNote = null;
      let selectedOptionId = null;
      let selectedOptionLabel = null;
      let envelopeDecidedAt = decidedAt;
      try {
        const consumedRej = await this.requestJson(`/api/ai-auth/requests/${cleanId}/consume`, { method: "POST" });
        if (consumedRej.encryptedGrantBundle) {
          if (session.requestType === "approval") {
            const unsealed = unsealEnvelope(consumedRej.encryptedGrantBundle, session.ephemeralPrivateKeyHex);
            rejectedNote = unsealed.userNote ?? null;
            selectedOptionId = unsealed.selectedOptionId ?? null;
            selectedOptionLabel = unsealed.selectedOptionLabel ?? null;
            envelopeDecidedAt = unsealed.decidedAt ?? decidedAt;
          } else {
            const unsealed = unsealEnvelope(consumedRej.encryptedGrantBundle, session.ephemeralPrivateKeyHex);
            rejectedNote = unsealed.userNote ?? null;
            envelopeDecidedAt = unsealed.submittedAt ?? decidedAt;
          }
        }
      } catch (err) {
        if (!(err instanceof McpHttpError) || err.status !== 403) {
          throw err;
        }
      }
      if (session.requestType === "approval") {
        return {
          status: "REJECTED",
          requestId: cleanId,
          requestType: "approval",
          targetDomain: session.targetDomain,
          minClientVersion: session.minClientVersion,
          matchCode: session.matchCode,
          approved: false,
          selectedOptionId,
          selectedOptionLabel,
          userNote: rejectedNote,
          decidedAt: envelopeDecidedAt
        };
      }
      return {
        status: "REJECTED",
        requestId: cleanId,
        requestType: "otp_input",
        targetDomain: session.targetDomain,
        minClientVersion: session.minClientVersion,
        matchCode: session.matchCode,
        approved: false,
        channel: session.otpChannel ?? "other",
        code: null,
        userNote: rejectedNote,
        submittedAt: envelopeDecidedAt
      };
    }
    if (finalStatus !== "APPROVED") {
      this.pendingSessions.delete(cleanId);
      throw new Error(`授权未通过，最终状态: ${finalStatus}`);
    }
    this.pendingSessions.delete(cleanId);
    const consumed = await this.requestJson(`/api/ai-auth/requests/${cleanId}/consume`, {
      method: "POST"
    });
    const resolvedType = consumed.requestType ?? session.requestType;
    if (resolvedType === "approval") {
      const approval = unsealEnvelope(consumed.encryptedGrantBundle, session.ephemeralPrivateKeyHex);
      return {
        status: "APPROVED",
        requestId: cleanId,
        requestType: "approval",
        targetDomain: consumed.targetDomain,
        minClientVersion: session.minClientVersion,
        matchCode: session.matchCode,
        approved: approval.approved !== false,
        selectedOptionId: approval.selectedOptionId ?? null,
        selectedOptionLabel: approval.selectedOptionLabel ?? null,
        userNote: approval.userNote ?? null,
        decidedAt: approval.decidedAt ?? decidedAt
      };
    }
    if (resolvedType === "otp_input") {
      const otp = unsealEnvelope(consumed.encryptedGrantBundle, session.ephemeralPrivateKeyHex);
      return {
        status: "APPROVED",
        requestId: cleanId,
        requestType: "otp_input",
        targetDomain: consumed.targetDomain,
        minClientVersion: session.minClientVersion,
        matchCode: session.matchCode,
        approved: true,
        channel: otp.channel ?? session.otpChannel ?? "other",
        code: otp.code ?? null,
        userNote: otp.userNote ?? null,
        submittedAt: otp.submittedAt ?? decidedAt
      };
    }
    const grant = unsealEnvelope(consumed.encryptedGrantBundle, session.ephemeralPrivateKeyHex);
    if (consumed.remainingConsumes > 0) {
      this.leaseCache.set(this.leaseKey(session.targetDomain, session.accountHint), {
        requestId: cleanId,
        scopes: consumed.requestedScopes,
        grant,
        expiresAtMs: Date.now() + LEASE_TTL_MS
      });
    }
    return {
      requestId: cleanId,
      requestType: "credential",
      targetDomain: consumed.targetDomain,
      fromLeaseCache: false,
      matchCode: session.matchCode,
      grant
    };
  }
  async waitAndConsumeRequest(requestId, options) {
    const res = await this.waitAndConsumeAnyRequest(requestId, options);
    if (res.requestType && res.requestType !== "credential") {
      throw new Error(`请求 ${requestId} 类型为 ${res.requestType}，请使用 waitAndConsumeAnyRequest`);
    }
    return res;
  }
  async requestCredential(input, options) {
    const init = await this.initiateCredentialRequest(input);
    if (init.status === "CACHED" && init.result) {
      return init.result;
    }
    return this.waitAndConsumeRequest(init.requestId, options);
  }
  async requestApproval(input, options) {
    const init = await this.initiateApprovalRequest(input);
    return await this.waitAndConsumeAnyRequest(init.requestId, options);
  }
  async requestOtp(input, options) {
    const init = await this.initiateOtpRequest(input);
    return await this.waitAndConsumeAnyRequest(init.requestId, options);
  }
  clearLeaseCache() {
    this.leaseCache.clear();
    this.pendingSessions.clear();
  }
}

// src/tools.ts
var TOOLS = [
  {
    name: "lazycoffee_request_credential",
    description: "Request human-in-the-loop biometric approval from LazyCoffee to retrieve scoped credentials (account, password, totp_code, notes) via end-to-end ephemeral encryption. Normally waits in a single step while LazyCoffee alerts the user via OS notification and biometric prompt. Only if status=PENDING_USER_APPROVAL with matchCode is returned (concurrent/strict escalation), display the 2-digit matchCode and STOP your turn before calling lazycoffee_wait_for_credential.",
    inputSchema: {
      type: "object",
      properties: {
        targetDomain: {
          type: "string",
          description: "Target website domain or service identifier, e.g. github.com"
        },
        scopes: {
          type: "array",
          items: {
            type: "string",
            enum: ["account", "password", "totp_code", "notes"]
          },
          description: "Minimal required credential fields. Never request raw TOTP seeds."
        },
        workspace: {
          type: "string",
          description: "Current repository, project, or workspace name (e.g. lc-totp-app) to establish exclusive conversation context."
        },
        taskSummary: {
          type: "string",
          description: "Brief summary of the active conversation goal known only to the user and AI."
        },
        reason: {
          type: "string",
          description: 'Specific, concrete action/step requiring this credential (never generic placeholders like "login" or "auth").'
        },
        accountHint: {
          type: "string",
          description: "Optional username/email hint when user has multiple accounts."
        }
      },
      required: ["targetDomain", "scopes", "reason"]
    }
  },
  {
    name: "lazycoffee_get_totp_code",
    description: "Request only the current 6-digit TOTP verification code (without raw password or secret seed) via LazyCoffee human approval. Normally waits in a single step until user approves via OS notification and biometrics. Only if status=PENDING_USER_APPROVAL with matchCode is returned, show the 2-digit matchCode and STOP your turn before calling lazycoffee_wait_for_credential.",
    inputSchema: {
      type: "object",
      properties: {
        targetDomain: {
          type: "string",
          description: "Target website domain, e.g. github.com"
        },
        workspace: {
          type: "string",
          description: "Current repository, project, or workspace name for exclusive approval context."
        },
        taskSummary: {
          type: "string",
          description: "Brief summary of the active conversation goal."
        },
        reason: {
          type: "string",
          description: 'Specific, concrete action/step shown to the user (never generic "login" or "auth").'
        },
        accountHint: {
          type: "string",
          description: "Optional account hint."
        }
      },
      required: ["targetDomain", "reason"]
    }
  },
  {
    name: "lazycoffee_wait_for_credential",
    description: "Resume waiting for a pending LazyCoffee request (after concurrent/strict matchCode escalation or a wait timeout) and atomically consume and decrypt the bundle.",
    inputSchema: {
      type: "object",
      properties: {
        requestId: {
          type: "string",
          description: "The requestId returned by a previous LazyCoffee request tool."
        },
        waitTimeoutSeconds: {
          type: "number",
          description: "Optional wait timeout in seconds (10-300)."
        }
      },
      required: ["requestId"]
    }
  },
  {
    name: "lazycoffee_request_approval",
    description: "Request remote human confirmation/approval (e.g. terms agreement, deployment sign-off, payment confirmation, or choosing among 2-4 options) via LazyCoffee OS push notification and biometric sign-off. Requires LazyCoffee client >= v3.4.0. If the user is away and WAITING_TIMEOUT is returned, call lazycoffee_wait_for_request with the returned requestId to resume waiting.",
    inputSchema: {
      type: "object",
      properties: {
        targetDomain: {
          type: "string",
          description: "Target service, project, or environment identifier, e.g. prod-deploy or stripe.com"
        },
        title: {
          type: "string",
          description: "Short clear title of the approval request (1-120 chars)."
        },
        summary: {
          type: "string",
          description: "Structured summary or key agreement terms for the user to review (1-1500 chars)."
        },
        reason: {
          type: "string",
          description: "Specific task context explaining why this confirmation is needed right now."
        },
        category: {
          type: "string",
          enum: ["agreement", "action", "payment", "deploy", "other"],
          description: "Approval category (default: action)."
        },
        riskLevel: {
          type: "string",
          enum: ["low", "medium", "high"],
          description: "Risk badge level (default: high for agreement/payment, medium otherwise)."
        },
        details: {
          type: "array",
          items: {
            type: "object",
            properties: {
              label: { type: "string" },
              value: { type: "string" }
            },
            required: ["label", "value"]
          },
          description: "Optional up to 8 key-value detail rows."
        },
        options: {
          type: "array",
          items: {
            type: "object",
            properties: {
              id: { type: "string" },
              label: { type: "string" },
              style: { type: "string", enum: ["primary", "default", "danger"] }
            },
            required: ["id", "label"]
          },
          description: "Optional 2-4 decision choices for the user to pick one."
        },
        referenceUrl: {
          type: "string",
          description: "Optional https:// reference URL for the user to inspect full terms/PR."
        },
        allowNote: {
          type: "boolean",
          description: "Whether user can attach an E2EE note when approving or rejecting (default true)."
        },
        workspace: { type: "string" },
        taskSummary: { type: "string" },
        ttlSeconds: {
          type: "number",
          description: "Server-side request lifetime in seconds (60-1800, default 600)."
        },
        waitTimeoutSeconds: {
          type: "number",
          description: "Single-call wait timeout in seconds (10-300, default 120)."
        }
      },
      required: ["targetDomain", "title", "summary", "reason"]
    }
  },
  {
    name: "lazycoffee_request_otp",
    description: "Request a one-time external verification code (SMS, email, or external app code not stored in vault) from the user via LazyCoffee OS push notification and biometric E2EE relay. Requires LazyCoffee client >= v3.4.0 and agent otp_relay scope. Never cached across turns.",
    inputSchema: {
      type: "object",
      properties: {
        targetDomain: {
          type: "string",
          description: "Target website or service requiring the OTP code, e.g. aliyun.com"
        },
        channel: {
          type: "string",
          enum: ["sms", "email", "app", "other"],
          description: "Delivery channel where the user receives the one-time code."
        },
        reason: {
          type: "string",
          description: "Concrete action requiring this one-time code."
        },
        title: {
          type: "string",
          description: "Optional short prompt title (<=120 chars)."
        },
        destinationHint: {
          type: "string",
          description: "Optional masked destination hint, e.g. +86 138****8821 or y***@gmail.com"
        },
        senderHint: {
          type: "string",
          description: "Optional sender name hint, e.g. 阿里云 / GitHub"
        },
        codeLength: {
          type: "number",
          description: "Optional expected OTP code length (4-16)."
        },
        alphanumeric: {
          type: "boolean",
          description: "Set true if code contains letters in addition to digits."
        },
        workspace: { type: "string" },
        taskSummary: { type: "string" },
        ttlSeconds: {
          type: "number",
          description: "Server-side lifetime in seconds (60-600, default 300)."
        },
        waitTimeoutSeconds: {
          type: "number",
          description: "Single-call wait timeout in seconds (10-300, default 120)."
        }
      },
      required: ["targetDomain", "channel", "reason"]
    }
  },
  {
    name: "lazycoffee_wait_for_request",
    description: "Resume waiting for any pending LazyCoffee request (credential, approval, or otp_input) after WAITING_TIMEOUT or matchCode escalation, and atomically consume/decrypt the response. approval/otp_input require LazyCoffee client >= v3.4.0.",
    inputSchema: {
      type: "object",
      properties: {
        requestId: {
          type: "string",
          description: "The requestId returned by lazycoffee_request_approval, lazycoffee_request_otp, or lazycoffee_request_credential."
        },
        waitTimeoutSeconds: {
          type: "number",
          description: "Optional wait timeout in seconds (10-300)."
        }
      },
      required: ["requestId"]
    }
  }
];

// src/server.ts
var SERVER_NAME = package_default.name;
var SERVER_VERSION = package_default.version;
function writeMessage(msg) {
  process.stdout.write(`${JSON.stringify(msg)}
`);
}
var cachedClientEntry = null;
var stdioStarted = false;
function readMcpConfigFallback() {
  try {
    const configPath = path.join(os.homedir(), ".gemini", "config", "mcp_config.json");
    if (!fs.existsSync(configPath))
      return {};
    const raw = JSON.parse(fs.readFileSync(configPath, "utf8"));
    const env = raw.mcpServers?.lazycoffee?.env;
    return {
      agentToken: env?.LAZYCOFFEE_AGENT_TOKEN?.trim(),
      baseUrl: env?.LAZYCOFFEE_API_URL?.trim()
    };
  } catch {
    return {};
  }
}
function createMcpClientFromEnv() {
  let agentToken = (process.env.LAZYCOFFEE_AGENT_TOKEN || "").trim();
  let baseUrl = (process.env.LAZYCOFFEE_API_URL || "").trim();
  if (!agentToken || agentToken.startsWith("REPLACE_")) {
    const fallback = readMcpConfigFallback();
    if (fallback.agentToken && !fallback.agentToken.startsWith("REPLACE_")) {
      agentToken = fallback.agentToken;
    }
    if (!baseUrl && fallback.baseUrl) {
      baseUrl = fallback.baseUrl;
    }
  }
  if (!agentToken || agentToken.startsWith("REPLACE_")) {
    throw new Error("Missing LAZYCOFFEE_AGENT_TOKEN environment variable");
  }
  if (!baseUrl) {
    baseUrl = "https://www.lazycoffee.com";
  }
  const cacheKey = `${baseUrl}::${agentToken}`;
  if (!cachedClientEntry || cachedClientEntry.cacheKey !== cacheKey) {
    cachedClientEntry = {
      cacheKey,
      client: new LazyCoffeeMcpClient({ baseUrl, agentToken })
    };
  }
  return cachedClientEntry.client;
}
function mcpTextResult(payload, isError = false) {
  const text = typeof payload === "string" ? payload : JSON.stringify(payload);
  return isError ? { isError: true, content: [{ type: "text", text }] } : { content: [{ type: "text", text }] };
}
function resolveWaitMs(rawSeconds) {
  if (rawSeconds === undefined || rawSeconds === null)
    return;
  const n = Number(rawSeconds);
  if (!Number.isFinite(n))
    return;
  return Math.min(300, Math.max(1, n)) * 1000;
}
async function finishOrTimeoutResponse(id, client2, init, waitMs) {
  if (init.status === "CACHED" && init.result) {
    return { jsonrpc: "2.0", id: id ?? null, result: mcpTextResult(init.result) };
  }
  if (init.matchCode) {
    const waitTool = init.requestType === "credential" ? "lazycoffee_wait_for_credential" : "lazycoffee_wait_for_request";
    return {
      jsonrpc: "2.0",
      id: id ?? null,
      result: mcpTextResult({
        status: "PENDING_USER_APPROVAL",
        requestId: init.requestId,
        requestType: init.requestType,
        targetDomain: init.targetDomain,
        matchCode: init.matchCode,
        expiresAt: init.expiresAt,
        minClientVersion: init.minClientVersion,
        ...init.clientVersionWarning ? { clientVersionWarning: init.clientVersionWarning } : {},
        nextAction: `Display the 2-digit security matchCode to the user right now and STOP your current turn so the user sees it immediately (do NOT call ${waitTool} in the same turn). Wait until the user confirms they approved in LazyCoffee, then call ${waitTool} with this requestId.`
      })
    };
  }
  try {
    const result = await client2.waitAndConsumeAnyRequest(init.requestId, waitMs ? { maxWaitMs: waitMs } : undefined);
    return { jsonrpc: "2.0", id: id ?? null, result: mcpTextResult(result) };
  } catch (waitErr) {
    if (waitErr instanceof McpWaitTimeoutError) {
      return {
        jsonrpc: "2.0",
        id: id ?? null,
        result: mcpTextResult({
          status: "WAITING_TIMEOUT",
          requestId: waitErr.requestId,
          requestType: waitErr.requestType,
          targetDomain: waitErr.targetDomain,
          expiresAt: waitErr.expiresAt,
          minClientVersion: waitErr.minClientVersion,
          ...waitErr.clientVersionWarning ? { clientVersionWarning: waitErr.clientVersionWarning } : {},
          nextAction: "等待用户响应超时。若请求仍在有效期内，可调用 lazycoffee_wait_for_request 继续等待审批结果。",
          message: "等待用户审批超时。如果用户仍在审批中，可稍后让用户回复继续并调用 lazycoffee_wait_for_request，或重新发起请求。"
        })
      };
    }
    throw waitErr;
  }
}
async function handleMcpRequest(req, clientFactory = createMcpClientFromEnv) {
  if (req.id === undefined || req.method.startsWith("notifications/")) {
    return null;
  }
  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id: req.id ?? null,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: {
          name: SERVER_NAME,
          version: SERVER_VERSION
        }
      }
    };
  }
  if (req.method === "ping") {
    return { jsonrpc: "2.0", id: req.id ?? null, result: {} };
  }
  if (req.method === "resources/list") {
    return { jsonrpc: "2.0", id: req.id ?? null, result: { resources: [] } };
  }
  if (req.method === "prompts/list") {
    return { jsonrpc: "2.0", id: req.id ?? null, result: { prompts: [] } };
  }
  if (req.method === "tools/list") {
    return { jsonrpc: "2.0", id: req.id ?? null, result: { tools: TOOLS } };
  }
  if (req.method === "tools/call") {
    const toolName = req.params?.name;
    const args = req.params?.arguments || {};
    try {
      const client2 = clientFactory();
      if (toolName === "lazycoffee_wait_for_credential" || toolName === "lazycoffee_wait_for_request") {
        const requestId = String(args.requestId || "").trim();
        if (!requestId) {
          return {
            jsonrpc: "2.0",
            id: req.id ?? null,
            result: mcpTextResult("Missing required argument: requestId", true)
          };
        }
        const waitMs = resolveWaitMs(args.waitTimeoutSeconds);
        try {
          const result = await client2.waitAndConsumeAnyRequest(requestId, waitMs ? { maxWaitMs: waitMs } : undefined);
          return { jsonrpc: "2.0", id: req.id ?? null, result: mcpTextResult(result) };
        } catch (waitErr) {
          if (waitErr instanceof McpWaitTimeoutError) {
            return {
              jsonrpc: "2.0",
              id: req.id ?? null,
              result: mcpTextResult({
                status: "WAITING_TIMEOUT",
                requestId: waitErr.requestId,
                requestType: waitErr.requestType,
                targetDomain: waitErr.targetDomain,
                expiresAt: waitErr.expiresAt,
                minClientVersion: waitErr.minClientVersion,
                ...waitErr.clientVersionWarning ? { clientVersionWarning: waitErr.clientVersionWarning } : {},
                nextAction: "用户尚未确认，可在确认后再次调用 lazycoffee_wait_for_request。"
              })
            };
          }
          throw waitErr;
        }
      }
      if (toolName === "lazycoffee_request_approval") {
        const init2 = await client2.initiateApprovalRequest({
          targetDomain: String(args.targetDomain || ""),
          title: String(args.title || ""),
          summary: String(args.summary || ""),
          reason: String(args.reason || ""),
          category: args.category,
          riskLevel: args.riskLevel,
          details: Array.isArray(args.details) ? args.details : undefined,
          options: Array.isArray(args.options) ? args.options : undefined,
          referenceUrl: args.referenceUrl ? String(args.referenceUrl) : undefined,
          allowNote: typeof args.allowNote === "boolean" ? args.allowNote : undefined,
          workspace: args.workspace ? String(args.workspace) : undefined,
          taskSummary: args.taskSummary ? String(args.taskSummary) : undefined,
          ttlSeconds: args.ttlSeconds !== undefined ? Number(args.ttlSeconds) : undefined,
          onPending: (info) => {
            if (info.matchCode) {
              process.stderr.write(`[LazyCoffee] 请在 LazyCoffee App 中点击安全匹配码: ${info.matchCode}
`);
            }
          }
        });
        return await finishOrTimeoutResponse(req.id, client2, init2, resolveWaitMs(args.waitTimeoutSeconds));
      }
      if (toolName === "lazycoffee_request_otp") {
        const init2 = await client2.initiateOtpRequest({
          targetDomain: String(args.targetDomain || ""),
          channel: args.channel,
          reason: String(args.reason || ""),
          title: args.title ? String(args.title) : undefined,
          destinationHint: args.destinationHint ? String(args.destinationHint) : undefined,
          senderHint: args.senderHint ? String(args.senderHint) : undefined,
          codeLength: args.codeLength !== undefined ? Number(args.codeLength) : undefined,
          alphanumeric: typeof args.alphanumeric === "boolean" ? args.alphanumeric : undefined,
          workspace: args.workspace ? String(args.workspace) : undefined,
          taskSummary: args.taskSummary ? String(args.taskSummary) : undefined,
          ttlSeconds: args.ttlSeconds !== undefined ? Number(args.ttlSeconds) : undefined,
          onPending: (info) => {
            if (info.matchCode) {
              process.stderr.write(`[LazyCoffee] 请在 LazyCoffee App 中点击安全匹配码: ${info.matchCode}
`);
            }
          }
        });
        return await finishOrTimeoutResponse(req.id, client2, init2, resolveWaitMs(args.waitTimeoutSeconds));
      }
      if (toolName !== "lazycoffee_request_credential" && toolName !== "lazycoffee_get_totp_code") {
        return {
          jsonrpc: "2.0",
          id: req.id ?? null,
          result: mcpTextResult(`Unknown tool: ${toolName}`, true)
        };
      }
      const scopes = toolName === "lazycoffee_get_totp_code" ? ["account", "totp_code"] : args.scopes || ["account", "totp_code"];
      const init = await client2.initiateCredentialRequest({
        targetDomain: String(args.targetDomain || ""),
        scopes,
        reason: String(args.reason || ""),
        workspace: args.workspace ? String(args.workspace) : undefined,
        taskSummary: args.taskSummary ? String(args.taskSummary) : undefined,
        accountHint: args.accountHint ? String(args.accountHint) : undefined,
        onPending: (info) => {
          if (info.matchCode) {
            process.stderr.write(`[LazyCoffee] 请在 LazyCoffee App 中点击安全匹配码: ${info.matchCode}
`);
          }
        }
      });
      return await finishOrTimeoutResponse(req.id, client2, init, resolveWaitMs(args.waitTimeoutSeconds));
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id: req.id ?? null,
        result: mcpTextResult(err instanceof Error ? err.message : String(err), true)
      };
    }
  }
  return {
    jsonrpc: "2.0",
    id: req.id ?? null,
    error: { code: -32601, message: `Method not found: ${req.method}` }
  };
}
function startStdioServer() {
  if (stdioStarted)
    return;
  stdioStarted = true;
  let buffer = "";
  const processLine = async (rawLine) => {
    const trimmed = rawLine.trim();
    if (!trimmed)
      return;
    try {
      const parsed = JSON.parse(trimmed);
      const response = await handleMcpRequest(parsed);
      if (response)
        writeMessage(response);
    } catch (err) {
      writeMessage({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32700,
          message: err instanceof Error ? err.message : "Parse error"
        }
      });
    }
  };
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk) => {
    buffer += chunk;
    const lines = buffer.split(`
`);
    buffer = lines.pop() || "";
    for (const line of lines) {
      processLine(line);
    }
  });
  process.stdin.on("end", () => {
    if (buffer.trim()) {
      const trailing = buffer;
      buffer = "";
      processLine(trailing);
    }
  });
}
export {
  unsealGrantBundle,
  unsealEnvelope,
  startStdioServer,
  sealGrantBundleForTesting,
  sealEnvelopeForTesting,
  handleMcpRequest,
  generateEphemeralP256KeyPair,
  SERVER_VERSION,
  SERVER_NAME,
  McpWaitTimeoutError,
  McpHttpError,
  LazyCoffeeMcpClient
};
