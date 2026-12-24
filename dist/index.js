// src/server.ts
import fs from "node:fs";
import os from "node:os";
import path2 from "node:path";
// package.json
var package_default = {
  name: "lazycoffee-mcp",
  mcpName: "io.github.lazycoffee/lazycoffee-mcp",
  version: "1.3.0",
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
    url: "git+https://github.com/lazycoffee/lazycoffee-mcp.git"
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
    "lazycoffee-mcp": "dist/cli.js"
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
    test: "node tests/node_smoke.mjs && node --test tests/e2ee_vectors.mjs",
    "test:node": "node tests/node_smoke.mjs && node --test tests/e2ee_vectors.mjs",
    prepublishOnly: "bun run build && npm test",
    start: "bun run src/index.ts"
  }
};

// src/writeProposal.ts
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import path from "node:path";

// src/shared/aiWriteContract.ts
var WRITE_FIELDS = [
  "account",
  "issuer",
  "websiteUrl",
  "password",
  "notes",
  "folder",
  "totp",
  "customFields",
  "attachments"
];
var CLEARABLE_FIELDS = ["websiteUrl", "password", "notes", "folder", "totp", "issuer"];
var MAX_PROPOSAL_BYTES = 32 * 1024;
var MAX_WRITE_DEVICES = 12;
function validWriteFieldNames(keys, allowEmpty = false) {
  return Array.isArray(keys) && (allowEmpty || keys.length > 0) && keys.length <= WRITE_FIELDS.length && new Set(keys).size === keys.length && keys.every((k) => WRITE_FIELDS.includes(k));
}
var UNSAFE_DISPLAY_CHARS = /[\u0000-\u001f\u007f-\u009f\u061c\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069]/u;
function normalizeTarget(value, options) {
  if (typeof value !== "string")
    return "";
  const raw = value.trim().toLowerCase();
  if (!raw || raw.length > 2048 || UNSAFE_DISPLAY_CHARS.test(raw) || /[@\\]/.test(raw))
    return "";
  if (/^[a-z]+:\/\//.test(raw) && !/^https?:\/\//.test(raw))
    return "";
  if (options?.allowProjectPath && /^[\p{L}\p{N}_ -]+(?:[/:][\p{L}\p{N}._ -]+)+$/u.test(raw)) {
    return raw.length <= 255 ? raw : "";
  }
  if (!/[./:?#]/.test(raw))
    return raw.length <= 255 ? raw : "";
  try {
    const u = new URL(raw.includes("://") ? raw : "https://" + raw);
    return u.hostname.replace(/\.$/, "");
  } catch {
    return "";
  }
}
var VAGUE_REASONS = new Set([
  "login",
  "log in",
  "signin",
  "sign in",
  "auth",
  "authenticate",
  "test",
  "cred",
  "credential",
  "credentials",
  "password",
  "totp",
  "otp",
  "code",
  "approval",
  "approve",
  "登录",
  "认证",
  "授权",
  "测试",
  "验证",
  "获取凭据",
  "获取密码",
  "获取验证码",
  "确认"
]);
function isSpecificReason(reason) {
  if (reason.length < 4 || reason.length > 500 || UNSAFE_DISPLAY_CHARS.test(reason))
    return false;
  const normalized = reason.toLowerCase().replace(/^[\s\p{P}\p{S}]+|[\s\p{P}\p{S}]+$/gu, "");
  return normalized.length >= 4 && /\p{L}/u.test(normalized) && !VAGUE_REASONS.has(normalized);
}

// src/shared/credentialFields.ts
class CredentialFieldError extends Error {
  field;
  constructor(field) {
    super(field === "name" ? "名称不能为空" : "Invalid credential field (" + field + ")");
    this.field = field;
  }
}
function invalid(field) {
  throw new CredentialFieldError(field);
}
var MAX_CUSTOM_FIELDS = 20;
var TOTP_ALGORITHMS = ["SHA1", "SHA256", "SHA512"];
var MIN_SECRET_LENGTH = 8;
function stripSecretSeparators(raw) {
  return (raw ?? "").replace(/[\s-]+/g, "").toUpperCase();
}
function inspectCredentialSecret(raw) {
  const normalized = stripSecretSeparators(raw);
  const unpadded = normalized.replace(/=/g, "");
  const tail = unpadded.length % 8;
  const padding = normalized.length - unpadded.length;
  const status = !normalized && !raw?.trim() ? "empty" : /[^a-zA-Z2-7=\s\-]/.test(raw ?? "") || !/^[A-Z2-7]+=*$/.test(normalized) ? "invalid_chars" : unpadded.length < MIN_SECRET_LENGTH ? "too_short" : ![0, 2, 4, 5, 7].includes(tail) || padding !== 0 && padding !== (8 - tail) % 8 ? "invalid_chars" : "valid";
  return { status, normalized, unpadded };
}
function normalizeCredentialSecret(value) {
  if (value != null && typeof value !== "string")
    invalid("secret");
  const result = inspectCredentialSecret(value);
  if (result.status === "empty")
    return null;
  if (result.status !== "valid")
    invalid("secret");
  return result.normalized;
}
function validateCustomFields(value) {
  if (value == null)
    return;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      invalid("customFields");
    }
  }
  if (!Array.isArray(value) || value.length > MAX_CUSTOM_FIELDS)
    invalid("customFields");
  const names = new Set;
  const ids = new Set;
  for (const item of value) {
    if (!item || typeof item.name !== "string" || !item.name.trim() || typeof item.value !== "string" || item.name.includes("\x00") || item.value.includes("\x00") || item.id != null && (typeof item.id !== "string" || item.id.includes("\x00")) || item.type != null && !["text", "multiline", "hidden", "url", "long_text", "textarea", "password", "secure", "uri", "link"].includes(item.type)) {
      invalid("customFields");
    }
    const key = item.name.trim().toLowerCase();
    if (names.has(key) || item.id && ids.has(item.id))
      invalid("customFields");
    names.add(key);
    if (item.id)
      ids.add(item.id);
  }
}
function validateCredentialFields(input, partial = false) {
  if (!input || typeof input !== "object" || Array.isArray(input))
    invalid("record");
  for (const key of [
    "name",
    "issuer",
    "password",
    "notes",
    "website_url",
    "websiteUrl",
    "folder"
  ]) {
    const v = input[key];
    if (v != null && (typeof v !== "string" || v.includes("\x00")))
      invalid(key);
  }
  if ((!partial || input.name !== undefined) && (typeof input.name !== "string" || !input.name.trim()))
    invalid("name");
  normalizeCredentialSecret(input.secret);
  if (input.digits !== undefined && ![6, 8].includes(input.digits))
    invalid("digits");
  if (input.period !== undefined && (!Number.isInteger(input.period) || input.period < 10 || input.period > 120))
    invalid("period");
  if (input.algorithm !== undefined && (typeof input.algorithm !== "string" || !TOTP_ALGORITHMS.some((a) => a === input.algorithm.toUpperCase())))
    invalid("algorithm");
  const folder = typeof input.folder === "string" ? input.folder.trim() : "";
  if (folder && (!/^[\u4e00-\u9fa5a-zA-Z0-9_]+$/.test(folder) || /^_+$/.test(folder)))
    invalid("folder");
  validateCustomFields(input.custom_fields);
  validateCustomFields(input.customFields);
}

// src/shared/attachmentLimits.ts
var MAX_ATTACHMENT_BYTES = 256 * 1024;
var MAX_ATTACHMENTS_PER_RECORD = 5;
var LEGACY_ATTACHMENT_BYTES = 5 * 1024 * 1024;
var MAX_AI_ATTACHMENT_ENVELOPE_CHARS = 4 * Math.ceil((MAX_ATTACHMENT_BYTES + 16) / 3) + 73;
var ALLOWED_ATTACHMENT_EXTENSIONS = [
  "jks",
  "keystore",
  "bks",
  "jceks",
  "p12",
  "pfx",
  "pem",
  "p8",
  "key",
  "pub",
  "der",
  "crt",
  "cer",
  "ppk",
  "json"
];
function sanitizeAttachmentFileName(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed)
    return "attachment.bin";
  const base = trimmed.replaceAll("\\", "/").split("/").pop().replace(/[\x00-\x1F\x7F<>:"|?*]/g, "_").trim();
  if (!base || base === "." || base === "..")
    return "attachment.bin";
  return base.length > 180 ? base.slice(0, 180) : base;
}
function inferAttachmentMimeType(fileName) {
  const lower = fileName.toLowerCase();
  if (lower.endsWith(".jks") || lower.endsWith(".keystore") || lower.endsWith(".bks")) {
    return "application/x-java-keystore";
  }
  if (lower.endsWith(".p12") || lower.endsWith(".pfx")) {
    return "application/x-pkcs12";
  }
  if (lower.endsWith(".pem") || lower.endsWith(".key") || lower.endsWith(".p8") || lower.endsWith(".crt") || lower.endsWith(".cer")) {
    return "application/x-pem-file";
  }
  if (lower.endsWith(".json"))
    return "application/json";
  if (lower.endsWith(".pub"))
    return "text/plain";
  return "application/octet-stream";
}
function bytesMatchAt(bytes, offset, magic) {
  if (bytes.length < offset + magic.length)
    return false;
  for (let i = 0;i < magic.length; i++) {
    if (bytes[offset + i] !== magic[i])
      return false;
  }
  return true;
}
function validateRawKeyAttachment(fileName, bytes, mimeType) {
  if (!bytes || bytes.length <= 0) {
    throw new Error("Attachment is empty.");
  }
  if (bytes.length > MAX_ATTACHMENT_BYTES) {
    throw new Error(`Attachment exceeds ${MAX_ATTACHMENT_BYTES} bytes limit.`);
  }
  const dotIdx = fileName.lastIndexOf(".");
  const ext = dotIdx > 0 ? fileName.slice(dotIdx + 1).toLowerCase() : "";
  if (!ext || !ALLOWED_ATTACHMENT_EXTENSIONS.includes(ext) || mimeType && mimeType.trim().toLowerCase().startsWith("image/")) {
    throw new Error("Choose a key or certificate file. Images and documents are unsupported.");
  }
  const headLen = Math.min(bytes.length, 512);
  let header = "";
  for (let i = 0;i < headLen; i++)
    header += String.fromCharCode(bytes[i]);
  const headerLower = header.trimStart().toLowerCase();
  const asciiAt = (offset, expected) => bytes.length >= offset + expected.length && Array.from(expected).every((ch, i) => bytes[offset + i] === ch.charCodeAt(0));
  if (bytesMatchAt(bytes, 0, [255, 216, 255]) || bytesMatchAt(bytes, 0, [137, 80, 78, 71]) || headerLower.startsWith("gif8") || headerLower.startsWith("%pdf-") || headerLower.includes("<svg") || headerLower.startsWith("bm") || bytesMatchAt(bytes, 0, [73, 73, 42, 0]) || bytesMatchAt(bytes, 0, [77, 77, 0, 42]) || asciiAt(4, "ftyp") || asciiAt(8, "WEBP")) {
    throw new Error("Choose a key or certificate file. Images and documents are unsupported.");
  }
  if (ext === "json") {
    try {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      const obj = JSON.parse(text);
      const isGoogleSa = obj && typeof obj === "object" && !Array.isArray(obj) && typeof obj.private_key === "string" && obj.private_key.includes("PRIVATE KEY-----");
      const isJwk = obj && typeof obj === "object" && !Array.isArray(obj) && ["RSA", "EC", "oct", "OKP"].includes(obj.kty) && ["d", "k", "x", "n"].some((k) => typeof obj[k] === "string" && obj[k].length > 0);
      if (isGoogleSa || isJwk)
        return;
    } catch {}
    throw new Error("JSON attachment must be a Google Service Account or JWK key file.");
  }
}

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
  if (!envelope || envelope.v !== 1 || envelope.alg !== "ECDH-P256+AES256-CBC-HMAC" || typeof envelope.senderPubKey !== "string" || envelope.senderPubKey.trim().length === 0) {
    throw new Error("不支持或无效的密文信封版本/算法");
  }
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
function sealEnvelope(recipientPublicKeyBase64, payload) {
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
  return sealEnvelope(recipientPublicKeyBase64, payload);
}
var sealEnvelopeForTesting = sealEnvelope;
function sealBytesWithSymmetricKey(bytes, key32) {
  if (key32.length !== 32)
    throw new Error("Symmetric wrap key must be 32 bytes");
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-cbc", key32, iv);
  const ciphertext = Buffer.concat([cipher.update(bytes), cipher.final()]);
  const mac = crypto.createHmac("sha256", key32).update(Buffer.concat([iv, ciphertext])).digest();
  return `${iv.toString("base64")}:${mac.toString("base64")}:${ciphertext.toString("base64")}`;
}
function unsealBytesWithSymmetricKey(blob, key32) {
  if (key32.length !== 32)
    throw new Error("Symmetric wrap key must be 32 bytes");
  const parts = String(blob || "").trim().split(":");
  if (parts.length !== 3)
    throw new Error("Invalid attachment envelope format");
  const iv = Buffer.from(parts[0], "base64");
  const expectedMac = Buffer.from(parts[1], "base64");
  const ciphertext = Buffer.from(parts[2], "base64");
  if (iv.length !== 16 || expectedMac.length !== 32 || ciphertext.length === 0 || ciphertext.length % 16 !== 0) {
    throw new Error("Invalid attachment envelope dimensions");
  }
  const computedMac = crypto.createHmac("sha256", key32).update(Buffer.concat([iv, ciphertext])).digest();
  if (!crypto.timingSafeEqual(expectedMac, computedMac)) {
    throw new Error("Attachment envelope HMAC verification failed");
  }
  const decipher = crypto.createDecipheriv("aes-256-cbc", key32, iv);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}
function scopedGrant(grant, scopes) {
  const result = { issuedAt: grant.issuedAt };
  for (const key of scopes) {
    if (key !== "account" && key !== "password" && key !== "notes" && key !== "totp_code") {
      throw new Error("Invalid credential scope");
    }
    const value = grant[key];
    if (typeof value !== "string" || !(key === "password" ? value : value.trim())) {
      throw new Error("授权返回的字段不完整，请在 App 中检查所选账号");
    }
    if (key === "totp_code") {
      if (!/^(?:\d{6}|\d{8})$/.test(value))
        throw new Error("Invalid TOTP code");
      const seconds = grant.totp_valid_for_seconds;
      if (typeof seconds === "number" && Number.isInteger(seconds) && seconds > 0 && seconds <= 120) {
        result.totp_valid_for_seconds = seconds;
      }
    }
    if (key === "account" && typeof grant.issuer === "string")
      result.issuer = grant.issuer;
    result[key] = value;
  }
  return result;
}

// src/writeProposal.ts
function invalid2() {
  throw new Error("Invalid credential proposal. Check operation, targetDomain, reason, fields and clearFields.");
}
function only(obj, keys) {
  return !!obj && typeof obj === "object" && !Array.isArray(obj) && Object.keys(obj).every((k) => keys.includes(k));
}
function prepareWrite(input) {
  if (!only(input, ["operation", "targetDomain", "reason", "fields", "clearFields", "waitTimeoutSeconds"]))
    invalid2();
  const targetDomain = normalizeTarget(input.targetDomain);
  const { operation, fields = {}, clearFields = [] } = input;
  const reason = typeof input.reason === "string" ? input.reason.trim() : "";
  if (!targetDomain || input.targetDomain.length > 255 || !isSpecificReason(reason) || !["create", "update"].includes(operation) || !only(fields, Object.keys(WRITE_PROPERTIES)) || !Array.isArray(clearFields) || !clearFields.every((k) => CLEARABLE_FIELDS.some((c) => c === k)) || input.waitTimeoutSeconds !== undefined && (!Number.isInteger(input.waitTimeoutSeconds) || input.waitTimeoutSeconds < 1 || input.waitTimeoutSeconds > 300))
    invalid2();
  const names = [...Object.keys(fields), ...clearFields];
  if (!validWriteFieldNames(names) || operation === "create" && (!fields.account || clearFields.length))
    invalid2();
  let preparedAttachments;
  let attachmentBlobs;
  for (const [key, value] of Object.entries(fields)) {
    if (key === "totp") {
      if (!only(value, ["secret", "digits", "period", "algorithm"]) || !normalizeCredentialSecret(value.secret) || value.algorithm !== undefined && !TOTP_ALGORITHMS.some((a) => a === value.algorithm))
        invalid2();
      validateCredentialFields(value, true);
    } else if (key === "customFields") {
      if (!Array.isArray(value) || !value.length || value.some((f) => !only(f, ["name", "type", "value"]) || f.type !== undefined && !["text", "multiline", "url", "hidden"].includes(f.type)))
        invalid2();
    } else if (key === "attachments") {
      if (!Array.isArray(value) || !value.length || value.length > MAX_ATTACHMENTS_PER_RECORD) {
        invalid2();
      }
      preparedAttachments = [];
      attachmentBlobs = {};
      for (const item of value) {
        if (!only(item, ["filePath", "fileName"]) || typeof item.filePath !== "string" || !item.filePath || item.filePath.includes("\x00") || !path.isAbsolute(item.filePath) || item.fileName !== undefined && (typeof item.fileName !== "string" || !item.fileName.trim() || item.fileName.includes("\x00"))) {
          invalid2();
        }
        const st = statSync(item.filePath);
        if (!st.isFile() || st.size <= 0 || st.size > MAX_ATTACHMENT_BYTES) {
          throw new Error(`Attachment must be a regular file between 1 byte and ${MAX_ATTACHMENT_BYTES} bytes.`);
        }
        const buf = readFileSync(item.filePath);
        if (buf.length !== st.size || buf.length <= 0 || buf.length > MAX_ATTACHMENT_BYTES) {
          throw new Error(`Attachment size changed while reading or exceeds ${MAX_ATTACHMENT_BYTES} bytes.`);
        }
        const fileName = sanitizeAttachmentFileName(item.fileName ?? path.basename(item.filePath));
        validateRawKeyAttachment(fileName, buf);
        const sha256 = createHash("sha256").update(buf).digest("hex");
        const mimeType = inferAttachmentMimeType(fileName);
        const id = `att_${randomBytes(16).toString("hex")}`;
        const wrapKey = randomBytes(32);
        attachmentBlobs[id] = sealBytesWithSymmetricKey(buf, wrapKey);
        preparedAttachments.push({
          id,
          fileName,
          mimeType,
          sizeBytes: buf.length,
          sha256,
          wrapKeyBase64: wrapKey.toString("base64")
        });
      }
    } else if (typeof value !== "string" || !(key === "password" ? value : value.trim()))
      invalid2();
  }
  validateCredentialFields({ ...fields, name: fields.account }, true);
  const sanitizedFields = preparedAttachments ? { ...fields, attachments: preparedAttachments } : fields;
  const requestId = randomUUID();
  const ephemeral = generateEphemeralP256KeyPair();
  const body = {
    kind: "save_credential",
    requestId,
    operation,
    targetDomain,
    reason,
    replyKey: ephemeral.publicKeyBase64,
    fields: sanitizedFields,
    clearFields
  };
  if (Buffer.byteLength(JSON.stringify(body)) > MAX_PROPOSAL_BYTES)
    throw new Error("Proposal exceeds 32 KiB.");
  return {
    requestId,
    targetDomain,
    ephemeral,
    reason,
    operation,
    names,
    forDevices(keys) {
      if (!Array.isArray(keys) || !keys.length || keys.length > MAX_WRITE_DEVICES)
        invalid2();
      const envelopes = {};
      for (const { keyId, publicKey } of keys) {
        if (!/^[a-f0-9]{64}$/.test(keyId) || envelopes[keyId])
          invalid2();
        envelopes[keyId] = sealEnvelope(publicKey, body);
      }
      return {
        operation,
        fields: names,
        envelopes,
        ...attachmentBlobs ? { attachmentBlobs } : {}
      };
    }
  };
}
function approvedWriteResult(session, receipt) {
  const { operation, fields, editedFields, omittedFields } = receipt;
  if (receipt.requestId !== session.requestId || receipt.kind !== "save_credential" || operation !== "create" && operation !== "update" || operation !== session.writeOperation || !validWriteFieldNames(fields) || !validWriteFieldNames(editedFields, true) || !validWriteFieldNames(omittedFields, true) || editedFields.some((f) => !fields.includes(f)) || !validWriteFieldNames([...fields, ...omittedFields]) || !session.writeFields || [...fields, ...omittedFields].some((f) => !session.writeFields.includes(f)) || fields.length + omittedFields.length !== session.writeFields.length) {
    throw new Error("Invalid write receipt. Check the original request in LazyCoffee before retrying.");
  }
  return {
    requestId: session.requestId,
    requestType: "save_credential",
    status: "APPROVED",
    operation,
    committed: true,
    fields,
    editedFields,
    omittedFields
  };
}
var text = { type: "string", minLength: 1 };
var WRITE_PROPERTIES = {
  account: { ...text, description: "Set the account name. Do not use this for finding the target." },
  issuer: text,
  websiteUrl: text,
  folder: text,
  notes: text,
  password: text,
  totp: {
    type: "object",
    additionalProperties: false,
    required: ["secret"],
    properties: {
      secret: text,
      digits: { enum: [6, 8] },
      period: { type: "integer", minimum: 10, maximum: 120 },
      algorithm: { enum: TOTP_ALGORITHMS }
    }
  },
  customFields: {
    type: "array",
    minItems: 1,
    maxItems: MAX_CUSTOM_FIELDS,
    description: "Upsert by name. Existing fields with other names are retained.",
    items: {
      type: "object",
      additionalProperties: false,
      required: ["name", "value"],
      properties: { name: text, value: { type: "string" }, type: { enum: ["text", "multiline", "hidden", "url"] } }
    }
  },
  attachments: {
    type: "array",
    minItems: 1,
    maxItems: MAX_ATTACHMENTS_PER_RECORD,
    description: "Key or certificate files on the local machine to append to this credential (max 5 files, 256 KiB each; .pem/.p8/.key/.p12/.pfx/.jks/.keystore/.crt/.cer/.der/.pub/.ppk or Google SA/JWK .json). Pass absolute local filePath only — bytes are read and E2EE-sealed locally without entering model context. Append-only; never replaces existing attachments.",
    items: {
      type: "object",
      additionalProperties: false,
      required: ["filePath"],
      properties: {
        filePath: { type: "string", description: "Absolute path to a local key/certificate file (<= 256 KiB)." },
        fileName: { type: "string", description: "Optional display file name override (must keep a supported key/certificate extension)." }
      }
    }
  }
};
var WRITE_TOOL = {
  name: "lazycoffee_save_credential",
  description: "Propose creating or updating one vault record after an explicit user request. " + "The user chooses the account and reviews changes in the phone or desktop app. " + "Never fetch accounts to disambiguate. Omitted fields stay unchanged. " + "Key/certificate attachments may be proposed via local absolute filePath (append-only, up to 5 files x 256 KiB); no deletion or archiving. " + "Use non-sensitive reason and domain only, written in the user's current conversation language. Max 32 KiB metadata. Resume with the same requestId on timeout.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    required: ["operation", "targetDomain", "reason"],
    properties: {
      operation: { enum: ["create", "update"] },
      targetDomain: { ...text, maxLength: 255 },
      reason: {
        type: "string",
        minLength: 4,
        maxLength: 500,
        description: "Specific reason written in the user's current conversation language."
      },
      fields: { type: "object", additionalProperties: false, properties: WRITE_PROPERTIES },
      clearFields: { type: "array", items: { enum: CLEARABLE_FIELDS }, uniqueItems: true },
      waitTimeoutSeconds: { type: "integer", minimum: 1, maximum: 300 }
    },
    oneOf: [
      {
        properties: {
          operation: { const: "create" },
          fields: { required: ["account"] },
          clearFields: { maxItems: 0 }
        },
        required: ["fields"]
      },
      {
        properties: { operation: { const: "update" } },
        anyOf: [
          { required: ["fields"], properties: { fields: { minProperties: 1 } } },
          { required: ["clearFields"], properties: { clearFields: { minItems: 1 } } }
        ]
      }
    ]
  }
};
function recoveredWriteStatus(id, raw) {
  const { requestId, requestType, status, expiresAt, matchCode, committed } = raw;
  if (requestId !== id || requestType !== "save_credential" || status !== "PENDING" && status !== "APPROVED" && status !== "REJECTED" && status !== "EXPIRED" && status !== "CONSUMED" || committed !== (status === "APPROVED" || status === "CONSUMED")) {
    throw new Error("Could not confirm write status. Check the request in LazyCoffee before retrying.");
  }
  const result = { requestId: id, requestType, status, committed, statusOnly: true };
  if (status === "PENDING") {
    if (typeof expiresAt === "string" && Number.isFinite(Date.parse(expiresAt))) {
      result.expiresAt = new Date(expiresAt).toISOString();
    }
    if (typeof matchCode === "string" && /^\d{2}$/.test(matchCode))
      result.matchCode = matchCode;
    result.nextAction = "Show the matchCode if present and wait for the user. Recheck this same requestId. Do not resubmit.";
  }
  return result;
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
  retryAfterSeconds;
  constructor(status, message, code, retryAfterSeconds) {
    super(message);
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
    this.name = "McpHttpError";
  }
}

// src/client.ts
var PENDING_SESSION_TTL_MS = 10 * 60 * 1000;
var INTERACTIVE_CONSUME_GRACE_MS = 30 * 60 * 1000;

class LazyCoffeeMcpClient {
  baseUrl;
  agentToken;
  fetchFn;
  notifyOnMatchCode;
  pendingSessions = new Map;
  constructor(options) {
    const rawBaseUrl = (options.baseUrl || "https://www.lazycoffee.com").replace(/\/+$/, "");
    const parsedBase = new URL(rawBaseUrl);
    const host = parsedBase.hostname.toLowerCase();
    const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
    if (parsedBase.protocol !== "https:" && !(parsedBase.protocol === "http:" && isLoopback)) {
      throw new Error(`Insecure API baseUrl rejected (HTTPS required): ${rawBaseUrl}`);
    }
    this.baseUrl = rawBaseUrl;
    this.agentToken = options.agentToken.trim();
    this.fetchFn = options.fetchFn || fetch;
    this.notifyOnMatchCode = options.notifyOnMatchCode ?? !options.fetchFn;
  }
  async requestJson(path2, init) {
    const url = `${this.baseUrl}${path2}`;
    const res = await this.fetchFn(url, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.agentToken}`,
        "X-App-Version": package_default.version,
        "X-Client-Platform": "mcp",
        "X-Vault-Encryption-Supported": "1",
        ...init?.headers || {}
      }
    });
    const text2 = await res.text();
    let payload;
    try {
      payload = JSON.parse(text2);
    } catch {
      throw new McpHttpError(res.status, `HTTP ${res.status}: ${text2.slice(0, 120) || res.statusText}`);
    }
    if (!res.ok || payload.success === false) {
      const errCode = payload.code ? `[${payload.code}] ` : "";
      const delay = Number(res.headers.get("Retry-After"));
      throw new McpHttpError(res.status, errCode + (payload.error || "HTTP " + res.status), payload.code, Number.isSafeInteger(delay) && delay > 0 ? delay : undefined);
    }
    return payload.data;
  }
  pruneExpiredPendingSessions(now = Date.now()) {
    for (const [id, session] of this.pendingSessions.entries()) {
      const consumeGraceMs = session.requestType === "credential" || session.requestType === "passkey_sign" ? 120000 : INTERACTIVE_CONSUME_GRACE_MS;
      const keepUntilMs = Math.max(session.createdAtMs + PENDING_SESSION_TTL_MS, session.expiresAtMs + consumeGraceMs);
      if (now > keepUntilMs) {
        this.pendingSessions.delete(id);
      }
    }
  }
  async createRemoteRequest(params) {
    const domain = params.targetDomain.trim().toLowerCase();
    const ephemeral = params.write?.ephemeral ?? generateEphemeralP256KeyPair();
    const created = await this.requestJson("/api/ai-auth/requests", {
      method: "POST",
      body: JSON.stringify({
        requestType: params.requestType,
        requestId: params.write?.requestId,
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
    if (requestType !== params.requestType || params.write && created.id !== params.write.requestId) {
      throw new Error("Mismatched request ID or type");
    }
    const minClientVersion = created.minClientVersion ?? (requestType === "credential" ? null : requestType === "passkey_sign" ? "3.8.0" : "3.4.0");
    const parsedExpires = Date.parse(created.expiresAt);
    const expiresAtMs = Number.isFinite(parsedExpires) ? parsedExpires : Date.now() + PENDING_SESSION_TTL_MS;
    this.pendingSessions.set(created.id, {
      requestId: created.id,
      requestType,
      targetDomain: created.targetDomain,
      accountHint: params.accountHint,
      otpChannel: params.otpChannel,
      scopes: [...params.scopes ?? []],
      matchCode: created.matchCode,
      minClientVersion,
      clientVersionWarning: created.clientVersionWarning ?? null,
      writeOperation: params.write?.operation,
      writeFields: params.write?.names,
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
  async initiateWriteRequest(input) {
    this.pruneExpiredPendingSessions();
    const write = prepareWrite(input);
    const { keys } = await this.requestJson("/api/ai-auth/write-keys", { method: "GET" });
    const requestPayload = write.forDevices(keys);
    try {
      return await this.createRemoteRequest({
        requestType: "save_credential",
        write,
        targetDomain: write.targetDomain,
        reason: write.reason,
        requestPayload
      });
    } catch (err) {
      if (err instanceof McpHttpError && err.status < 500)
        throw err;
      this.pendingSessions.set(write.requestId, {
        requestId: write.requestId,
        requestType: "save_credential",
        targetDomain: write.targetDomain,
        scopes: ["credential_write"],
        matchCode: null,
        minClientVersion: null,
        writeOperation: write.operation,
        writeFields: write.names,
        ephemeralPrivateKeyHex: write.ephemeral.privateKeyHex,
        createdAtMs: Date.now(),
        expiresAtMs: Date.now() + 300000
      });
      throw new Error(`提交结果未知，请用 lazycoffee_wait_for_request 续等原申请 ${write.requestId}，请勿重复新建。`);
    }
  }
  async initiateCredentialRequest(input) {
    if (!Array.isArray(input.scopes) || !input.scopes.length || new Set(input.scopes).size !== input.scopes.length || input.scopes.some((k) => !["account", "password", "notes", "totp_code"].includes(k))) {
      throw new Error("Choose the specific credential fields required.");
    }
    this.pruneExpiredPendingSessions();
    const domain = input.targetDomain.trim().toLowerCase();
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
  async initiatePasskeySignRequest(input) {
    this.pruneExpiredPendingSessions();
    return this.createRemoteRequest({
      requestType: "passkey_sign",
      targetDomain: input.rpId,
      scopes: ["passkey"],
      reason: input.reason,
      ttlSeconds: input.ttlSeconds,
      workspace: input.workspace,
      taskSummary: input.taskSummary,
      requireMatchCode: input.requireMatchCode,
      onPending: input.onPending,
      requestPayload: {
        ceremony: input.ceremony,
        rpId: input.rpId,
        origin: input.origin,
        challenge: input.challenge,
        userVerification: input.userVerification,
        ...input.rpName ? { rpName: input.rpName } : {},
        ...input.user ? { user: input.user } : {},
        ...input.allowCredentialIds ? { allowCredentialIds: input.allowCredentialIds } : {},
        ...input.excludeCredentialIds ? { excludeCredentialIds: input.excludeCredentialIds } : {},
        ...input.residentKey ? { residentKey: input.residentKey } : {},
        ...input.algs ? { algs: input.algs } : {}
      }
    });
  }
  async checkWriteStatus(id) {
    if (!/^[a-f0-9-]{36}$/.test(id))
      throw new Error("请在 LazyCoffee 中核对原审批记录，避免重复提交");
    const result = await this.requestJson(`/api/ai-auth/requests/${id}/write-status`, { method: "GET" });
    return recoveredWriteStatus(id, result);
  }
  async waitAndConsumeAnyRequest(requestId, options) {
    this.pruneExpiredPendingSessions();
    const cleanId = requestId.trim();
    const session = this.pendingSessions.get(cleanId);
    if (!session)
      return this.checkWriteStatus(cleanId);
    const defaultWaitMs = session.requestType === "credential" ? 300000 : 120000;
    const maxWaitMs = options?.maxWaitMs ?? defaultWaitMs;
    const pollTimeoutMs = options?.waitPollMs ?? 8000;
    const deadline = Date.now() + maxWaitMs;
    let finalStatus = "PENDING";
    let decidedAt = null;
    while (true) {
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) {
        break;
      }
      const requestPollTimeoutMs = Math.max(1, Math.min(pollTimeoutMs, remainingMs));
      try {
        const waitRes = await this.requestJson(`/api/ai-auth/requests/${cleanId}/wait?mode=poll&timeoutMs=${requestPollTimeoutMs}`, { method: "GET" });
        finalStatus = waitRes.status;
        decidedAt = waitRes.decidedAt ?? null;
        if (finalStatus !== "PENDING") {
          break;
        }
      } catch (err) {
        const isTransient = !(err instanceof McpHttpError) || err.status >= 500;
        if (!isTransient || Date.now() + 1000 >= deadline) {
          if (isTransient && session.requestType === "save_credential") {
            throw new Error(`请用 lazycoffee_wait_for_request 续等 ${cleanId}，请勿重复提交。`);
          }
          throw err;
        }
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }
    }
    if (finalStatus === "PENDING") {
      throw new McpWaitTimeoutError(cleanId, session.requestType, session.targetDomain, new Date(session.expiresAtMs).toISOString(), session.minClientVersion, session.clientVersionWarning ?? null);
    }
    if (session.requestType === "save_credential" && (finalStatus === "REJECTED" || finalStatus === "CONSUMED")) {
      this.pendingSessions.delete(cleanId);
      return {
        requestId: cleanId,
        requestType: "save_credential",
        status: finalStatus,
        operation: session.writeOperation,
        committed: finalStatus === "CONSUMED"
      };
    }
    if (finalStatus === "REJECTED") {
      this.pendingSessions.delete(cleanId);
      if (session.requestType === "credential") {
        let reasonCode = null;
        let rejectedNote2 = null;
        let envelopeDecidedAt2 = decidedAt;
        try {
          const consumedRej = await this.requestJson(`/api/ai-auth/requests/${cleanId}/consume`, { method: "POST" });
          if (consumedRej.encryptedGrantBundle) {
            const unsealed = unsealEnvelope(consumedRej.encryptedGrantBundle, session.ephemeralPrivateKeyHex);
            reasonCode = typeof unsealed.reasonCode === "string" && unsealed.reasonCode.trim() ? unsealed.reasonCode.trim() : null;
            rejectedNote2 = typeof unsealed.userNote === "string" && unsealed.userNote.trim() ? unsealed.userNote.trim() : null;
            envelopeDecidedAt2 = unsealed.decidedAt ?? decidedAt;
          }
        } catch (err) {
          if (!(err instanceof McpHttpError) || err.status !== 403) {
            throw err;
          }
        }
        if (reasonCode || rejectedNote2) {
          const result = {
            status: "REJECTED",
            requestId: cleanId,
            requestType: "credential",
            targetDomain: session.targetDomain,
            minClientVersion: session.minClientVersion,
            matchCode: session.matchCode,
            approved: false,
            reasonCode,
            userNote: rejectedNote2,
            decidedAt: envelopeDecidedAt2
          };
          return result;
        }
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
          } else if (session.requestType === "passkey_sign") {
            const unsealed = unsealEnvelope(consumedRej.encryptedGrantBundle, session.ephemeralPrivateKeyHex);
            rejectedNote = unsealed.userNote ?? null;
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
      if (session.requestType === "passkey_sign") {
        return {
          status: "REJECTED",
          requestId: cleanId,
          requestType: "passkey_sign",
          targetDomain: session.targetDomain,
          minClientVersion: session.minClientVersion,
          matchCode: session.matchCode,
          approved: false,
          payload: null,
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
    const consumed = await this.requestJson(`/api/ai-auth/requests/${cleanId}/consume`, {
      method: "POST"
    }).catch(async (error) => {
      if (session.requestType !== "save_credential")
        throw error;
      try {
        return await this.checkWriteStatus(cleanId);
      } catch {
        throw new Error(`回执状态未知，请用 lazycoffee_wait_for_request 续等 ${cleanId}，请勿重复提交。`);
      }
    });
    if ("committed" in consumed) {
      if (consumed.status !== "PENDING")
        this.pendingSessions.delete(cleanId);
      return consumed;
    }
    this.pendingSessions.delete(cleanId);
    const resolvedType = consumed.requestType ?? session.requestType;
    if (resolvedType !== session.requestType || consumed.requestId !== cleanId) {
      throw new Error("Mismatched receipt");
    }
    if (resolvedType === "save_credential") {
      return approvedWriteResult(session, unsealEnvelope(consumed.encryptedGrantBundle, session.ephemeralPrivateKeyHex));
    }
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
    if (resolvedType === "passkey_sign") {
      const payload = unsealEnvelope(consumed.encryptedGrantBundle, session.ephemeralPrivateKeyHex);
      return {
        status: "APPROVED",
        requestId: cleanId,
        requestType: "passkey_sign",
        targetDomain: consumed.targetDomain,
        minClientVersion: session.minClientVersion,
        matchCode: session.matchCode,
        approved: payload.approved !== false,
        payload,
        userNote: payload.userNote ?? null,
        decidedAt: payload.decidedAt ?? decidedAt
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
    return {
      requestId: cleanId,
      requestType: "credential",
      targetDomain: consumed.targetDomain,
      fromLeaseCache: false,
      matchCode: session.matchCode,
      grant: scopedGrant(grant, session.scopes)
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
    this.pendingSessions.clear();
  }
}

// src/instructions.ts
var SERVER_INSTRUCTIONS = `LazyCoffee MCP runs in PROACTIVE MODE as the user's Human-in-the-Loop E2EE credential, OTP relay, and approval broker.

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

// src/passkey/cdpBridge.ts
import crypto3 from "node:crypto";

// src/passkey/ceremonyStore.ts
var CEREMONY_TTL_MS = 5 * 60 * 1000;

class CeremonyStore {
  queue = [];
  boundByRequestId = new Map;
  waiters = new Set;
  lastIframeBlocked = null;
  prune(now = Date.now()) {
    this.queue = this.queue.filter((c) => now - c.createdAtMs <= CEREMONY_TTL_MS);
    for (const [reqId, c] of this.boundByRequestId.entries()) {
      if (now - c.createdAtMs > 15 * 60 * 1000) {
        this.boundByRequestId.delete(reqId);
      }
    }
  }
  enqueue(ceremony) {
    this.prune();
    for (const waiter of this.waiters) {
      if (!waiter.targetId || waiter.targetId === ceremony.targetId) {
        clearTimeout(waiter.timer);
        this.waiters.delete(waiter);
        waiter.resolve(ceremony);
        return;
      }
    }
    this.queue.push(ceremony);
  }
  abortByHookId(sessionId, hookId) {
    this.queue = this.queue.filter((c) => !(c.sessionId === sessionId && c.hookId === hookId));
    for (const [reqId, c] of this.boundByRequestId.entries()) {
      if (c.sessionId === sessionId && c.hookId === hookId) {
        this.boundByRequestId.delete(reqId);
      }
    }
  }
  dropBySession(sessionId) {
    const dropped = this.queue.filter((c) => c.sessionId === sessionId);
    this.queue = this.queue.filter((c) => c.sessionId !== sessionId);
    for (const [reqId, c] of this.boundByRequestId.entries()) {
      if (c.sessionId === sessionId) {
        this.boundByRequestId.delete(reqId);
      }
    }
    return dropped;
  }
  popNext(targetId) {
    this.prune();
    const idx = targetId ? this.queue.findIndex((c) => c.targetId === targetId) : 0;
    if (idx < 0 || idx >= this.queue.length)
      return null;
    return this.queue.splice(idx, 1)[0];
  }
  waitForNext(targetId, timeoutMs) {
    const immediate = this.popNext(targetId);
    if (immediate)
      return Promise.resolve(immediate);
    const safeTimeoutMs = Math.max(50, timeoutMs);
    return new Promise((resolve) => {
      const waiter = {
        targetId,
        resolve,
        timer: setTimeout(() => {
          this.waiters.delete(waiter);
          resolve(null);
        }, safeTimeoutMs)
      };
      this.waiters.add(waiter);
    });
  }
  bindToRequest(requestId, ceremony) {
    this.boundByRequestId.set(requestId, ceremony);
  }
  getByRequestId(requestId) {
    this.prune();
    return this.boundByRequestId.get(requestId);
  }
  removeByRequestId(requestId) {
    const item = this.boundByRequestId.get(requestId);
    this.boundByRequestId.delete(requestId);
    return item;
  }
  drainAll() {
    for (const waiter of this.waiters) {
      clearTimeout(waiter.timer);
      waiter.resolve(null);
    }
    this.waiters.clear();
    const all = [...this.queue, ...this.boundByRequestId.values()];
    this.queue = [];
    this.boundByRequestId.clear();
    return all;
  }
  recordIframeBlocked(ev) {
    this.lastIframeBlocked = ev;
  }
  getLastIframeBlocked() {
    return this.lastIframeBlocked;
  }
}

// src/passkey/pageHook.ts
function buildPasskeyPageHookSource(bindingName, resolverProp) {
  const bName = JSON.stringify(bindingName);
  const rProp = JSON.stringify(resolverProp);
  return `(() => {
  if (typeof window === 'undefined' || typeof navigator === 'undefined') return;
  if (!navigator.credentials || typeof navigator.credentials.create !== 'function' || typeof navigator.credentials.get !== 'function') {
    return;
  }
  const BINDING = ${bName};
  const RESOLVER = ${rProp};
  if (Object.prototype.hasOwnProperty.call(window, RESOLVER)) return;

  function toUint8Array(buf) {
    if (buf instanceof Uint8Array) return buf;
    if (ArrayBuffer.isView(buf)) {
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    }
    return new Uint8Array(buf);
  }

  function b64urlEncode(buf) {
    const bytes = toUint8Array(buf);
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
  }

  function b64urlDecode(str) {
    const normalized = String(str).replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (normalized.length % 4)) % 4;
    const binary = atob(normalized + '='.repeat(padLen));
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out.buffer;
  }

  function sendBinding(payload) {
    try {
      const fn = window[BINDING];
      if (typeof fn === 'function') {
        fn(JSON.stringify(payload));
        return true;
      }
    } catch (_) {}
    return false;
  }

  const credsProto = typeof CredentialsContainer !== 'undefined' ? CredentialsContainer.prototype : null;
  const resolveTarget = (method) =>
    credsProto && typeof credsProto[method] === 'function' && !Object.prototype.hasOwnProperty.call(navigator.credentials, method)
      ? credsProto
      : navigator.credentials;

  const createTarget = resolveTarget('create');
  const getTarget = resolveTarget('get');
  const origCreate = createTarget.create;
  const origGet = getTarget.get;

  let nextId = 1;
  let active = true;
  const pending = new Map();

  function failAll(name, message) {
    for (const entry of pending.values()) {
      try {
        entry.reject(new DOMException(message, name));
      } catch (_) {}
    }
    pending.clear();
  }

  function buildCredential(kind, resp) {
    const rawIdBuf = b64urlDecode(resp.rawId || resp.credentialId);
    const clientDataBuf = b64urlDecode(resp.clientDataJSON);
    const credId = resp.id || resp.credentialId;
    if (kind === 'create') {
      const attestationBuf = b64urlDecode(resp.attestationObject);
      const authDataBuf = b64urlDecode(resp.authenticatorData);
      const spkiBuf = b64urlDecode(resp.publicKeySpki || resp.publicKey);
      const alg = typeof resp.publicKeyAlgorithm === 'number' ? resp.publicKeyAlgorithm : -7;
      const transports = Array.isArray(resp.transports) ? resp.transports.slice() : ['internal', 'hybrid'];
      return {
        id: credId,
        rawId: rawIdBuf,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        response: {
          clientDataJSON: clientDataBuf,
          attestationObject: attestationBuf,
          getTransports: () => transports.slice(),
          getPublicKeyAlgorithm: () => alg,
          getPublicKey: () => spkiBuf,
          getAuthenticatorData: () => authDataBuf,
        },
        getClientExtensionResults: () => ({ credProps: { rk: true } }),
        toJSON: () => ({
          id: credId,
          rawId: credId,
          type: 'public-key',
          authenticatorAttachment: 'platform',
          clientExtensionResults: { credProps: { rk: true } },
          response: {
            clientDataJSON: resp.clientDataJSON,
            attestationObject: resp.attestationObject,
            authenticatorData: resp.authenticatorData,
            publicKey: resp.publicKeySpki || resp.publicKey,
            publicKeyAlgorithm: alg,
            transports: transports.slice(),
          },
        }),
      };
    }

    const authDataBuf = b64urlDecode(resp.authenticatorData);
    const sigBuf = b64urlDecode(resp.signature);
    const userHandleBuf = resp.userHandle ? b64urlDecode(resp.userHandle) : null;
    return {
      id: credId,
      rawId: rawIdBuf,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSON: clientDataBuf,
        authenticatorData: authDataBuf,
        signature: sigBuf,
        userHandle: userHandleBuf,
      },
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: credId,
        rawId: credId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: resp.clientDataJSON,
          authenticatorData: resp.authenticatorData,
          signature: resp.signature,
          ...(resp.userHandle ? { userHandle: resp.userHandle } : {}),
        },
      }),
    };
  }

  function handleResolverCall(msg) {
    if (!msg || typeof msg !== 'object') return false;
    if (msg.action === 'uninstall') {
      active = false;
      failAll('NotAllowedError', 'LazyCoffee passkey bridge detached');
      try {
        if (createTarget.create === hookedCreate) createTarget.create = origCreate;
        if (getTarget.get === hookedGet) getTarget.get = origGet;
      } catch (_) {}
      try { delete window[RESOLVER]; } catch (_) {}
      return true;
    }
    const entry = pending.get(msg.id);
    if (!entry) return false;
    pending.delete(msg.id);
    if (msg.action === 'complete') {
      entry.resolve(buildCredential(entry.kind, msg.resp));
      return true;
    }
    entry.reject(new DOMException(msg.message || msg.name || 'Error', msg.name || 'NotAllowedError'));
    return true;
  }

  Object.defineProperty(window, RESOLVER, {
    value: handleResolverCall,
    enumerable: false,
    writable: false,
    configurable: true,
  });

  function enqueue(kind, requestPayload, signal) {
    if (signal && signal.aborted) {
      return Promise.reject(new DOMException('aborted', 'AbortError'));
    }
    const id = nextId++;
    return new Promise((resolve, reject) => {
      pending.set(id, { kind, resolve, reject });
      if (signal && typeof signal.addEventListener === 'function') {
        signal.addEventListener('abort', () => {
          if (pending.has(id)) {
            pending.delete(id);
            sendBinding({ kind: 'aborted', id });
            reject(new DOMException('aborted', 'AbortError'));
          }
        }, { once: true });
      }
      const sent = sendBinding({ ...requestPayload, id });
      if (!sent) {
        pending.delete(id);
        reject(new DOMException('LazyCoffee passkey bridge unavailable', 'NotAllowedError'));
      }
    });
  }

  function hookedCreate(options) {
    if (!active || !options || !options.publicKey || options.mediation === 'conditional') {
      return origCreate.call(this, options);
    }
    const pk = options.publicKey;
    if (window !== window.top) {
      sendBinding({ kind: 'iframe_blocked', ceremony: 'create', rpId: pk.rp && pk.rp.id ? String(pk.rp.id) : '' });
      return Promise.reject(new DOMException('Passkey ceremonies in iframes are not supported', 'NotAllowedError'));
    }
    return enqueue('create', {
      kind: 'ceremony',
      ceremony: 'create',
      rpId: pk.rp && pk.rp.id ? String(pk.rp.id) : '',
      rpName: pk.rp && pk.rp.name ? String(pk.rp.name) : '',
      user: pk.user ? {
        id: b64urlEncode(pk.user.id),
        name: String(pk.user.name || ''),
        displayName: pk.user.displayName ? String(pk.user.displayName) : undefined,
      } : null,
      challenge: b64urlEncode(pk.challenge),
      excludeCredentialIds: Array.isArray(pk.excludeCredentials) ? pk.excludeCredentials.map((c) => b64urlEncode(c.id)) : [],
      userVerification: (pk.authenticatorSelection && pk.authenticatorSelection.userVerification) || 'preferred',
      residentKey: (pk.authenticatorSelection && pk.authenticatorSelection.residentKey) || 'preferred',
      algs: Array.isArray(pk.pubKeyCredParams) ? pk.pubKeyCredParams.map((p) => Number(p.alg)) : [],
    }, options.signal);
  }

  function hookedGet(options) {
    if (!active || !options || !options.publicKey || options.mediation === 'conditional') {
      return origGet.call(this, options);
    }
    const pk = options.publicKey;
    if (window !== window.top) {
      sendBinding({ kind: 'iframe_blocked', ceremony: 'get', rpId: pk.rpId ? String(pk.rpId) : '' });
      return Promise.reject(new DOMException('Passkey ceremonies in iframes are not supported', 'NotAllowedError'));
    }
    return enqueue('get', {
      kind: 'ceremony',
      ceremony: 'get',
      rpId: pk.rpId ? String(pk.rpId) : '',
      challenge: b64urlEncode(pk.challenge),
      allowCredentialIds: Array.isArray(pk.allowCredentials) ? pk.allowCredentials.map((c) => b64urlEncode(c.id)) : [],
      userVerification: pk.userVerification || 'preferred',
    }, options.signal);
  }

  createTarget.create = hookedCreate;
  getTarget.get = hookedGet;
})();`;
}

// src/passkey/rpValidator.ts
var RP_ID_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
var IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
var LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
var PASSKEY_PUBLIC_SUFFIXES = new Set([
  "github.io",
  "pages.dev",
  "vercel.app",
  "netlify.app",
  "workers.dev",
  "web.app",
  "firebaseapp.com",
  "herokuapp.com",
  "fly.dev",
  "onrender.com",
  "gitlab.io",
  "bitbucket.io",
  "com.cn",
  "net.cn",
  "org.cn",
  "gov.cn",
  "edu.cn",
  "co.uk",
  "org.uk",
  "ac.uk",
  "com.hk",
  "co.jp",
  "ne.jp",
  "or.jp",
  "com.au",
  "com.tw",
  "org.tw",
  "com.br",
  "co.kr",
  "com.sg",
  "com.my",
  "co.in",
  "co.nz",
  "com.mx"
]);
function assertLoopbackCdpUrl(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) {
    throw new Error("Missing CDP endpoint (pass cdpEndpoint or set LAZYCOFFEE_CDP_ENDPOINT)");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid CDP endpoint URL: ${trimmed}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "ws:") {
    throw new Error(`CDP endpoint must use http:// or ws:// protocol: ${trimmed}`);
  }
  const host = parsed.hostname.toLowerCase();
  if (!LOOPBACK_HOSTS.has(host)) {
    throw new Error(`Refusing non-loopback CDP endpoint host "${host}" (only 127.0.0.1, localhost, ::1 allowed)`);
  }
  return parsed;
}
function isIpLiteral(hostname) {
  const clean = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!clean)
    return false;
  if (clean.includes(":"))
    return true;
  return IPV4_REGEX.test(clean);
}
function validatePasskeyOriginAndRpId(originRaw, requestedRpIdRaw) {
  const trimmed = String(originRaw || "").trim();
  if (!trimmed)
    return { ok: false, reason: "missing_origin" };
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: "invalid_origin" };
  }
  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  const isLocalhost = host === "localhost";
  const isSecure = parsed.protocol === "https:" || parsed.protocol === "http:" && isLocalhost;
  if (!host || !isSecure) {
    return { ok: false, reason: "insecure_origin" };
  }
  if (isIpLiteral(host)) {
    return { ok: false, reason: "ip_literal_not_allowed" };
  }
  const rawRpId = String(requestedRpIdRaw || "").trim().toLowerCase().replace(/\.+$/, "");
  const rpId = rawRpId || host;
  if (rpId.length > 255 || isIpLiteral(rpId) || !RP_ID_LABEL_REGEX.test(rpId)) {
    return { ok: false, reason: "invalid_rp_id" };
  }
  if (PASSKEY_PUBLIC_SUFFIXES.has(rpId)) {
    return { ok: false, reason: "public_suffix_forbidden" };
  }
  if (rpId !== host) {
    if (isLocalhost || !rpId.includes(".") || !host.endsWith(`.${rpId}`)) {
      return { ok: false, reason: "rp_id_mismatch" };
    }
  }
  return { ok: true, origin: parsed.origin, rpId };
}

// src/passkey/wsClient.ts
import crypto2 from "node:crypto";
import net from "node:net";

class NativeWebSocketAdapter {
  ws;
  constructor(ws) {
    this.ws = ws;
  }
  send(text2) {
    if (this.ws.readyState === 1) {
      this.ws.send(text2);
    }
  }
  close() {
    try {
      this.ws.close();
    } catch {}
  }
  onMessage(handler) {
    this.ws.addEventListener("message", (event) => {
      const data = event.data;
      if (typeof data === "string") {
        handler(data);
      } else if (data instanceof ArrayBuffer) {
        handler(Buffer.from(data).toString("utf8"));
      } else if (ArrayBuffer.isView(data)) {
        handler(Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString("utf8"));
      }
    });
  }
  onClose(handler) {
    this.ws.addEventListener("close", () => handler());
  }
  onError(handler) {
    this.ws.addEventListener("error", (event) => {
      const maybeErr = event.error;
      handler(maybeErr instanceof Error ? maybeErr : new Error("WebSocket error"));
    });
  }
}
function encodeClientFrame(opcode, payload) {
  const mask = crypto2.randomBytes(4);
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 128 | opcode & 15;
    header[1] = 128 | len;
  } else if (len <= 65535) {
    header = Buffer.alloc(4);
    header[0] = 128 | opcode & 15;
    header[1] = 128 | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 128 | opcode & 15;
    header[1] = 128 | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  const masked = Buffer.alloc(len);
  for (let i = 0;i < len; i += 1) {
    masked[i] = payload[i] ^ mask[i & 3];
  }
  return Buffer.concat([header, mask, masked]);
}
function tryDecodeServerFrame(buf) {
  if (buf.length < 2)
    return null;
  const b0 = buf[0];
  const b1 = buf[1];
  const fin = (b0 & 128) !== 0;
  const opcode = b0 & 15;
  const isMasked = (b1 & 128) !== 0;
  let payloadLen = b1 & 127;
  let offset = 2;
  if (payloadLen === 126) {
    if (buf.length < 4)
      return null;
    payloadLen = buf.readUInt16BE(2);
    offset = 4;
  } else if (payloadLen === 127) {
    if (buf.length < 10)
      return null;
    const bigLen = buf.readBigUInt64BE(2);
    if (bigLen > BigInt(64 * 1024 * 1024)) {
      throw new Error("WebSocket frame exceeds 64 MiB limit");
    }
    payloadLen = Number(bigLen);
    offset = 10;
  }
  const maskLen = isMasked ? 4 : 0;
  if (buf.length < offset + maskLen + payloadLen)
    return null;
  let payload;
  if (isMasked) {
    const mask = buf.subarray(offset, offset + 4);
    offset += 4;
    payload = Buffer.alloc(payloadLen);
    for (let i = 0;i < payloadLen; i += 1) {
      payload[i] = buf[offset + i] ^ mask[i & 3];
    }
  } else {
    payload = Buffer.from(buf.subarray(offset, offset + payloadLen));
  }
  return {
    fin,
    opcode,
    payload,
    bytesConsumed: offset + payloadLen
  };
}

class RawNodeWebSocket {
  socket;
  buffer = Buffer.alloc(0);
  fragChunks = [];
  fragOpcode = 0;
  closed = false;
  msgHandlers = [];
  closeHandlers = [];
  errHandlers = [];
  constructor(socket, leftover) {
    this.socket = socket;
    this.socket.on("data", (chunk) => this.handleChunk(chunk));
    this.socket.on("close", () => this.emitClose());
    this.socket.on("error", (err) => this.emitError(err));
    if (leftover.length > 0) {
      this.handleChunk(leftover);
    }
  }
  handleChunk(chunk) {
    if (this.closed)
      return;
    this.buffer = Buffer.concat([this.buffer, chunk]);
    try {
      while (this.buffer.length > 0) {
        const frame = tryDecodeServerFrame(this.buffer);
        if (!frame)
          break;
        this.buffer = this.buffer.subarray(frame.bytesConsumed);
        if (frame.opcode === 8) {
          this.close();
          break;
        }
        if (frame.opcode === 9) {
          this.socket.write(encodeClientFrame(10, frame.payload));
          continue;
        }
        if (frame.opcode === 10)
          continue;
        if (frame.opcode === 1 || frame.opcode === 2) {
          if (frame.fin) {
            const text2 = frame.payload.toString("utf8");
            for (const h of this.msgHandlers)
              h(text2);
          } else {
            this.fragOpcode = frame.opcode;
            this.fragChunks = [frame.payload];
          }
        } else if (frame.opcode === 0 && this.fragOpcode !== 0) {
          this.fragChunks.push(frame.payload);
          if (frame.fin) {
            const text2 = Buffer.concat(this.fragChunks).toString("utf8");
            this.fragChunks = [];
            this.fragOpcode = 0;
            for (const h of this.msgHandlers)
              h(text2);
          }
        }
      }
    } catch (err) {
      this.emitError(err instanceof Error ? err : new Error(String(err)));
      this.close();
    }
  }
  emitClose() {
    if (this.closed)
      return;
    this.closed = true;
    for (const h of this.closeHandlers)
      h();
  }
  emitError(err) {
    for (const h of this.errHandlers)
      h(err);
  }
  send(text2) {
    if (this.closed || this.socket.destroyed)
      return;
    this.socket.write(encodeClientFrame(1, Buffer.from(text2, "utf8")));
  }
  close() {
    if (this.closed)
      return;
    try {
      if (!this.socket.destroyed) {
        this.socket.write(encodeClientFrame(8, Buffer.alloc(0)));
        this.socket.end();
      }
    } catch {}
    this.emitClose();
  }
  onMessage(handler) {
    this.msgHandlers.push(handler);
  }
  onClose(handler) {
    this.closeHandlers.push(handler);
  }
  onError(handler) {
    this.errHandlers.push(handler);
  }
}
function connectRawWebSocket(wsUrl) {
  const parsed = new URL(wsUrl);
  if (parsed.protocol !== "ws:") {
    return Promise.reject(new Error(`Only ws:// loopback endpoints are supported by fallback client: ${wsUrl}`));
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, "");
  const port = parsed.port ? Number(parsed.port) : 80;
  const reqPath = `${parsed.pathname || "/"}${parsed.search || ""}`;
  const key = crypto2.randomBytes(16).toString("base64");
  const expectedAccept = crypto2.createHash("sha1").update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    let handshaked = false;
    let headerBuf = Buffer.alloc(0);
    const cleanupReject = (err) => {
      if (handshaked)
        return;
      handshaked = true;
      socket.destroy();
      reject(err);
    };
    socket.setTimeout(1e4, () => cleanupReject(new Error("CDP WebSocket handshake timed out")));
    socket.on("error", (err) => cleanupReject(err));
    socket.on("connect", () => {
      socket.write(`GET ${reqPath} HTTP/1.1\r
` + `Host: ${parsed.host}\r
` + `Upgrade: websocket\r
` + `Connection: Upgrade\r
` + `Sec-WebSocket-Key: ${key}\r
` + `Sec-WebSocket-Version: 13\r
\r
`);
    });
    const onData = (chunk) => {
      headerBuf = Buffer.concat([headerBuf, chunk]);
      const sep = headerBuf.indexOf(`\r
\r
`);
      if (sep === -1)
        return;
      socket.removeListener("data", onData);
      socket.setTimeout(0);
      const head = headerBuf.subarray(0, sep).toString("utf8");
      const leftover = headerBuf.subarray(sep + 4);
      if (!/^HTTP\/1\.[01] 101\b/i.test(head)) {
        cleanupReject(new Error(`CDP WebSocket upgrade failed: ${head.split(`\r
`)[0]}`));
        return;
      }
      const acceptMatch = head.match(/^sec-websocket-accept:\s*(.+)$/im);
      if (!acceptMatch || acceptMatch[1].trim() !== expectedAccept) {
        cleanupReject(new Error("CDP WebSocket Sec-WebSocket-Accept mismatch"));
        return;
      }
      handshaked = true;
      resolve(new RawNodeWebSocket(socket, leftover));
    };
    socket.on("data", onData);
  });
}
async function connectWebSocket(wsUrl) {
  if (typeof globalThis.WebSocket === "function") {
    return new Promise((resolve, reject) => {
      const ws = new globalThis.WebSocket(wsUrl);
      let settled = false;
      const timer = setTimeout(() => {
        if (settled)
          return;
        settled = true;
        try {
          ws.close();
        } catch {}
        reject(new Error("CDP WebSocket connection timed out"));
      }, 1e4);
      ws.addEventListener("open", () => {
        if (settled)
          return;
        settled = true;
        clearTimeout(timer);
        resolve(new NativeWebSocketAdapter(ws));
      });
      ws.addEventListener("error", (event) => {
        if (settled)
          return;
        settled = true;
        clearTimeout(timer);
        const maybeErr = event.error;
        reject(maybeErr instanceof Error ? maybeErr : new Error(`Failed to connect to CDP WebSocket: ${wsUrl}`));
      });
    });
  }
  return connectRawWebSocket(wsUrl);
}

// src/passkey/cdpBridge.ts
function matchesAllowlist(url, allowlist) {
  if (!allowlist || allowlist.length === 0)
    return true;
  for (const pattern of allowlist) {
    const clean = pattern.trim();
    if (!clean)
      continue;
    if (clean === "*")
      return true;
    const escaped = clean.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
    if (new RegExp(`^${escaped}$`, "i").test(url))
      return true;
    if (!clean.includes("*") && url.toLowerCase().startsWith(clean.toLowerCase())) {
      return true;
    }
  }
  return false;
}

class CdpPasskeyBridge {
  ceremonyStore = new CeremonyStore;
  ws = null;
  rpcId = 1;
  pendingRpc = new Map;
  sessions = new Map;
  pendingInits = [];
  bindingName = "";
  resolverProp = "";
  hookSource = "";
  urlAllowlist;
  browserVersion = "";
  get isAttached() {
    return this.ws !== null;
  }
  send(method, params = {}, sessionId, timeoutMs = 1e4) {
    const ws = this.ws;
    if (!ws) {
      return Promise.reject(new Error("CDP bridge is not attached"));
    }
    const id = this.rpcId++;
    const message = { id, method, params };
    if (sessionId)
      message.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingRpc.delete(id);
        reject(new Error(`CDP call timed out: ${method}`));
      }, timeoutMs);
      this.pendingRpc.set(id, { resolve, reject, timer });
      ws.send(JSON.stringify(message));
    });
  }
  handleRawMessage(text2) {
    let msg;
    try {
      msg = JSON.parse(text2);
    } catch {
      return;
    }
    if (typeof msg.id === "number") {
      const rpc = this.pendingRpc.get(msg.id);
      if (!rpc)
        return;
      this.pendingRpc.delete(msg.id);
      clearTimeout(rpc.timer);
      if (msg.error) {
        rpc.reject(new Error(msg.error.message || `CDP error ${msg.error.code}`));
      } else {
        rpc.resolve(msg.result);
      }
      return;
    }
    if (typeof msg.method === "string") {
      this.handleEvent(msg.method, msg.params || {}, msg.sessionId);
    }
  }
  async resolveWsEndpoint(endpoint) {
    const parsed = assertLoopbackCdpUrl(endpoint);
    if (parsed.protocol === "ws:") {
      return parsed.toString();
    }
    const versionUrl = new URL("/json/version", parsed.origin).toString();
    const res = await fetch(versionUrl);
    if (!res.ok) {
      throw new Error(`Failed to fetch CDP version metadata (${res.status}) from ${versionUrl}`);
    }
    const info = await res.json();
    if (!info.webSocketDebuggerUrl) {
      throw new Error(`Missing webSocketDebuggerUrl from ${versionUrl}`);
    }
    this.browserVersion = info.Browser || "";
    return assertLoopbackCdpUrl(info.webSocketDebuggerUrl).toString();
  }
  async attach(options = {}) {
    if (this.ws) {
      await this.detach();
    }
    const endpoint = (options.cdpEndpoint || process.env.LAZYCOFFEE_CDP_ENDPOINT || "").trim();
    const wsUrl = await this.resolveWsEndpoint(endpoint);
    const ws = await connectWebSocket(wsUrl);
    this.ws = ws;
    this.urlAllowlist = options.urlAllowlist?.filter((u) => typeof u === "string" && u.trim());
    const nonce = crypto3.randomBytes(8).toString("hex");
    this.bindingName = `__lcPkBind_${nonce}`;
    this.resolverProp = `__lcPkRes_${nonce}`;
    this.hookSource = buildPasskeyPageHookSource(this.bindingName, this.resolverProp);
    ws.onMessage((text2) => this.handleRawMessage(text2));
    ws.onClose(() => this.handleDisconnect());
    ws.onError(() => {});
    try {
      if (!this.browserVersion) {
        const ver = await this.send("Browser.getVersion");
        this.browserVersion = ver.product || "Chromium";
      }
      await this.send("Target.setDiscoverTargets", { discover: true });
      await this.send("Target.setAutoAttach", {
        autoAttach: true,
        waitForDebuggerOnStart: false,
        flatten: true
      });
      await new Promise((r) => setTimeout(r, 80));
      await Promise.allSettled(this.pendingInits.splice(0));
      const pages = Array.from(this.sessions.values()).map((s) => ({
        targetId: s.targetId,
        url: s.topUrl
      }));
      return {
        status: "ATTACHED",
        browserVersion: this.browserVersion,
        pages
      };
    } catch (err) {
      await this.detach();
      throw err;
    }
  }
  async initSession(session) {
    if (!this.ws)
      return;
    try {
      await this.send("Page.enable", {}, session.sessionId);
      await this.send("Runtime.enable", {}, session.sessionId);
      await this.refreshFrameTree(session);
      await this.send("Runtime.addBinding", { name: this.bindingName }, session.sessionId);
      let needFallbackEval = false;
      try {
        const added = await this.send("Page.addScriptToEvaluateOnNewDocument", { source: this.hookSource, runImmediately: true }, session.sessionId);
        session.scriptIdentifier = added?.identifier;
      } catch {
        const added = await this.send("Page.addScriptToEvaluateOnNewDocument", { source: this.hookSource }, session.sessionId);
        session.scriptIdentifier = added?.identifier;
        needFallbackEval = true;
      }
      if (needFallbackEval && /^https?:/i.test(session.topUrl)) {
        await this.send("Runtime.evaluate", { expression: this.hookSource }, session.sessionId).catch(() => {});
      }
    } catch {}
  }
  async refreshFrameTree(session) {
    try {
      const res = await this.send("Page.getFrameTree", {}, session.sessionId);
      const frame = res.frameTree?.frame;
      if (frame?.id)
        session.topFrameId = frame.id;
      if (typeof frame?.url === "string")
        session.topUrl = frame.url;
    } catch {}
  }
  async handleEvent(method, params, sessionId) {
    if (method === "Target.attachedToTarget") {
      const info = params.targetInfo;
      const attachedSessionId = params.sessionId;
      if (!attachedSessionId || info?.type !== "page")
        return;
      const session2 = {
        sessionId: attachedSessionId,
        targetId: String(info.targetId || ""),
        topFrameId: "",
        topUrl: String(info.url || ""),
        contextToFrame: new Map
      };
      this.sessions.set(attachedSessionId, session2);
      const initPromise = this.initSession(session2);
      session2.initPromise = initPromise;
      this.pendingInits.push(initPromise);
      return;
    }
    if (method === "Target.detachedFromTarget") {
      const detachedId = params.sessionId;
      if (!detachedId)
        return;
      this.sessions.delete(detachedId);
      this.ceremonyStore.dropBySession(detachedId);
      return;
    }
    if (!sessionId)
      return;
    const session = this.sessions.get(sessionId);
    if (!session)
      return;
    if (method === "Page.frameNavigated") {
      const frame = params.frame;
      if (frame && !frame.parentId) {
        session.topFrameId = String(frame.id || session.topFrameId);
        session.topUrl = String(frame.url || session.topUrl);
      }
      return;
    }
    if (method === "Runtime.executionContextCreated") {
      const ctx = params.context;
      const ctxId = ctx?.id;
      const frameId = ctx?.auxData?.frameId;
      if (typeof ctxId === "number" && typeof frameId === "string") {
        session.contextToFrame.set(ctxId, frameId);
      }
      return;
    }
    if (method === "Runtime.executionContextDestroyed") {
      if (typeof params.executionContextId === "number") {
        session.contextToFrame.delete(params.executionContextId);
      }
      return;
    }
    if (method === "Runtime.executionContextsCleared") {
      session.contextToFrame.clear();
      return;
    }
    if (method === "Runtime.bindingCalled" && params.name === this.bindingName) {
      await this.handleBindingCalled(session, params.executionContextId, params.payload);
    }
  }
  async handleBindingCalled(session, executionContextId, rawPayload) {
    let parsed;
    try {
      parsed = JSON.parse(String(rawPayload || ""));
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== "object")
      return;
    if (parsed.kind === "aborted" && typeof parsed.id === "number") {
      this.ceremonyStore.abortByHookId(session.sessionId, parsed.id);
      return;
    }
    if (parsed.kind === "iframe_blocked") {
      this.ceremonyStore.recordIframeBlocked({
        sessionId: session.sessionId,
        ceremony: String(parsed.ceremony || ""),
        rpId: String(parsed.rpId || ""),
        timestampMs: Date.now()
      });
      return;
    }
    if (parsed.kind !== "ceremony" || typeof parsed.id !== "number")
      return;
    await this.refreshFrameTree(session);
    const frameId = session.contextToFrame.get(executionContextId);
    if (!session.topFrameId || !frameId || frameId !== session.topFrameId) {
      await this.evalResolver(session.sessionId, executionContextId, {
        action: "fail",
        id: parsed.id,
        name: "NotAllowedError",
        message: "Passkey ceremonies in iframes are not supported"
      });
      return;
    }
    if (!matchesAllowlist(session.topUrl, this.urlAllowlist)) {
      await this.evalResolver(session.sessionId, executionContextId, {
        action: "fail",
        id: parsed.id,
        name: "NotAllowedError",
        message: "Origin is not permitted by urlAllowlist"
      });
      return;
    }
    const rpCheck = validatePasskeyOriginAndRpId(session.topUrl, parsed.rpId || null);
    if (!rpCheck.ok) {
      await this.evalResolver(session.sessionId, executionContextId, {
        action: "fail",
        id: parsed.id,
        name: "SecurityError",
        message: `Passkey origin/rpId validation failed: ${rpCheck.reason}`
      });
      return;
    }
    const ceremony = {
      ceremonyId: crypto3.randomUUID(),
      hookId: parsed.id,
      sessionId: session.sessionId,
      targetId: session.targetId,
      executionContextId,
      ceremony: parsed.ceremony === "create" ? "create" : "get",
      rpId: rpCheck.rpId,
      origin: rpCheck.origin,
      ...parsed.rpName ? { rpName: String(parsed.rpName) } : {},
      ...parsed.user ? { user: parsed.user } : {},
      challenge: String(parsed.challenge || ""),
      ...Array.isArray(parsed.allowCredentialIds) ? { allowCredentialIds: parsed.allowCredentialIds.map(String) } : {},
      ...Array.isArray(parsed.excludeCredentialIds) ? { excludeCredentialIds: parsed.excludeCredentialIds.map(String) } : {},
      userVerification: parsed.userVerification === "required" || parsed.userVerification === "discouraged" ? parsed.userVerification : "preferred",
      ...parsed.residentKey === "required" || parsed.residentKey === "preferred" || parsed.residentKey === "discouraged" ? { residentKey: parsed.residentKey } : {},
      ...Array.isArray(parsed.algs) ? { algs: parsed.algs.map(Number) } : {},
      createdAtMs: Date.now()
    };
    this.ceremonyStore.enqueue(ceremony);
  }
  async evalResolver(sessionId, executionContextId, message) {
    if (!this.ws || !this.resolverProp)
      return;
    const propJson = JSON.stringify(this.resolverProp);
    const msgJson = JSON.stringify(message);
    const expression = `(() => { const fn = window[${propJson}]; return typeof fn === 'function' ? fn(${msgJson}) : false; })()`;
    await this.send("Runtime.evaluate", { expression, contextId: executionContextId }, sessionId).catch(() => {});
  }
  async completeCeremony(ceremony, resp) {
    await this.evalResolver(ceremony.sessionId, ceremony.executionContextId, {
      action: "complete",
      id: ceremony.hookId,
      resp
    });
  }
  async failCeremony(ceremony, name, message) {
    await this.evalResolver(ceremony.sessionId, ceremony.executionContextId, {
      action: "fail",
      id: ceremony.hookId,
      name,
      message
    });
  }
  handleDisconnect() {
    this.ws = null;
    for (const rpc of this.pendingRpc.values()) {
      clearTimeout(rpc.timer);
      rpc.reject(new Error("CDP connection closed"));
    }
    this.pendingRpc.clear();
    this.sessions.clear();
    this.ceremonyStore.drainAll();
  }
  async detach() {
    const ws = this.ws;
    const pending = this.ceremonyStore.drainAll();
    if (ws) {
      for (const c of pending) {
        await this.failCeremony(c, "NotAllowedError", "LazyCoffee passkey bridge detached");
      }
      const uninstallExpr = `(() => { const fn = window[${JSON.stringify(this.resolverProp)}]; return typeof fn === 'function' ? fn({ action: 'uninstall' }) : false; })()`;
      for (const session of this.sessions.values()) {
        await this.send("Runtime.evaluate", { expression: uninstallExpr }, session.sessionId).catch(() => {});
        if (session.scriptIdentifier) {
          await this.send("Page.removeScriptToEvaluateOnNewDocument", { identifier: session.scriptIdentifier }, session.sessionId).catch(() => {});
        }
        if (this.bindingName) {
          await this.send("Runtime.removeBinding", { name: this.bindingName }, session.sessionId).catch(() => {});
        }
      }
    }
    this.ws = null;
    for (const rpc of this.pendingRpc.values()) {
      clearTimeout(rpc.timer);
      rpc.reject(new Error("CDP bridge detached"));
    }
    this.pendingRpc.clear();
    this.sessions.clear();
    if (ws)
      ws.close();
    return { status: "DETACHED", cancelledCeremonies: pending.length };
  }
}

// src/passkey/passkeyProtocol.ts
import crypto4 from "node:crypto";
function fromB64u(raw) {
  const clean = String(raw || "").trim().replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - clean.length % 4) % 4;
  return Buffer.from(clean + "=".repeat(padLen), "base64");
}
function verifyDecryptedPasskeySign(ceremony, requestId, payload) {
  if (!payload || payload.kind !== "passkey_sign") {
    throw new Error("Invalid passkey_sign payload kind");
  }
  if (payload.requestId !== requestId) {
    throw new Error("passkey_sign requestId mismatch");
  }
  if (payload.ceremony !== ceremony.ceremony) {
    throw new Error(`passkey_sign ceremony mismatch: expected ${ceremony.ceremony}`);
  }
  if (typeof payload.credentialId !== "string" || !payload.credentialId.trim()) {
    throw new Error("Missing credentialId in passkey_sign response");
  }
  if (typeof payload.clientDataJSON !== "string" || typeof payload.authenticatorData !== "string") {
    throw new Error("Missing clientDataJSON or authenticatorData");
  }
  const clientDataText = fromB64u(payload.clientDataJSON).toString("utf8");
  const clientData = JSON.parse(clientDataText);
  const expectedType = ceremony.ceremony === "create" ? "webauthn.create" : "webauthn.get";
  if (clientData.type !== expectedType) {
    throw new Error(`clientDataJSON.type mismatch: expected ${expectedType}`);
  }
  if (clientData.challenge !== ceremony.challenge) {
    throw new Error("clientDataJSON.challenge mismatch");
  }
  if (clientData.origin !== ceremony.origin) {
    throw new Error(`clientDataJSON.origin mismatch: expected ${ceremony.origin}`);
  }
  if (clientData.crossOrigin !== false) {
    throw new Error("clientDataJSON.crossOrigin must be false");
  }
  const authData = fromB64u(payload.authenticatorData);
  if (authData.length < 37) {
    throw new Error("authenticatorData is shorter than 37 bytes");
  }
  const expectedRpIdHash = crypto4.createHash("sha256").update(ceremony.rpId, "utf8").digest();
  if (!authData.subarray(0, 32).equals(expectedRpIdHash)) {
    throw new Error("authenticatorData rpIdHash mismatch");
  }
  const flags = authData[32];
  if ((flags & 1) === 0 || (flags & 4) === 0) {
    throw new Error("authenticatorData must set UP and UV flags");
  }
  if (ceremony.ceremony === "create") {
    if ((flags & 64) === 0) {
      throw new Error("authenticatorData must set AT flag for create ceremony");
    }
    if (typeof payload.attestationObject !== "string" || typeof payload.publicKeySpki !== "string" || payload.publicKeyAlgorithm !== -7) {
      throw new Error("Incomplete create passkey_sign response");
    }
  } else if (typeof payload.signature !== "string" || !payload.signature.trim()) {
    throw new Error("Missing assertion signature in get passkey_sign response");
  }
}
function credentialSuffix(credentialId) {
  const clean = (credentialId || "").trim();
  if (!clean)
    return;
  return clean.length <= 6 ? clean : clean.slice(-6);
}
function toMinimalPasskeySummary(status, ceremony, extra = {}) {
  return {
    status,
    ...extra.requestId ? { requestId: extra.requestId } : {},
    ...ceremony ? { ceremony: ceremony.ceremony, rpId: ceremony.rpId, origin: ceremony.origin } : {},
    ...extra.credentialIdSuffix ? { credentialIdSuffix: extra.credentialIdSuffix } : {},
    ...extra.matchCode !== undefined ? { matchCode: extra.matchCode } : {},
    ...extra.minClientVersion !== undefined ? { minClientVersion: extra.minClientVersion } : {},
    ...extra.clientVersionWarning ? { clientVersionWarning: extra.clientVersionWarning } : {},
    ...extra.nextAction ? { nextAction: extra.nextAction } : {},
    ...extra.message ? { message: extra.message } : {}
  };
}

// src/passkey/passkeyTools.ts
var PASSKEY_TOOLS = [
  {
    name: "lazycoffee_passkey_attach",
    description: "Attach LazyCoffee passkey bridge to a local loopback CDP browser endpoint (127.0.0.1 / localhost / ::1). Installs a WebAuthn hook so passkey ceremonies are fulfilled by the real LazyCoffee App after biometric confirmation — private keys never leave LazyCoffee.",
    inputSchema: {
      type: "object",
      properties: {
        cdpEndpoint: {
          type: "string",
          description: "Optional loopback http:// or ws:// CDP endpoint (defaults to LAZYCOFFEE_CDP_ENDPOINT). Non-loopback hosts are rejected."
        },
        urlAllowlist: {
          type: "array",
          items: { type: "string" },
          description: "Optional list of allowed URL prefixes or wildcard patterns."
        }
      }
    }
  },
  {
    name: "lazycoffee_passkey_sign",
    description: "Fulfill a pending browser passkey registration or sign-in ceremony via LazyCoffee App biometric approval (v3.8.0+ with passkey scope). Origin and challenge are captured strictly from CDP top-level frame metadata — never supplied by the model. Returns only status and summary without cryptographic signature bytes.",
    inputSchema: {
      type: "object",
      properties: {
        reason: {
          type: "string",
          description: "Specific task context explaining why passkey sign-in or registration is needed right now."
        },
        taskSummary: {
          type: "string",
          description: "Brief task summary in the user conversation language."
        },
        workspace: {
          type: "string"
        },
        targetId: {
          type: "string",
          description: "Optional CDP page targetId to pull the ceremony from."
        },
        expectedRpId: {
          type: "string",
          description: "Optional extra safety check: reject if captured rpId does not match."
        },
        waitForCeremonySeconds: {
          type: "number",
          minimum: 5,
          maximum: 120,
          description: "Max seconds to wait for the page to invoke navigator.credentials.create/get (default 30)."
        },
        waitTimeoutSeconds: {
          type: "number",
          minimum: 10,
          maximum: 300,
          description: "Max seconds to wait for user biometric approval (default 120)."
        }
      },
      required: ["reason"]
    }
  },
  {
    name: "lazycoffee_passkey_detach",
    description: "Detach the LazyCoffee passkey CDP bridge, remove injected page hooks, cancel any pending ceremonies with NotAllowedError, and close the WebSocket.",
    inputSchema: {
      type: "object",
      properties: {}
    }
  }
];
async function finalizePasskeyResult(requestId, result, bridge) {
  const ceremony = bridge.ceremonyStore.removeByRequestId(requestId);
  if (!result.approved || result.status !== "APPROVED" || !result.payload) {
    if (ceremony) {
      await bridge.failCeremony(ceremony, "NotAllowedError", result.userNote || "User declined passkey request");
    }
    return toMinimalPasskeySummary("REJECTED", ceremony, {
      requestId,
      matchCode: result.matchCode,
      minClientVersion: result.minClientVersion
    });
  }
  if (!ceremony) {
    return toMinimalPasskeySummary("EXPIRED", undefined, {
      requestId,
      message: "No active browser ceremony bound to this requestId (tab may have closed or detached)."
    });
  }
  try {
    verifyDecryptedPasskeySign(ceremony, requestId, result.payload);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Passkey response verification failed";
    await bridge.failCeremony(ceremony, "SecurityError", msg);
    throw new Error(msg);
  }
  await bridge.completeCeremony(ceremony, result.payload);
  return toMinimalPasskeySummary("APPROVED", ceremony, {
    requestId,
    credentialIdSuffix: credentialSuffix(result.payload.credentialId),
    matchCode: result.matchCode,
    minClientVersion: result.minClientVersion
  });
}
function resolveSeconds(raw, fallback, min, max) {
  if (raw === undefined || raw === null)
    return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n))
    return fallback;
  return Math.min(max, Math.max(min, n));
}
function isPasskeyTool(toolName) {
  return toolName === "lazycoffee_passkey_attach" || toolName === "lazycoffee_passkey_sign" || toolName === "lazycoffee_passkey_detach";
}
async function handlePasskeyToolCall(toolName, args, clientFactory, bridge) {
  if (toolName === "lazycoffee_passkey_attach") {
    return bridge.attach({
      cdpEndpoint: args.cdpEndpoint ? String(args.cdpEndpoint) : undefined,
      urlAllowlist: Array.isArray(args.urlAllowlist) ? args.urlAllowlist.map(String) : undefined
    });
  }
  if (toolName === "lazycoffee_passkey_detach") {
    return bridge.detach();
  }
  if (!bridge.isAttached) {
    throw new Error("Passkey bridge is not attached. Call lazycoffee_passkey_attach first.");
  }
  const waitCeremonySec = resolveSeconds(args.waitForCeremonySeconds, 30, 0.1, 120);
  const waitApprovalMs = resolveSeconds(args.waitTimeoutSeconds, 120, 1, 300) * 1000;
  const targetId = args.targetId ? String(args.targetId).trim() || undefined : undefined;
  const ceremony = await bridge.ceremonyStore.waitForNext(targetId, waitCeremonySec * 1000);
  if (!ceremony) {
    return toMinimalPasskeySummary("NO_CEREMONY", undefined, {
      message: "No pending top-level WebAuthn ceremony detected before timeout."
    });
  }
  if (args.expectedRpId !== undefined && args.expectedRpId !== null && String(args.expectedRpId).trim()) {
    const expected = String(args.expectedRpId).trim().toLowerCase().replace(/\.+$/, "");
    if (expected !== ceremony.rpId) {
      await bridge.failCeremony(ceremony, "SecurityError", `expectedRpId "${expected}" does not match captured rpId "${ceremony.rpId}"`);
      throw new Error(`expectedRpId "${expected}" does not match captured rpId "${ceremony.rpId}"`);
    }
  }
  const client = clientFactory();
  let init;
  try {
    init = await client.initiatePasskeySignRequest({
      ceremony: ceremony.ceremony,
      rpId: ceremony.rpId,
      origin: ceremony.origin,
      rpName: ceremony.rpName,
      user: ceremony.user,
      challenge: ceremony.challenge,
      allowCredentialIds: ceremony.allowCredentialIds,
      excludeCredentialIds: ceremony.excludeCredentialIds,
      userVerification: ceremony.userVerification,
      residentKey: ceremony.residentKey,
      algs: ceremony.algs,
      reason: String(args.reason || ""),
      taskSummary: args.taskSummary ? String(args.taskSummary) : undefined,
      workspace: args.workspace ? String(args.workspace) : undefined,
      onPending: (info) => {
        if (info.matchCode) {
          process.stderr.write(`[LazyCoffee] 请在 LazyCoffee App 中点击安全匹配码: ${info.matchCode}
`);
        }
      }
    });
  } catch (err) {
    await bridge.failCeremony(ceremony, "NotAllowedError", err instanceof Error ? err.message : "Passkey approval request failed");
    throw err;
  }
  bridge.ceremonyStore.bindToRequest(init.requestId, ceremony);
  if (init.matchCode) {
    return toMinimalPasskeySummary("PENDING_USER_APPROVAL", ceremony, {
      requestId: init.requestId,
      matchCode: init.matchCode,
      minClientVersion: init.minClientVersion,
      clientVersionWarning: init.clientVersionWarning,
      nextAction: "Display the 2-digit security matchCode to the user right now and STOP your current turn. Wait until the user confirms approval in LazyCoffee, then call lazycoffee_wait_for_request with this requestId."
    });
  }
  try {
    const result = await client.waitAndConsumeAnyRequest(init.requestId, {
      maxWaitMs: waitApprovalMs
    });
    return await finalizePasskeyResult(init.requestId, result, bridge);
  } catch (err) {
    if (err instanceof McpWaitTimeoutError) {
      return toMinimalPasskeySummary("WAITING_TIMEOUT", ceremony, {
        requestId: err.requestId,
        minClientVersion: err.minClientVersion,
        clientVersionWarning: err.clientVersionWarning,
        nextAction: "等待用户响应超时。若请求仍在有效期内，可调用 lazycoffee_wait_for_request 继续等待并自动回填页面。"
      });
    }
    bridge.ceremonyStore.removeByRequestId(init.requestId);
    await bridge.failCeremony(ceremony, "NotAllowedError", err instanceof Error ? err.message : "Passkey signing failed or expired");
    throw err;
  }
}

// src/tools.ts
var TOOLS = [
  {
    name: "lazycoffee_request_credential",
    description: "PROACTIVE CREDENTIAL BROKER: Call automatically when login credentials or API secrets are needed instead of asking the user to paste secrets in chat or take over login manually (when password/TOTP login is supported without CAPTCHA). Request human-in-the-loop biometric approval from LazyCoffee to retrieve scoped credentials (account, password, totp_code, notes) via end-to-end ephemeral encryption. Normally waits in a single step while LazyCoffee alerts the user via OS notification and biometric prompt. Only if status=PENDING_USER_APPROVAL with matchCode is returned (concurrent/strict escalation), display the 2-digit matchCode and STOP your turn before calling lazycoffee_wait_for_credential.",
    inputSchema: {
      type: "object",
      properties: {
        targetDomain: {
          type: "string",
          description: "Target website domain or service identifier, e.g. github.com"
        },
        scopes: {
          type: "array",
          minItems: 1,
          uniqueItems: true,
          items: {
            type: "string",
            enum: ["account", "password", "totp_code", "notes"]
          },
          description: "Minimal required credential fields. Never request raw TOTP seeds."
        },
        workspace: {
          type: "string",
          description: "Current repository, project, or workspace name (e.g. lc-totp-app) to help the user recognize the task."
        },
        taskSummary: {
          type: "string",
          description: "Brief task summary shown to the user and visible to the service. Write in the user's current conversation language and omit sensitive details."
        },
        reason: {
          type: "string",
          description: `Specific, concrete action/step requiring this credential (never generic placeholders like "login" or "auth"). Write in the user's current conversation language.`
        },
        accountHint: {
          type: "string",
          description: "Optional username, email, or phone hint. Always pass it whenever known from the conversation or page so LazyCoffee can automatically filter and pre-select the matching account."
        }
      },
      required: ["targetDomain", "scopes", "reason"]
    }
  },
  {
    name: "lazycoffee_get_totp_code",
    description: "PROACTIVE 2FA TOTP: Call automatically whenever a 6- or 8-digit authenticator/TOTP code is required during login or verification instead of asking the user to type the code in chat. Request only the current 6- or 8-digit TOTP verification code (without an account name, password or secret seed) via LazyCoffee human approval. Normally waits in a single step until user approves via OS notification and biometrics. Only if status=PENDING_USER_APPROVAL with matchCode is returned, show the 2-digit matchCode and STOP your turn before calling lazycoffee_wait_for_credential.",
    inputSchema: {
      type: "object",
      properties: {
        targetDomain: {
          type: "string",
          description: "Target website domain, e.g. github.com"
        },
        workspace: {
          type: "string",
          description: "Current repository, project, or workspace name to help the user check the request."
        },
        taskSummary: {
          type: "string",
          description: "Brief summary of the active conversation goal. Write in the user's current conversation language."
        },
        reason: {
          type: "string",
          description: `Specific, concrete action/step shown to the user (never generic "login" or "auth"). Write in the user's current conversation language.`
        },
        accountHint: {
          type: "string",
          description: "Optional username, email, or phone hint. Always pass it whenever known from the conversation or page so LazyCoffee can automatically filter and pre-select the matching account."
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
    description: "PROACTIVE REMOTE APPROVAL: Call when a high-risk action (terms agreement, deployment sign-off, payment confirmation, or choosing among 2-4 options) benefits from remote biometric sign-off via LazyCoffee OS push notification. Requires LazyCoffee client >= v3.4.0. If the user is away and WAITING_TIMEOUT is returned, call lazycoffee_wait_for_request with the returned requestId to resume waiting.",
    inputSchema: {
      type: "object",
      properties: {
        targetDomain: {
          type: "string",
          description: "Target service, project, or environment identifier, e.g. prod-deploy or stripe.com"
        },
        title: {
          type: "string",
          description: "Short clear title of the approval request (1-120 chars). Write in the user's current conversation language."
        },
        summary: {
          type: "string",
          description: "Structured summary or key agreement terms for the user to review (1-1500 chars). Write in the user's current conversation language."
        },
        reason: {
          type: "string",
          description: "Specific task context explaining why this confirmation is needed right now. Write in the user's current conversation language."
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
          description: "Optional up to 8 key-value detail rows. Write labels and values in the user's current conversation language."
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
          description: "Optional 2-4 decision choices for the user to pick one. Write labels in the user's current conversation language."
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
        taskSummary: { type: "string", description: "Brief task summary in the user's current conversation language." },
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
    description: 'PROACTIVE OTP RELAY: Call automatically whenever a browser, web form, or CLI requires an external one-time verification code (SMS, email, or external app code). First trigger "Send code / 发送验证码" (stop only if blocked by a CAPTCHA/human check), then immediately invoke this tool instead of asking the user to type the code in chat or fill it manually. Requests the code via LazyCoffee OS push notification and biometric E2EE relay. Requires LazyCoffee client >= v3.4.0 and agent otp_relay scope. Never cached across turns.',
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
          description: "Concrete action requiring this one-time code. Write in the user's current conversation language."
        },
        title: {
          type: "string",
          description: "Optional short prompt title (<=120 chars). Write in the user's current conversation language."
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
        taskSummary: { type: "string", description: "Brief task summary in the user's current conversation language." },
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
  WRITE_TOOL,
  ...PASSKEY_TOOLS,
  {
    name: "lazycoffee_wait_for_request",
    description: "Resume waiting for a pending credential, approval, otp_input, save_credential or passkey_sign request using the original requestId. Do not resubmit on timeout.",
    inputSchema: {
      type: "object",
      properties: {
        requestId: {
          type: "string",
          description: "The requestId returned by any LazyCoffee request tool."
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
var defaultPasskeyBridge = new CdpPasskeyBridge;
var stdioStarted = false;
function readMcpConfigFallback() {
  try {
    const configPath = path2.join(os.homedir(), ".gemini", "config", "mcp_config.json");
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
  const text2 = typeof payload === "string" ? payload : JSON.stringify(payload);
  return isError ? { isError: true, content: [{ type: "text", text: text2 }] } : { content: [{ type: "text", text: text2 }] };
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
          message: "等待用户审批超时，请保留原 requestId 并调用 lazycoffee_wait_for_request 续等，避免重复提交。"
        })
      };
    }
    throw waitErr;
  }
}
async function handleMcpRequest(req, clientFactory = createMcpClientFromEnv, passkeyBridge = defaultPasskeyBridge) {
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
        },
        instructions: SERVER_INSTRUCTIONS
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
      if (isPasskeyTool(toolName)) {
        const payload = await handlePasskeyToolCall(toolName, args, clientFactory, passkeyBridge);
        return { jsonrpc: "2.0", id: req.id ?? null, result: mcpTextResult(payload) };
      }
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
          if (result.requestType === "passkey_sign") {
            const summary = await finalizePasskeyResult(requestId, result, passkeyBridge);
            return { jsonrpc: "2.0", id: req.id ?? null, result: mcpTextResult(summary) };
          }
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
      if (toolName === "lazycoffee_save_credential") {
        const init2 = await client2.initiateWriteRequest(args);
        return await finishOrTimeoutResponse(req.id, client2, init2, resolveWaitMs(args.waitTimeoutSeconds));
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
      const scopes = toolName === "lazycoffee_get_totp_code" ? ["totp_code"] : args.scopes;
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
      const issue = err instanceof McpHttpError && err.status === 429 ? {
        status: err.code === "REQUEST_PENDING" ? err.code : "RATE_LIMIT_EXCEEDED",
        retryAfterSeconds: err.retryAfterSeconds,
        nextAction: err.code === "REQUEST_PENDING" ? "Do not resubmit. Wait using the original requestId if available." : "Stop automatic retries. Tell the user and wait for a new instruction."
      } : err instanceof Error ? err.message : String(err);
      return {
        jsonrpc: "2.0",
        id: req.id ?? null,
        result: mcpTextResult(issue, true)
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
  verifyDecryptedPasskeySign,
  unsealGrantBundle,
  unsealEnvelope,
  unsealBytesWithSymmetricKey,
  toMinimalPasskeySummary,
  startStdioServer,
  sealGrantBundleForTesting,
  sealEnvelopeForTesting,
  sealEnvelope,
  sealBytesWithSymmetricKey,
  scopedGrant,
  handleMcpRequest,
  generateEphemeralP256KeyPair,
  credentialSuffix,
  SERVER_VERSION,
  SERVER_NAME,
  SERVER_INSTRUCTIONS,
  McpWaitTimeoutError,
  McpHttpError,
  LazyCoffeeMcpClient,
  CdpPasskeyBridge
};
