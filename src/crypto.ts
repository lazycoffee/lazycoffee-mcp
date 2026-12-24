import crypto from 'node:crypto';

export interface EphemeralP256KeyPair {
    publicKeyBase64: string;
    privateKeyHex: string;
}

export interface DecryptedGrantPayload {
    issuer?: string;
    issuedAt: string;
    account?: string;
    password?: string;
    notes?: string;
    totp_code?: string;
    totp_valid_for_seconds?: number;
}

export interface DecryptedApprovalPayload {
    kind: 'approval';
    approved: boolean;
    selectedOptionId?: string | null;
    selectedOptionLabel?: string | null;
    userNote?: string | null;
    decidedAt: string;
}

export interface DecryptedOtpPayload {
    kind: 'otp_input';
    channel: 'sms' | 'email' | 'app' | 'other';
    code?: string | null;
    userNote?: string | null;
    submittedAt: string;
}

/**
 * 生成一次性 ECDH P-256 密钥对（与 Flutter AiGrantCryptoService 互通）。
 */
export function generateEphemeralP256KeyPair(): EphemeralP256KeyPair {
    const ecdh = crypto.createECDH('prime256v1');
    ecdh.generateKeys();
    return {
        publicKeyBase64: ecdh.getPublicKey('base64', 'uncompressed'),
        privateKeyHex: ecdh.getPrivateKey('hex'),
    };
}

function deriveSharedAesKey(privateKeyHex: string, peerPublicKeyBase64: string): Buffer {
    const ecdh = crypto.createECDH('prime256v1');
    ecdh.setPrivateKey(Buffer.from(privateKeyHex, 'hex'));
    const peerBytes = Buffer.from(peerPublicKeyBase64.trim(), 'base64');
    const sharedSecret = ecdh.computeSecret(peerBytes);
    return crypto
        .createHash('sha256')
        .update(Buffer.concat([sharedSecret, Buffer.from('lc_ai_grant_v1', 'utf8')]))
        .digest();
}

/**
 * 使用临时私钥解封客户端端到端加密的任意 JSON 信封（凭据、审批或验证码）。
 */
export function unsealEnvelope<T = Record<string, unknown>>(
    sealedBundleBase64: string,
    recipientPrivateKeyHex: string,
): T {
    const envelopeJson = Buffer.from(sealedBundleBase64.trim(), 'base64').toString('utf8');
    const envelope = JSON.parse(envelopeJson) as {
        v: number;
        alg: string;
        senderPubKey: string;
        ciphertext: string;
    };
    if (
        !envelope ||
        envelope.v !== 1 ||
        envelope.alg !== 'ECDH-P256+AES256-CBC-HMAC' ||
        typeof envelope.senderPubKey !== 'string' ||
        envelope.senderPubKey.trim().length === 0
    ) {
        throw new Error('不支持或无效的密文信封版本/算法');
    }

    const parts = (envelope.ciphertext || '').trim().split(':');
    if (parts.length !== 3) {
        throw new Error('无效的密文信封格式');
    }

    const iv = Buffer.from(parts[0], 'base64');
    const expectedMac = Buffer.from(parts[1], 'base64');
    const ciphertext = Buffer.from(parts[2], 'base64');

    const aesKey = deriveSharedAesKey(recipientPrivateKeyHex, envelope.senderPubKey);
    const computedMac = crypto
        .createHmac('sha256', aesKey)
        .update(Buffer.concat([iv, ciphertext]))
        .digest();

    if (
        expectedMac.length !== computedMac.length ||
        !crypto.timingSafeEqual(expectedMac, computedMac)
    ) {
        throw new Error('端到端密文信封 HMAC 验签失败');
    }

    const decipher = crypto.createDecipheriv('aes-256-cbc', aesKey, iv);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    return JSON.parse(plaintext) as T;
}

/**
 * 使用临时私钥解封客户端端到端加密的凭据信封。
 */
export function unsealGrantBundle(
    sealedBundleBase64: string,
    recipientPrivateKeyHex: string,
): DecryptedGrantPayload {
    return unsealEnvelope<DecryptedGrantPayload>(sealedBundleBase64, recipientPrivateKeyHex);
}

/**
 * 端到端加密写入提案，复用跨端互通的原有信封格式。
 */
export function sealEnvelope(
    recipientPublicKeyBase64: string,
    payload: Record<string, unknown>,
): string {
    const sender = generateEphemeralP256KeyPair();
    const aesKey = deriveSharedAesKey(sender.privateKeyHex, recipientPublicKeyBase64);
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-cbc', aesKey, iv);
    const ciphertext = Buffer.concat([
        cipher.update(Buffer.from(JSON.stringify(payload), 'utf8')),
        cipher.final(),
    ]);
    const mac = crypto
        .createHmac('sha256', aesKey)
        .update(Buffer.concat([iv, ciphertext]))
        .digest();

    const envelope = {
        v: 1,
        alg: 'ECDH-P256+AES256-CBC-HMAC',
        senderPubKey: sender.publicKeyBase64,
        ciphertext: `${iv.toString('base64')}:${mac.toString('base64')}:${ciphertext.toString('base64')}`,
    };
    return Buffer.from(JSON.stringify(envelope), 'utf8').toString('base64');
}

/**
 * 封装端到端密文信封（供跨端互通测试使用）。
 */
export function sealGrantBundleForTesting(
    recipientPublicKeyBase64: string,
    payload: DecryptedGrantPayload,
): string {
    return sealEnvelope(recipientPublicKeyBase64, payload as unknown as Record<string, unknown>);
}

export const sealEnvelopeForTesting = sealEnvelope;

/**
 * Encrypt raw attachment bytes with a per-attachment 32-byte symmetric wrap key.
 * Wire format matches Flutter `VaultCryptoService.encryptBytes`: `iv:mac:ciphertext`
 * where MAC is HMAC-SHA256(key32, iv || ciphertext).
 */
export function sealBytesWithSymmetricKey(bytes: Buffer, key32: Buffer): string {
    if (key32.length !== 32) throw new Error('Symmetric wrap key must be 32 bytes');
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-cbc', key32, iv);
    const ciphertext = Buffer.concat([cipher.update(bytes), cipher.final()]);
    const mac = crypto
        .createHmac('sha256', key32)
        .update(Buffer.concat([iv, ciphertext]))
        .digest();
    return `${iv.toString('base64')}:${mac.toString('base64')}:${ciphertext.toString('base64')}`;
}

/**
 * Decrypt a hybrid attachment blob produced by `sealBytesWithSymmetricKey` or
 * Flutter `VaultCryptoService.encryptBytes`.
 */
export function unsealBytesWithSymmetricKey(blob: string, key32: Buffer): Buffer {
    if (key32.length !== 32) throw new Error('Symmetric wrap key must be 32 bytes');
    const parts = String(blob || '').trim().split(':');
    if (parts.length !== 3) throw new Error('Invalid attachment envelope format');
    const iv = Buffer.from(parts[0], 'base64');
    const expectedMac = Buffer.from(parts[1], 'base64');
    const ciphertext = Buffer.from(parts[2], 'base64');
    if (iv.length !== 16 || expectedMac.length !== 32 || ciphertext.length === 0 || ciphertext.length % 16 !== 0) {
        throw new Error('Invalid attachment envelope dimensions');
    }
    const computedMac = crypto
        .createHmac('sha256', key32)
        .update(Buffer.concat([iv, ciphertext]))
        .digest();
    if (!crypto.timingSafeEqual(expectedMac, computedMac)) {
        throw new Error('Attachment envelope HMAC verification failed');
    }
    const decipher = crypto.createDecipheriv('aes-256-cbc', key32, iv);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/** A legacy client can return more than requested. Do not forward extra
 * fields to the model. Validate the entire set before returning anything. */
export function scopedGrant(grant: DecryptedGrantPayload, scopes: string[]): DecryptedGrantPayload {
    const result: DecryptedGrantPayload = { issuedAt: grant.issuedAt };
    for (const key of scopes) {
        if (key !== 'account' && key !== 'password' && key !== 'notes' && key !== 'totp_code') {
            throw new Error('Invalid credential scope');
        }
        const value = grant[key];
        if (typeof value !== 'string' || !(key === 'password' ? value : value.trim())) {
            throw new Error('授权返回的字段不完整，请在 App 中检查所选账号');
        }
        if (key === 'totp_code') {
            if (!/^(?:\d{6}|\d{8})$/.test(value)) throw new Error('Invalid TOTP code');
            const seconds = grant.totp_valid_for_seconds;
            if (typeof seconds === 'number' && Number.isInteger(seconds) && seconds > 0 && seconds <= 120) {
                result.totp_valid_for_seconds = seconds;
            }
        }
        if (key === 'account' && typeof grant.issuer === 'string') result.issuer = grant.issuer;
        result[key] = value;
    }
    return result;
}
