import { CredentialFieldError } from './credentialFields';

export const MAX_ATTACHMENT_BYTES = 256 * 1024;
export const MAX_ATTACHMENTS_PER_RECORD = 5;
export const LEGACY_ATTACHMENT_BYTES = 5 * 1024 * 1024;
export const MAX_AI_ATTACHMENT_ENVELOPE_CHARS = 4 * Math.ceil((MAX_ATTACHMENT_BYTES + 16) / 3) + 73;
export const ATTACHMENT_ID_REGEX = /^[a-zA-Z0-9_-]{8,80}$/;
export const ALLOWED_ATTACHMENT_EXTENSIONS = [
    'jks',
    'keystore',
    'bks',
    'jceks',
    'p12',
    'pfx',
    'pem',
    'p8',
    'key',
    'pub',
    'der',
    'crt',
    'cer',
    'ppk',
    'json',
] as const;
const extensions = /\.(?:jks|keystore|bks|jceks|p12|pfx|pem|p8|key|pub|der|crt|cer|ppk|json)$/i;

export function sanitizeAttachmentFileName(raw: string): string {
    const trimmed = String(raw || '').trim();
    if (!trimmed) return 'attachment.bin';
    const base = trimmed
        .replaceAll('\\', '/')
        .split('/')
        .pop()!
        .replace(/[\x00-\x1F\x7F<>:"|?*]/g, '_')
        .trim();
    if (!base || base === '.' || base === '..') return 'attachment.bin';
    return base.length > 180 ? base.slice(0, 180) : base;
}

export function inferAttachmentMimeType(fileName: string): string {
    const lower = fileName.toLowerCase();
    if (lower.endsWith('.jks') || lower.endsWith('.keystore') || lower.endsWith('.bks')) {
        return 'application/x-java-keystore';
    }
    if (lower.endsWith('.p12') || lower.endsWith('.pfx')) {
        return 'application/x-pkcs12';
    }
    if (
        lower.endsWith('.pem') ||
        lower.endsWith('.key') ||
        lower.endsWith('.p8') ||
        lower.endsWith('.crt') ||
        lower.endsWith('.cer')
    ) {
        return 'application/x-pem-file';
    }
    if (lower.endsWith('.json')) return 'application/json';
    if (lower.endsWith('.pub')) return 'text/plain';
    return 'application/octet-stream';
}

function bytesMatchAt(bytes: Uint8Array, offset: number, magic: readonly number[]): boolean {
    if (bytes.length < offset + magic.length) return false;
    for (let i = 0; i < magic.length; i++) {
        if (bytes[offset + i] !== magic[i]) return false;
    }
    return true;
}

/**
 * Validate raw key/certificate attachment bytes without echoing file contents.
 * Matches Flutter `KeyAttachmentPolicy.validate`.
 */
export function validateRawKeyAttachment(fileName: string, bytes: Uint8Array, mimeType?: string): void {
    if (!bytes || bytes.length <= 0) {
        throw new Error('Attachment is empty.');
    }
    if (bytes.length > MAX_ATTACHMENT_BYTES) {
        throw new Error(`Attachment exceeds ${MAX_ATTACHMENT_BYTES} bytes limit.`);
    }
    const dotIdx = fileName.lastIndexOf('.');
    const ext = dotIdx > 0 ? fileName.slice(dotIdx + 1).toLowerCase() : '';
    if (
        !ext ||
        !ALLOWED_ATTACHMENT_EXTENSIONS.includes(ext as (typeof ALLOWED_ATTACHMENT_EXTENSIONS)[number]) ||
        (mimeType && mimeType.trim().toLowerCase().startsWith('image/'))
    ) {
        throw new Error('Choose a key or certificate file. Images and documents are unsupported.');
    }

    const headLen = Math.min(bytes.length, 512);
    let header = '';
    for (let i = 0; i < headLen; i++) header += String.fromCharCode(bytes[i]);
    const headerLower = header.trimStart().toLowerCase();
    const asciiAt = (offset: number, expected: string) =>
        bytes.length >= offset + expected.length &&
        Array.from(expected).every((ch, i) => bytes[offset + i] === ch.charCodeAt(0));

    if (
        bytesMatchAt(bytes, 0, [0xff, 0xd8, 0xff]) ||
        bytesMatchAt(bytes, 0, [0x89, 0x50, 0x4e, 0x47]) ||
        headerLower.startsWith('gif8') ||
        headerLower.startsWith('%pdf-') ||
        headerLower.includes('<svg') ||
        headerLower.startsWith('bm') ||
        bytesMatchAt(bytes, 0, [0x49, 0x49, 0x2a, 0]) ||
        bytesMatchAt(bytes, 0, [0x4d, 0x4d, 0, 0x2a]) ||
        asciiAt(4, 'ftyp') ||
        asciiAt(8, 'WEBP')
    ) {
        throw new Error('Choose a key or certificate file. Images and documents are unsupported.');
    }

    if (ext === 'json') {
        try {
            const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
            const obj = JSON.parse(text);
            const isGoogleSa =
                obj &&
                typeof obj === 'object' &&
                !Array.isArray(obj) &&
                typeof obj.private_key === 'string' &&
                obj.private_key.includes('PRIVATE KEY-----');
            const isJwk =
                obj &&
                typeof obj === 'object' &&
                !Array.isArray(obj) &&
                ['RSA', 'EC', 'oct', 'OKP'].includes(obj.kty) &&
                ['d', 'k', 'x', 'n'].some((k) => typeof obj[k] === 'string' && obj[k].length > 0);
            if (isGoogleSa || isJwk) return;
        } catch {
            // Throw sanitized error below.
        }
        throw new Error('JSON attachment must be a Google Service Account or JWK key file.');
    }
}

export function validateAttachmentMetadata(
    list: unknown,
    old: any[] | null = null,
    storedSizes?: ReadonlyMap<string, number>,
) {
    if (!Array.isArray(list) || list.length > MAX_ATTACHMENTS_PER_RECORD) {
        throw new CredentialFieldError('attachments');
    }
    const seen = new Set<string>();
    for (const item of list) {
        if (!item || typeof item.id !== 'string' || !ATTACHMENT_ID_REGEX.test(item.id) || seen.has(item.id)) {
            throw new CredentialFieldError('attachments');
        }
        seen.add(item.id);
        const prior = old?.find((e) => e.id === item.id);
        const size = item.sizeBytes ?? item.size_bytes;
        const name = item.fileName ?? item.file_name;
        if (
            prior &&
            (prior.sizeBytes ?? prior.size_bytes) === size &&
            (prior.fileName ?? prior.file_name) === name &&
            prior.sha256 === item.sha256
        )
            continue;
        // An encrypted record has no old plaintext metadata. During a vault
        // transition the server can still prove ownership, parent and size
        // from the existing attachment rows in the same transaction.
        if (typeof name !== 'string' || !name || /[\\/\0]/.test(name)) {
            throw new CredentialFieldError('attachments');
        }
        if (size > 0 && size <= LEGACY_ATTACHMENT_BYTES && storedSizes?.get(item.id) === size) continue;
        if (
            !extensions.test(name) ||
            /^image\//i.test(item.mimeType ?? item.mime_type ?? '') ||
            !Number.isSafeInteger(size) ||
            size <= 0 ||
            size > MAX_ATTACHMENT_BYTES
        ) {
            throw new CredentialFieldError('attachments');
        }
    }
}
