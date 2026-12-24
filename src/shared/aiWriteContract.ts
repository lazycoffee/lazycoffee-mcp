// The names below are the only proposed field identifiers that can leave the
// sealed proposal. The agent and server use the same contract.
export const WRITE_FIELDS = [
    'account',
    'issuer',
    'websiteUrl',
    'password',
    'notes',
    'folder',
    'totp',
    'customFields',
    'attachments',
] as const;
export type WriteField = (typeof WRITE_FIELDS)[number];
export const CLEARABLE_FIELDS = ['websiteUrl', 'password', 'notes', 'folder', 'totp', 'issuer'] as const;
export const MAX_PROPOSAL_BYTES = 32 * 1024;
export const MAX_WRITE_DEVICES = 12;

export function validWriteFieldNames(keys: unknown, allowEmpty = false): keys is WriteField[] {
    return (
        Array.isArray(keys) &&
        (allowEmpty || keys.length > 0) &&
        keys.length <= WRITE_FIELDS.length &&
        new Set(keys).size === keys.length &&
        keys.every((k) => WRITE_FIELDS.includes(k))
    );
}

const UNSAFE_DISPLAY_CHARS = /[\u0000-\u001f\u007f-\u009f\u061c\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069]/u;

export function normalizeTarget(value: unknown, options?: { allowProjectPath?: boolean }): string {
    if (typeof value !== 'string') return '';
    const raw = value.trim().toLowerCase();
    if (!raw || raw.length > 2048 || UNSAFE_DISPLAY_CHARS.test(raw) || /[@\\]/.test(raw)) return '';
    if (/^[a-z]+:\/\//.test(raw) && !/^https?:\/\//.test(raw)) return '';
    // General approvals may identify an environment such as team/staging.
    // URLs and domain/path targets still share the same canonical hostname.
    if (options?.allowProjectPath && /^[\p{L}\p{N}_ -]+(?:[/:][\p{L}\p{N}._ -]+)+$/u.test(raw)) {
        return raw.length <= 255 ? raw : '';
    }
    if (!/[./:?#]/.test(raw)) return raw.length <= 255 ? raw : '';
    try {
        const u = new URL(raw.includes('://') ? raw : 'https://' + raw);
        return u.hostname.replace(/\.$/, '');
    } catch {
        return '';
    }
}

const VAGUE_REASONS = new Set([
    'login',
    'log in',
    'signin',
    'sign in',
    'auth',
    'authenticate',
    'test',
    'cred',
    'credential',
    'credentials',
    'password',
    'totp',
    'otp',
    'code',
    'approval',
    'approve',
    '登录',
    '认证',
    '授权',
    '测试',
    '验证',
    '获取凭据',
    '获取密码',
    '获取验证码',
    '确认',
]);

export function isSpecificReason(reason: string): boolean {
    if (reason.length < 4 || reason.length > 500 || UNSAFE_DISPLAY_CHARS.test(reason)) return false;
    const normalized = reason.toLowerCase().replace(/^[\s\p{P}\p{S}]+|[\s\p{P}\p{S}]+$/gu, '');
    return normalized.length >= 4 && /\p{L}/u.test(normalized) && !VAGUE_REASONS.has(normalized);
}
