/**
 * Pure, dependency-free validation. Also bundled into the Web/extension client
 * and the MCP package. Never include proposed values in errors or logs.
 */
export class CredentialFieldError extends Error {
    constructor(public readonly field: string) {
        super(field === 'name' ? '名称不能为空' : 'Invalid credential field (' + field + ')');
    }
}

function invalid(field: string): never {
    throw new CredentialFieldError(field);
}

export const MAX_CUSTOM_FIELDS = 20;
export const TOTP_ALGORITHMS = ['SHA1', 'SHA256', 'SHA512'] as const;

export const MIN_SECRET_LENGTH = 8;

export function stripSecretSeparators(raw?: string | null) {
    return (raw ?? '').replace(/[\s-]+/g, '').toUpperCase();
}

export function inspectCredentialSecret(raw?: string | null) {
    const normalized = stripSecretSeparators(raw);
    const unpadded = normalized.replace(/=/g, '');
    const tail = unpadded.length % 8;
    const padding = normalized.length - unpadded.length;
    const status =
        !normalized && !raw?.trim()
            ? ('empty' as const)
            : /[^a-zA-Z2-7=\s\-]/.test(raw ?? '') || !/^[A-Z2-7]+=*$/.test(normalized)
              ? ('invalid_chars' as const)
              : unpadded.length < MIN_SECRET_LENGTH
                ? ('too_short' as const)
                : ![0, 2, 4, 5, 7].includes(tail) || (padding !== 0 && padding !== (8 - tail) % 8)
                  ? ('invalid_chars' as const)
                  : ('valid' as const);
    return { status, normalized, unpadded };
}

export function normalizeCredentialSecret(value: string | undefined | null): string | null {
    if (value != null && typeof value !== 'string') invalid('secret');
    const result = inspectCredentialSecret(value);
    if (result.status === 'empty') return null;
    if (result.status !== 'valid') invalid('secret');
    return result.normalized;
}

export function validateCustomFields(value: unknown) {
    if (value == null) return;
    if (typeof value === 'string') {
        try {
            value = JSON.parse(value);
        } catch {
            invalid('customFields');
        }
    }
    if (!Array.isArray(value) || value.length > MAX_CUSTOM_FIELDS) invalid('customFields');
    const names = new Set<string>();
    const ids = new Set<string>();
    for (const item of value) {
        if (
            !item ||
            typeof item.name !== 'string' ||
            !item.name.trim() ||
            typeof item.value !== 'string' ||
            item.name.includes('\0') ||
            item.value.includes('\0') ||
            (item.id != null && (typeof item.id !== 'string' || item.id.includes('\0'))) ||
            (item.type != null &&
                !['text', 'multiline', 'hidden', 'url', 'long_text', 'textarea', 'password', 'secure', 'uri', 'link'].includes(item.type))
        ) {
            invalid('customFields');
        }
        const key = item.name.trim().toLowerCase();
        if (names.has(key) || (item.id && ids.has(item.id))) invalid('customFields');
        names.add(key);
        if (item.id) ids.add(item.id);
    }
}

export function validateCredentialFields(
    input: {
        name?: unknown;
        issuer?: unknown;
        password?: unknown;
        notes?: unknown;
        secret?: string | null;
        digits?: number;
        period?: number;
        algorithm?: string;
        website_url?: unknown;
        websiteUrl?: unknown;
        folder?: unknown;
        custom_fields?: unknown;
        customFields?: unknown;
    },
    partial = false,
): void {
    if (!input || typeof input !== 'object' || Array.isArray(input)) invalid('record');
    for (const key of [
        'name',
        'issuer',
        'password',
        'notes',
        'website_url',
        'websiteUrl',
        'folder',
    ] as const) {
        const v = input[key];
        if (v != null && (typeof v !== 'string' || v.includes('\0'))) invalid(key);
    }
    if ((!partial || input.name !== undefined) && (typeof input.name !== 'string' || !input.name.trim()))
        invalid('name');
    normalizeCredentialSecret(input.secret);
    if (input.digits !== undefined && ![6, 8].includes(input.digits)) invalid('digits');
    if (
        input.period !== undefined &&
        (!Number.isInteger(input.period) || input.period < 10 || input.period > 120)
    )
        invalid('period');
    if (
        input.algorithm !== undefined &&
        (typeof input.algorithm !== 'string' ||
            !TOTP_ALGORITHMS.some((a) => a === input.algorithm!.toUpperCase()))
    )
        invalid('algorithm');
    const folder = typeof input.folder === 'string' ? input.folder.trim() : '';
    if (folder && (!/^[\u4e00-\u9fa5a-zA-Z0-9_]+$/.test(folder) || /^_+$/.test(folder))) invalid('folder');
    validateCustomFields(input.custom_fields);
    validateCustomFields(input.customFields);
}

/** Older passkey registrations could leave the row title empty. Recover a
 * display name only when migrating an identifiable passkey. Normal creates
 * and edits must always supply the account name. */
export function migratedCredentialName(name: string, passkeys: unknown): string {
    if (typeof name !== 'string' || name.trim()) return name;
    if (typeof passkeys === 'string') {
        try {
            passkeys = JSON.parse(passkeys);
        } catch {
            invalid('passkeys');
        }
    }
    if (!Array.isArray(passkeys)) return name;
    for (const key of passkeys) {
        const rp = key?.rpId ?? key?.rp_id;
        const id = key?.credentialId ?? key?.credential_id;
        if (typeof rp !== 'string' || !rp.trim() || typeof id !== 'string' || !id.trim()) continue;
        const user = key.userName ?? key.user_name;
        return typeof user === 'string' && user.trim() ? user.trim() : rp.trim();
    }
    return name;
}
