const RP_ID_LABEL_REGEX =
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

export const PASSKEY_PUBLIC_SUFFIXES: ReadonlySet<string> = new Set([
    'github.io',
    'pages.dev',
    'vercel.app',
    'netlify.app',
    'workers.dev',
    'web.app',
    'firebaseapp.com',
    'herokuapp.com',
    'fly.dev',
    'onrender.com',
    'gitlab.io',
    'bitbucket.io',
    'com.cn',
    'net.cn',
    'org.cn',
    'gov.cn',
    'edu.cn',
    'co.uk',
    'org.uk',
    'ac.uk',
    'com.hk',
    'co.jp',
    'ne.jp',
    'or.jp',
    'com.au',
    'com.tw',
    'org.tw',
    'com.br',
    'co.kr',
    'com.sg',
    'com.my',
    'co.in',
    'co.nz',
    'com.mx',
]);

export function assertLoopbackCdpUrl(raw: string): URL {
    const trimmed = String(raw || '').trim();
    if (!trimmed) {
        throw new Error('Missing CDP endpoint (pass cdpEndpoint or set LAZYCOFFEE_CDP_ENDPOINT)');
    }
    let parsed: URL;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw new Error(`Invalid CDP endpoint URL: ${trimmed}`);
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'ws:') {
        throw new Error(`CDP endpoint must use http:// or ws:// protocol: ${trimmed}`);
    }
    const host = parsed.hostname.toLowerCase();
    if (!LOOPBACK_HOSTS.has(host)) {
        throw new Error(`Refusing non-loopback CDP endpoint host "${host}" (only 127.0.0.1, localhost, ::1 allowed)`);
    }
    return parsed;
}

function isIpLiteral(hostname: string): boolean {
    const clean = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
    if (!clean) return false;
    if (clean.includes(':')) return true;
    return IPV4_REGEX.test(clean);
}

export type RpValidationResult =
    | { ok: true; origin: string; rpId: string }
    | { ok: false; reason: string };

export function validatePasskeyOriginAndRpId(
    originRaw: string,
    requestedRpIdRaw?: string | null,
): RpValidationResult {
    const trimmed = String(originRaw || '').trim();
    if (!trimmed) return { ok: false, reason: 'missing_origin' };

    let parsed: URL;
    try {
        parsed = new URL(trimmed);
    } catch {
        return { ok: false, reason: 'invalid_origin' };
    }

    const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');
    const isLocalhost = host === 'localhost';
    const isSecure =
        parsed.protocol === 'https:' || (parsed.protocol === 'http:' && isLocalhost);

    if (!host || !isSecure) {
        return { ok: false, reason: 'insecure_origin' };
    }
    if (isIpLiteral(host)) {
        return { ok: false, reason: 'ip_literal_not_allowed' };
    }

    const rawRpId = String(requestedRpIdRaw || '').trim().toLowerCase().replace(/\.+$/, '');
    const rpId = rawRpId || host;

    if (rpId.length > 255 || isIpLiteral(rpId) || !RP_ID_LABEL_REGEX.test(rpId)) {
        return { ok: false, reason: 'invalid_rp_id' };
    }
    if (PASSKEY_PUBLIC_SUFFIXES.has(rpId)) {
        return { ok: false, reason: 'public_suffix_forbidden' };
    }

    if (rpId !== host) {
        if (isLocalhost || !rpId.includes('.') || !host.endsWith(`.${rpId}`)) {
            return { ok: false, reason: 'rp_id_mismatch' };
        }
    }

    return { ok: true, origin: parsed.origin, rpId };
}
