import crypto from 'node:crypto';
import type { PendingInfo } from '../types';
import type { CapturedCeremony } from './ceremonyStore';

export interface DecryptedPasskeySignPayload {
    kind: 'passkey_sign';
    requestId: string;
    approved?: boolean;
    ceremony?: 'create' | 'get';
    credentialId?: string;
    clientDataJSON?: string;
    authenticatorData?: string;
    attestationObject?: string;
    publicKeySpki?: string;
    publicKeyAlgorithm?: number;
    transports?: string[];
    signature?: string;
    userHandle?: string | null;
    userNote?: string | null;
    decidedAt?: string | null;
}

export interface RequestPasskeySignInput {
    ceremony: 'create' | 'get';
    rpId: string;
    origin: string;
    rpName?: string;
    user?: {
        id: string;
        name: string;
        displayName?: string;
    };
    challenge: string;
    allowCredentialIds?: string[];
    excludeCredentialIds?: string[];
    userVerification: 'required' | 'preferred' | 'discouraged';
    residentKey?: 'required' | 'preferred' | 'discouraged';
    algs?: number[];
    reason: string;
    taskSummary?: string;
    workspace?: string;
    ttlSeconds?: number;
    requireMatchCode?: boolean;
    onPending?: (info: PendingInfo) => void;
}

export interface PasskeySignClientResult {
    status: 'APPROVED' | 'REJECTED';
    requestId: string;
    requestType: 'passkey_sign';
    targetDomain: string;
    minClientVersion: string | null;
    matchCode: string | null;
    approved: boolean;
    payload: DecryptedPasskeySignPayload | null;
    userNote: string | null;
    decidedAt: string | null;
}

export interface PasskeySignToolSummary {
    status: 'APPROVED' | 'REJECTED' | 'EXPIRED' | 'NO_CEREMONY' | 'WAITING_TIMEOUT' | 'PENDING_USER_APPROVAL';
    requestId?: string;
    ceremony?: 'create' | 'get';
    rpId?: string;
    origin?: string;
    credentialIdSuffix?: string;
    matchCode?: string | null;
    minClientVersion?: string | null;
    clientVersionWarning?: string | null;
    nextAction?: string;
    message?: string;
}

function fromB64u(raw: string): Buffer {
    const clean = String(raw || '').trim().replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (clean.length % 4)) % 4;
    return Buffer.from(clean + '='.repeat(padLen), 'base64');
}

export function verifyDecryptedPasskeySign(
    ceremony: CapturedCeremony,
    requestId: string,
    payload: DecryptedPasskeySignPayload,
): void {
    if (!payload || payload.kind !== 'passkey_sign') {
        throw new Error('Invalid passkey_sign payload kind');
    }
    if (payload.requestId !== requestId) {
        throw new Error('passkey_sign requestId mismatch');
    }
    if (payload.ceremony !== ceremony.ceremony) {
        throw new Error(`passkey_sign ceremony mismatch: expected ${ceremony.ceremony}`);
    }
    if (typeof payload.credentialId !== 'string' || !payload.credentialId.trim()) {
        throw new Error('Missing credentialId in passkey_sign response');
    }
    if (typeof payload.clientDataJSON !== 'string' || typeof payload.authenticatorData !== 'string') {
        throw new Error('Missing clientDataJSON or authenticatorData');
    }

    const clientDataText = fromB64u(payload.clientDataJSON).toString('utf8');
    const clientData = JSON.parse(clientDataText) as {
        type?: string;
        challenge?: string;
        origin?: string;
        crossOrigin?: boolean;
    };
    const expectedType = ceremony.ceremony === 'create' ? 'webauthn.create' : 'webauthn.get';
    if (clientData.type !== expectedType) {
        throw new Error(`clientDataJSON.type mismatch: expected ${expectedType}`);
    }
    if (clientData.challenge !== ceremony.challenge) {
        throw new Error('clientDataJSON.challenge mismatch');
    }
    if (clientData.origin !== ceremony.origin) {
        throw new Error(`clientDataJSON.origin mismatch: expected ${ceremony.origin}`);
    }
    if (clientData.crossOrigin !== false) {
        throw new Error('clientDataJSON.crossOrigin must be false');
    }

    const authData = fromB64u(payload.authenticatorData);
    if (authData.length < 37) {
        throw new Error('authenticatorData is shorter than 37 bytes');
    }
    const expectedRpIdHash = crypto.createHash('sha256').update(ceremony.rpId, 'utf8').digest();
    if (!authData.subarray(0, 32).equals(expectedRpIdHash)) {
        throw new Error('authenticatorData rpIdHash mismatch');
    }
    const flags = authData[32];
    if ((flags & 0x01) === 0 || (flags & 0x04) === 0) {
        throw new Error('authenticatorData must set UP and UV flags');
    }

    if (ceremony.ceremony === 'create') {
        if ((flags & 0x40) === 0) {
            throw new Error('authenticatorData must set AT flag for create ceremony');
        }
        if (
            typeof payload.attestationObject !== 'string' ||
            typeof payload.publicKeySpki !== 'string' ||
            payload.publicKeyAlgorithm !== -7
        ) {
            throw new Error('Incomplete create passkey_sign response');
        }
    } else if (typeof payload.signature !== 'string' || !payload.signature.trim()) {
        throw new Error('Missing assertion signature in get passkey_sign response');
    }
}

export function credentialSuffix(credentialId?: string | null): string | undefined {
    const clean = (credentialId || '').trim();
    if (!clean) return undefined;
    return clean.length <= 6 ? clean : clean.slice(-6);
}

/**
 * Strips all cryptographic material before returning tool output to the LLM.
 */
export function toMinimalPasskeySummary(
    status: PasskeySignToolSummary['status'],
    ceremony: CapturedCeremony | undefined,
    extra: Omit<PasskeySignToolSummary, 'status' | 'ceremony' | 'rpId' | 'origin'> = {},
): PasskeySignToolSummary {
    return {
        status,
        ...(extra.requestId ? { requestId: extra.requestId } : {}),
        ...(ceremony ? { ceremony: ceremony.ceremony, rpId: ceremony.rpId, origin: ceremony.origin } : {}),
        ...(extra.credentialIdSuffix ? { credentialIdSuffix: extra.credentialIdSuffix } : {}),
        ...(extra.matchCode !== undefined ? { matchCode: extra.matchCode } : {}),
        ...(extra.minClientVersion !== undefined ? { minClientVersion: extra.minClientVersion } : {}),
        ...(extra.clientVersionWarning ? { clientVersionWarning: extra.clientVersionWarning } : {}),
        ...(extra.nextAction ? { nextAction: extra.nextAction } : {}),
        ...(extra.message ? { message: extra.message } : {}),
    };
}
