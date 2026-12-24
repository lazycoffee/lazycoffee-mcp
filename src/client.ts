import { approvedWriteResult, recoveredWriteStatus, prepareWrite, type WriteProposal } from './writeProposal';
import type {
    DecryptedPasskeySignPayload,
    RequestPasskeySignInput,
} from './passkey/passkeyProtocol';
import pkg from '../package.json';
import {
    generateEphemeralP256KeyPair,
    unsealEnvelope,
    scopedGrant,
    type DecryptedApprovalPayload,
    type DecryptedGrantPayload,
    type DecryptedOtpPayload,
} from './crypto';
import { notifyDesktopMatchCode } from './notify';
import {
    McpHttpError,
    McpWaitTimeoutError,
    type AiApprovalCategory,
    type AiOtpChannel,
    type AiRequestType,
    type AiRiskLevel,
    type AiScope,
    type ApprovalRequestResult,
    type CredentialRejectionResult,
    type DecryptedCredentialRejectionPayload,
    type InitiateCredentialResult,
    type InitiateRequestResult,
    type OtpRequestResult,
    type PendingInfo,
    type PendingSession,
    type RequestApprovalInput,
    type RequestCredentialInput,
    type RequestCredentialResult,
    type RequestOtpInput,
    type UniversalRequestResult,
} from './types';

export { McpWaitTimeoutError };

export type {
    AiApprovalCategory,
    AiOtpChannel,
    AiRequestType,
    AiRiskLevel,
    AiScope,
    ApprovalRequestResult,
    InitiateCredentialResult,
    InitiateRequestResult,
    OtpRequestResult,
    PendingInfo,
    RequestApprovalInput,
    RequestCredentialInput,
    RequestCredentialResult,
    RequestOtpInput,
    UniversalRequestResult,
};

const PENDING_SESSION_TTL_MS = 10 * 60 * 1000;
const INTERACTIVE_CONSUME_GRACE_MS = 30 * 60 * 1000;

export class LazyCoffeeMcpClient {
    private readonly baseUrl: string;
    private readonly agentToken: string;
    private readonly fetchFn: typeof fetch;
    private readonly notifyOnMatchCode: boolean;
    private readonly pendingSessions = new Map<string, PendingSession>();

    constructor(options: {
        baseUrl?: string;
        agentToken: string;
        fetchFn?: typeof fetch;
        notifyOnMatchCode?: boolean;
    }) {
        const rawBaseUrl = (options.baseUrl || 'https://www.lazycoffee.com').replace(/\/+$/, '');
        const parsedBase = new URL(rawBaseUrl);
        const host = parsedBase.hostname.toLowerCase();
        const isLoopback =
            host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
        if (parsedBase.protocol !== 'https:' && !(parsedBase.protocol === 'http:' && isLoopback)) {
            throw new Error(`Insecure API baseUrl rejected (HTTPS required): ${rawBaseUrl}`);
        }
        this.baseUrl = rawBaseUrl;
        this.agentToken = options.agentToken.trim();
        this.fetchFn = options.fetchFn || fetch;
        this.notifyOnMatchCode = options.notifyOnMatchCode ?? !options.fetchFn;
    }

    private async requestJson<T>(path: string, init?: RequestInit): Promise<T> {
        const url = `${this.baseUrl}${path}`;
        const res = await this.fetchFn(url, {
            ...init,
            headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${this.agentToken}`,
                'X-App-Version': pkg.version,
                'X-Client-Platform': 'mcp',
                'X-Vault-Encryption-Supported': '1',
                ...(init?.headers || {}),
            },
        });

        const text = await res.text();
        let payload: {
            success?: boolean;
            data?: T;
            code?: string;
            error?: string;
        };
        try {
            payload = JSON.parse(text) as typeof payload;
        } catch {
            throw new McpHttpError(
                res.status,
                `HTTP ${res.status}: ${text.slice(0, 120) || res.statusText}`,
            );
        }

        if (!res.ok || payload.success === false) {
            const errCode = payload.code ? `[${payload.code}] ` : '';
            const delay = Number(res.headers.get('Retry-After'));
            throw new McpHttpError(res.status, errCode + (payload.error || 'HTTP ' + res.status), payload.code,
                Number.isSafeInteger(delay) && delay > 0 ? delay : undefined);
        }
        return payload.data as T;
    }

    private pruneExpiredPendingSessions(now = Date.now()): void {
        for (const [id, session] of this.pendingSessions.entries()) {
            const consumeGraceMs =
                session.requestType === 'credential' || session.requestType === 'passkey_sign'
                    ? 120_000
                    : INTERACTIVE_CONSUME_GRACE_MS;
            const keepUntilMs = Math.max(
                session.createdAtMs + PENDING_SESSION_TTL_MS,
                session.expiresAtMs + consumeGraceMs,
            );
            if (now > keepUntilMs) {
                this.pendingSessions.delete(id);
            }
        }
    }

    private async createRemoteRequest(params: {
        requestType: AiRequestType;
        write?: ReturnType<typeof prepareWrite>;
        targetDomain: string;
        scopes?: AiScope[];
        reason: string;
        requestPayload?: Record<string, unknown>;
        ttlSeconds?: number;
        workspace?: string;
        taskSummary?: string;
        accountHint?: string;
        otpChannel?: AiOtpChannel;
        requireMatchCode?: boolean;
        onPending?: (info: PendingInfo) => void;
    }): Promise<InitiateRequestResult> {
        const domain = params.targetDomain.trim().toLowerCase();
        const ephemeral = params.write?.ephemeral ?? generateEphemeralP256KeyPair();
        const created = await this.requestJson<{
            id: string;
            requestType?: AiRequestType;
            targetDomain: string;
            requestedScopes?: AiScope[];
            matchCode: string | null;
            expiresAt: string;
            minClientVersion?: string | null;
            compatiblePushDevices?: number;
            clientVersionWarning?: string | null;
        }>('/api/ai-auth/requests', {
            method: 'POST',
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
                requireMatchCode: params.requireMatchCode,
            }),
        });

        const requestType = created.requestType ?? params.requestType;
        if (requestType !== params.requestType || (params.write && created.id !== params.write.requestId)) {
            throw new Error('Mismatched request ID or type');
        }
        const minClientVersion =
            created.minClientVersion ??
            (requestType === 'credential'
                ? null
                : requestType === 'passkey_sign'
                    ? '3.8.0'
                    : '3.4.0');
        const parsedExpires = Date.parse(created.expiresAt);
        const expiresAtMs = Number.isFinite(parsedExpires) ? parsedExpires : Date.now() + PENDING_SESSION_TTL_MS;

        this.pendingSessions.set(created.id, {
            requestId: created.id,
            requestType,
            targetDomain: created.targetDomain,
            accountHint: params.accountHint,
            otpChannel: params.otpChannel,
            scopes: [...(params.scopes ?? [])],
            matchCode: created.matchCode,
            minClientVersion,
            clientVersionWarning: created.clientVersionWarning ?? null,
            writeOperation: params.write?.operation,
            writeFields: params.write?.names,
            ephemeralPrivateKeyHex: ephemeral.privateKeyHex,
            createdAtMs: Date.now(),
            expiresAtMs,
        });

        if (created.matchCode && this.notifyOnMatchCode) {
            notifyDesktopMatchCode({
                targetDomain: created.targetDomain,
                matchCode: created.matchCode,
            });
        }

        const pendingInfo: PendingInfo = {
            requestId: created.id,
            requestType,
            targetDomain: created.targetDomain,
            matchCode: created.matchCode,
            expiresAt: created.expiresAt,
            minClientVersion,
            compatiblePushDevices: created.compatiblePushDevices,
            clientVersionWarning: created.clientVersionWarning ?? null,
        };
        if (params.onPending) {
            params.onPending(pendingInfo);
        }

        return {
            status: 'PENDING_APPROVAL',
            requestId: created.id,
            requestType,
            targetDomain: created.targetDomain,
            matchCode: created.matchCode,
            expiresAt: created.expiresAt,
            minClientVersion,
            compatiblePushDevices: created.compatiblePushDevices,
            clientVersionWarning: created.clientVersionWarning ?? null,
        };
    }

    async initiateWriteRequest(input: WriteProposal): Promise<InitiateRequestResult> {
        this.pruneExpiredPendingSessions();
        const write = prepareWrite(input);
        const {keys} = await this.requestJson<{keys: Array<{keyId: string; publicKey: string}>}>(
            '/api/ai-auth/write-keys', {method:'GET'});
        const requestPayload = write.forDevices(keys);
        try {
            return await this.createRemoteRequest({
                requestType:'save_credential', write, targetDomain:write.targetDomain, reason:write.reason, requestPayload,
            });
        } catch (err) {
            if (err instanceof McpHttpError && err.status < 500) throw err;
            // The POST may already have reached the server. Keep only the ID
            // and receipt key, never the plaintext proposal or device keys.
            this.pendingSessions.set(write.requestId, {
                requestId:write.requestId, requestType:'save_credential', targetDomain:write.targetDomain,
                scopes:['credential_write'], matchCode:null, minClientVersion:null,
                writeOperation:write.operation, writeFields:write.names, ephemeralPrivateKeyHex:write.ephemeral.privateKeyHex,
                createdAtMs:Date.now(), expiresAtMs:Date.now()+300_000,
            });
            throw new Error(`提交结果未知，请用 lazycoffee_wait_for_request 续等原申请 ${write.requestId}，请勿重复新建。`);
        }
    }

    async initiateCredentialRequest(input: RequestCredentialInput): Promise<InitiateRequestResult> {
        if (!Array.isArray(input.scopes) || !input.scopes.length || new Set(input.scopes).size !== input.scopes.length ||
            input.scopes.some(k => !['account', 'password', 'notes', 'totp_code'].includes(k))) {
            throw new Error('Choose the specific credential fields required.');
        }
        this.pruneExpiredPendingSessions();
        const domain = input.targetDomain.trim().toLowerCase();
        return this.createRemoteRequest({
            requestType: 'credential',
            targetDomain: domain,
            scopes: input.scopes,
            reason: input.reason,
            workspace: input.workspace,
            taskSummary: input.taskSummary,
            accountHint: input.accountHint,
            requireMatchCode: input.requireMatchCode,
            onPending: input.onPending,
        });
    }

    async initiateApprovalRequest(input: RequestApprovalInput): Promise<InitiateRequestResult> {
        this.pruneExpiredPendingSessions();
        return this.createRemoteRequest({
            requestType: 'approval',
            targetDomain: input.targetDomain,
            scopes: ['approval'],
            reason: input.reason,
            ttlSeconds: input.ttlSeconds,
            workspace: input.workspace,
            taskSummary: input.taskSummary,
            requireMatchCode: input.requireMatchCode,
            onPending: input.onPending,
            requestPayload: {
                title: input.title,
                summary: input.summary,
                category: input.category ?? 'action',
                ...(input.riskLevel ? { riskLevel: input.riskLevel } : {}),
                ...(input.details ? { details: input.details } : {}),
                ...(input.options ? { options: input.options } : {}),
                ...(input.referenceUrl ? { referenceUrl: input.referenceUrl } : {}),
                ...(input.allowNote !== undefined ? { allowNote: input.allowNote } : {}),
            },
        });
    }

    async initiateOtpRequest(input: RequestOtpInput): Promise<InitiateRequestResult> {
        this.pruneExpiredPendingSessions();
        return this.createRemoteRequest({
            requestType: 'otp_input',
            targetDomain: input.targetDomain,
            scopes: ['otp_relay'],
            reason: input.reason,
            ttlSeconds: input.ttlSeconds,
            workspace: input.workspace,
            taskSummary: input.taskSummary,
            otpChannel: input.channel,
            requireMatchCode: input.requireMatchCode,
            onPending: input.onPending,
            requestPayload: {
                channel: input.channel,
                ...(input.title ? { title: input.title } : {}),
                ...(input.destinationHint ? { destinationHint: input.destinationHint } : {}),
                ...(input.senderHint ? { senderHint: input.senderHint } : {}),
                ...(input.codeLength !== undefined ? { codeLength: input.codeLength } : {}),
                ...(input.alphanumeric !== undefined ? { alphanumeric: input.alphanumeric } : {}),
            },
        });
    }

    async initiatePasskeySignRequest(input: RequestPasskeySignInput): Promise<InitiateRequestResult> {
        this.pruneExpiredPendingSessions();
        return this.createRemoteRequest({
            requestType: 'passkey_sign',
            targetDomain: input.rpId,
            scopes: ['passkey'],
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
                ...(input.rpName ? { rpName: input.rpName } : {}),
                ...(input.user ? { user: input.user } : {}),
                ...(input.allowCredentialIds ? { allowCredentialIds: input.allowCredentialIds } : {}),
                ...(input.excludeCredentialIds ? { excludeCredentialIds: input.excludeCredentialIds } : {}),
                ...(input.residentKey ? { residentKey: input.residentKey } : {}),
                ...(input.algs ? { algs: input.algs } : {}),
            },
        });
    }

    private async checkWriteStatus(id: string) {
        if (!/^[a-f0-9-]{36}$/.test(id)) throw new Error('请在 LazyCoffee 中核对原审批记录，避免重复提交');
        const result = await this.requestJson<Record<string, unknown>>(
            `/api/ai-auth/requests/${id}/write-status`, {method:'GET'});
        return recoveredWriteStatus(id, result);
    }

    async waitAndConsumeAnyRequest(
        requestId: string,
        options?: { waitPollMs?: number; maxWaitMs?: number },
    ): Promise<UniversalRequestResult> {
        this.pruneExpiredPendingSessions();
        const cleanId = requestId.trim();
        const session = this.pendingSessions.get(cleanId);
        if (!session) return this.checkWriteStatus(cleanId);

        const defaultWaitMs = session.requestType === 'credential' ? 300_000 : 120_000;
        const maxWaitMs = options?.maxWaitMs ?? defaultWaitMs;
        const pollTimeoutMs = options?.waitPollMs ?? 8000;
        const deadline = Date.now() + maxWaitMs;
        let finalStatus = 'PENDING';
        let decidedAt: string | null = null;

        while (true) {
            const remainingMs = deadline - Date.now();
            if (remainingMs <= 0) {
                break;
            }
            const requestPollTimeoutMs = Math.max(1, Math.min(pollTimeoutMs, remainingMs));
            try {
                const waitRes = await this.requestJson<{ status: string; decidedAt?: string | null }>(
                    `/api/ai-auth/requests/${cleanId}/wait?mode=poll&timeoutMs=${requestPollTimeoutMs}`,
                    { method: 'GET' },
                );
                finalStatus = waitRes.status;
                decidedAt = waitRes.decidedAt ?? null;
                if (finalStatus !== 'PENDING') {
                    break;
                }
            } catch (err) {
                const isTransient =
                    !(err instanceof McpHttpError) || err.status >= 500;
                if (!isTransient || Date.now() + 1000 >= deadline) {
                    if (isTransient && session.requestType === 'save_credential') {
                        throw new Error(`请用 lazycoffee_wait_for_request 续等 ${cleanId}，请勿重复提交。`);
                    }
                    throw err;
                }
                await new Promise((resolve) => setTimeout(resolve, 1000));
            }
        }

        if (finalStatus === 'PENDING') {
            throw new McpWaitTimeoutError(
                cleanId,
                session.requestType,
                session.targetDomain,
                new Date(session.expiresAtMs).toISOString(),
                session.minClientVersion,
                session.clientVersionWarning ?? null,
            );
        }

        if (session.requestType === 'save_credential' &&
            (finalStatus === 'REJECTED' || finalStatus === 'CONSUMED')) {
            this.pendingSessions.delete(cleanId);
            return {requestId: cleanId, requestType: 'save_credential', status: finalStatus,
                operation: session.writeOperation, committed: finalStatus === 'CONSUMED'};
        }
        if (finalStatus === 'REJECTED') {
            this.pendingSessions.delete(cleanId);
            if (session.requestType === 'credential') {
                let reasonCode: string | null = null;
                let rejectedNote: string | null = null;
                let envelopeDecidedAt: string | null = decidedAt;
                try {
                    const consumedRej = await this.requestJson<{
                        encryptedGrantBundle?: string;
                    }>(`/api/ai-auth/requests/${cleanId}/consume`, { method: 'POST' });
                    if (consumedRej.encryptedGrantBundle) {
                        const unsealed = unsealEnvelope<DecryptedCredentialRejectionPayload>(
                            consumedRej.encryptedGrantBundle,
                            session.ephemeralPrivateKeyHex,
                        );
                        reasonCode = typeof unsealed.reasonCode === 'string' && unsealed.reasonCode.trim()
                            ? unsealed.reasonCode.trim()
                            : null;
                        rejectedNote = typeof unsealed.userNote === 'string' && unsealed.userNote.trim()
                            ? unsealed.userNote.trim()
                            : null;
                        envelopeDecidedAt = unsealed.decidedAt ?? decidedAt;
                    }
                } catch (err) {
                    if (!(err instanceof McpHttpError) || err.status !== 403) {
                        throw err;
                    }
                }
                if (reasonCode || rejectedNote) {
                    const result: CredentialRejectionResult = {
                        status: 'REJECTED',
                        requestId: cleanId,
                        requestType: 'credential',
                        targetDomain: session.targetDomain,
                        minClientVersion: session.minClientVersion,
                        matchCode: session.matchCode,
                        approved: false,
                        reasonCode,
                        userNote: rejectedNote,
                        decidedAt: envelopeDecidedAt,
                    };
                    return result;
                }
                throw new Error(`授权未通过，最终状态: ${finalStatus}`);
            }

            let rejectedNote: string | null = null;
            let selectedOptionId: string | null = null;
            let selectedOptionLabel: string | null = null;
            let envelopeDecidedAt: string | null = decidedAt;
            try {
                const consumedRej = await this.requestJson<{
                    encryptedGrantBundle?: string;
                }>(`/api/ai-auth/requests/${cleanId}/consume`, { method: 'POST' });
                if (consumedRej.encryptedGrantBundle) {
                    if (session.requestType === 'approval') {
                        const unsealed = unsealEnvelope<DecryptedApprovalPayload>(
                            consumedRej.encryptedGrantBundle,
                            session.ephemeralPrivateKeyHex,
                        );
                        rejectedNote = unsealed.userNote ?? null;
                        selectedOptionId = unsealed.selectedOptionId ?? null;
                        selectedOptionLabel = unsealed.selectedOptionLabel ?? null;
                        envelopeDecidedAt = unsealed.decidedAt ?? decidedAt;
                    } else if (session.requestType === 'passkey_sign') {
                        const unsealed = unsealEnvelope<DecryptedPasskeySignPayload>(
                            consumedRej.encryptedGrantBundle,
                            session.ephemeralPrivateKeyHex,
                        );
                        rejectedNote = unsealed.userNote ?? null;
                        envelopeDecidedAt = unsealed.decidedAt ?? decidedAt;
                    } else {
                        const unsealed = unsealEnvelope<DecryptedOtpPayload>(
                            consumedRej.encryptedGrantBundle,
                            session.ephemeralPrivateKeyHex,
                        );
                        rejectedNote = unsealed.userNote ?? null;
                        envelopeDecidedAt = unsealed.submittedAt ?? decidedAt;
                    }
                }
            } catch (err) {
                if (!(err instanceof McpHttpError) || err.status !== 403) {
                    throw err;
                }
            }

            if (session.requestType === 'approval') {
                return {
                    status: 'REJECTED',
                    requestId: cleanId,
                    requestType: 'approval',
                    targetDomain: session.targetDomain,
                    minClientVersion: session.minClientVersion,
                    matchCode: session.matchCode,
                    approved: false,
                    selectedOptionId,
                    selectedOptionLabel,
                    userNote: rejectedNote,
                    decidedAt: envelopeDecidedAt,
                };
            }

            if (session.requestType === 'passkey_sign') {
                return {
                    status: 'REJECTED',
                    requestId: cleanId,
                    requestType: 'passkey_sign',
                    targetDomain: session.targetDomain,
                    minClientVersion: session.minClientVersion,
                    matchCode: session.matchCode,
                    approved: false,
                    payload: null,
                    userNote: rejectedNote,
                    decidedAt: envelopeDecidedAt,
                };
            }

            return {
                status: 'REJECTED',
                requestId: cleanId,
                requestType: 'otp_input',
                targetDomain: session.targetDomain,
                minClientVersion: session.minClientVersion,
                matchCode: session.matchCode,
                approved: false,
                channel: session.otpChannel ?? 'other',
                code: null,
                userNote: rejectedNote,
                submittedAt: envelopeDecidedAt,
            };
        }

        if (finalStatus !== 'APPROVED') {
            this.pendingSessions.delete(cleanId);
            throw new Error(`授权未通过，最终状态: ${finalStatus}`);
        }

        const consumed = await this.requestJson<{
            requestId: string;
            requestType?: AiRequestType;
            targetDomain: string;
            requestedScopes: AiScope[];
            encryptedGrantBundle: string;
            remainingConsumes: number;
            status: string;
        }>(`/api/ai-auth/requests/${cleanId}/consume`, {
            method: 'POST',
        }).catch(async error => {
            if (session.requestType !== 'save_credential') throw error;
            try {
                return await this.checkWriteStatus(cleanId);
            } catch {
                throw new Error(`回执状态未知，请用 lazycoffee_wait_for_request 续等 ${cleanId}，请勿重复提交。`);
            }
        });
        if ('committed' in consumed) {
            if (consumed.status !== 'PENDING') this.pendingSessions.delete(cleanId);
            return consumed;
        }

        this.pendingSessions.delete(cleanId);
        const resolvedType = consumed.requestType ?? session.requestType;
        if (resolvedType !== session.requestType || consumed.requestId !== cleanId) {
            throw new Error('Mismatched receipt');
        }
        if (resolvedType === 'save_credential') {
            return approvedWriteResult(session, unsealEnvelope(consumed.encryptedGrantBundle, session.ephemeralPrivateKeyHex));
        }

        if (resolvedType === 'approval') {
            const approval = unsealEnvelope<DecryptedApprovalPayload>(
                consumed.encryptedGrantBundle,
                session.ephemeralPrivateKeyHex,
            );
            return {
                status: 'APPROVED',
                requestId: cleanId,
                requestType: 'approval',
                targetDomain: consumed.targetDomain,
                minClientVersion: session.minClientVersion,
                matchCode: session.matchCode,
                approved: approval.approved !== false,
                selectedOptionId: approval.selectedOptionId ?? null,
                selectedOptionLabel: approval.selectedOptionLabel ?? null,
                userNote: approval.userNote ?? null,
                decidedAt: approval.decidedAt ?? decidedAt,
            };
        }

        if (resolvedType === 'passkey_sign') {
            const payload = unsealEnvelope<DecryptedPasskeySignPayload>(
                consumed.encryptedGrantBundle,
                session.ephemeralPrivateKeyHex,
            );
            return {
                status: 'APPROVED',
                requestId: cleanId,
                requestType: 'passkey_sign',
                targetDomain: consumed.targetDomain,
                minClientVersion: session.minClientVersion,
                matchCode: session.matchCode,
                approved: payload.approved !== false,
                payload,
                userNote: payload.userNote ?? null,
                decidedAt: payload.decidedAt ?? decidedAt,
            };
        }

        if (resolvedType === 'otp_input') {
            const otp = unsealEnvelope<DecryptedOtpPayload>(
                consumed.encryptedGrantBundle,
                session.ephemeralPrivateKeyHex,
            );
            return {
                status: 'APPROVED',
                requestId: cleanId,
                requestType: 'otp_input',
                targetDomain: consumed.targetDomain,
                minClientVersion: session.minClientVersion,
                matchCode: session.matchCode,
                approved: true,
                channel: otp.channel ?? session.otpChannel ?? 'other',
                code: otp.code ?? null,
                userNote: otp.userNote ?? null,
                submittedAt: otp.submittedAt ?? decidedAt,
            };
        }

        const grant = unsealEnvelope<DecryptedGrantPayload>(
            consumed.encryptedGrantBundle,
            session.ephemeralPrivateKeyHex,
        );

        return {
            requestId: cleanId,
            requestType: 'credential',
            targetDomain: consumed.targetDomain,
            fromLeaseCache: false,
            matchCode: session.matchCode,
            grant: scopedGrant(grant, session.scopes),
        };
    }

    async waitAndConsumeRequest(
        requestId: string,
        options?: { waitPollMs?: number; maxWaitMs?: number },
    ): Promise<RequestCredentialResult> {
        const res = await this.waitAndConsumeAnyRequest(requestId, options);
        if (res.requestType && res.requestType !== 'credential') {
            throw new Error(`请求 ${requestId} 类型为 ${res.requestType}，请使用 waitAndConsumeAnyRequest`);
        }
        return res as RequestCredentialResult;
    }

    async requestCredential(
        input: RequestCredentialInput,
        options?: { waitPollMs?: number; maxWaitMs?: number },
    ): Promise<RequestCredentialResult> {
        const init = await this.initiateCredentialRequest(input);
        return this.waitAndConsumeRequest(init.requestId, options);
    }

    async requestApproval(
        input: RequestApprovalInput,
        options?: { waitPollMs?: number; maxWaitMs?: number },
    ): Promise<ApprovalRequestResult> {
        const init = await this.initiateApprovalRequest(input);
        return (await this.waitAndConsumeAnyRequest(init.requestId, options)) as ApprovalRequestResult;
    }

    async requestOtp(
        input: RequestOtpInput,
        options?: { waitPollMs?: number; maxWaitMs?: number },
    ): Promise<OtpRequestResult> {
        const init = await this.initiateOtpRequest(input);
        return (await this.waitAndConsumeAnyRequest(init.requestId, options)) as OtpRequestResult;
    }

    clearLeaseCache(): void {
        this.pendingSessions.clear();
    }
}
