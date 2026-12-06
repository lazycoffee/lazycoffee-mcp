import {
    generateEphemeralP256KeyPair,
    unsealEnvelope,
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
    type CachedLease,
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

const LEASE_TTL_MS = 15 * 60 * 1000;
const PENDING_SESSION_TTL_MS = 10 * 60 * 1000;
const INTERACTIVE_CONSUME_GRACE_MS = 30 * 60 * 1000;

export class LazyCoffeeMcpClient {
    private readonly baseUrl: string;
    private readonly agentToken: string;
    private readonly fetchFn: typeof fetch;
    private readonly notifyOnMatchCode: boolean;
    private readonly leaseCache = new Map<string, CachedLease>();
    private readonly pendingSessions = new Map<string, PendingSession>();

    constructor(options: {
        baseUrl?: string;
        agentToken: string;
        fetchFn?: typeof fetch;
        notifyOnMatchCode?: boolean;
    }) {
        this.baseUrl = (options.baseUrl || 'https://www.lazycoffee.com').replace(/\/+$/, '');
        this.agentToken = options.agentToken.trim();
        this.fetchFn = options.fetchFn || fetch;
        this.notifyOnMatchCode = options.notifyOnMatchCode ?? !options.fetchFn;
    }

    private leaseKey(domain: string, accountHint?: string): string {
        return `${domain.trim().toLowerCase()}::${(accountHint || '').trim().toLowerCase()}`;
    }

    private tryReadLease(domain: string, scopes: AiScope[], accountHint?: string): CachedLease | null {
        const key = this.leaseKey(domain, accountHint);
        const entry = this.leaseCache.get(key);
        if (!entry) return null;

        const now = Date.now();
        if (entry.expiresAtMs <= now) {
            this.leaseCache.delete(key);
            return null;
        }

        if (scopes.includes('totp_code') && entry.grant.totp_valid_for_seconds != null) {
            const issuedMs = Date.parse(entry.grant.issuedAt);
            const validUntilMs = issuedMs + entry.grant.totp_valid_for_seconds * 1000;
            if (now >= validUntilMs) {
                return null;
            }
        }

        const coversAll = scopes.every((s) => entry.scopes.includes(s));
        return coversAll ? entry : null;
    }

    private async requestJson<T>(path: string, init?: RequestInit): Promise<T> {
        const url = `${this.baseUrl}${path}`;
        const res = await this.fetchFn(url, {
            ...init,
            headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${this.agentToken}`,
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
            throw new McpHttpError(res.status, `${errCode}${payload.error || `HTTP ${res.status}`}`, payload.code);
        }
        return payload.data as T;
    }

    private pruneExpiredPendingSessions(now = Date.now()): void {
        for (const [id, session] of this.pendingSessions.entries()) {
            const consumeGraceMs =
                session.requestType === 'credential' ? 120_000 : INTERACTIVE_CONSUME_GRACE_MS;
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
        const ephemeral = generateEphemeralP256KeyPair();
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
        const minClientVersion = created.minClientVersion ?? (requestType === 'credential' ? null : '3.4.0');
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

    async initiateCredentialRequest(input: RequestCredentialInput): Promise<InitiateRequestResult> {
        this.pruneExpiredPendingSessions();
        const domain = input.targetDomain.trim().toLowerCase();
        const cached = this.tryReadLease(domain, input.scopes, input.accountHint);
        if (cached) {
            return {
                status: 'CACHED',
                requestId: cached.requestId,
                requestType: 'credential',
                targetDomain: domain,
                matchCode: null,
                minClientVersion: null,
                result: {
                    requestId: cached.requestId,
                    requestType: 'credential',
                    targetDomain: domain,
                    fromLeaseCache: true,
                    matchCode: null,
                    grant: cached.grant,
                },
            };
        }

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

    async waitAndConsumeAnyRequest(
        requestId: string,
        options?: { waitPollMs?: number; maxWaitMs?: number },
    ): Promise<UniversalRequestResult> {
        this.pruneExpiredPendingSessions();
        const cleanId = requestId.trim();
        const session = this.pendingSessions.get(cleanId);
        if (!session) {
            throw new Error(`找不到待审批会话 (${cleanId})，可能已过期或已被消费，请重新发起申请`);
        }

        const defaultWaitMs = session.requestType === 'credential' ? 300_000 : 120_000;
        const maxWaitMs = options?.maxWaitMs ?? defaultWaitMs;
        const pollTimeoutMs = options?.waitPollMs ?? 8000;
        const deadline = Date.now() + maxWaitMs;
        let finalStatus = 'PENDING';
        let decidedAt: string | null = null;

        while (Date.now() < deadline) {
            try {
                const waitRes = await this.requestJson<{ status: string; decidedAt?: string | null }>(
                    `/api/ai-auth/requests/${cleanId}/wait?mode=poll&timeoutMs=${pollTimeoutMs}`,
                    { method: 'GET' },
                );
                finalStatus = waitRes.status;
                decidedAt = waitRes.decidedAt ?? null;
                if (finalStatus !== 'PENDING') {
                    break;
                }
            } catch (err) {
                const isTransient =
                    !(err instanceof McpHttpError) || err.status >= 500 || err.status === 429;
                if (!isTransient || Date.now() + 1000 >= deadline) {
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

        if (finalStatus === 'REJECTED') {
            this.pendingSessions.delete(cleanId);
            if (session.requestType === 'credential') {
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

        this.pendingSessions.delete(cleanId);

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
        });

        const resolvedType = consumed.requestType ?? session.requestType;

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

        if (consumed.remainingConsumes > 0) {
            this.leaseCache.set(this.leaseKey(session.targetDomain, session.accountHint), {
                requestId: cleanId,
                scopes: consumed.requestedScopes,
                grant,
                expiresAtMs: Date.now() + LEASE_TTL_MS,
            });
        }

        return {
            requestId: cleanId,
            requestType: 'credential',
            targetDomain: consumed.targetDomain,
            fromLeaseCache: false,
            matchCode: session.matchCode,
            grant,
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
        if (init.status === 'CACHED' && init.result) {
            return init.result;
        }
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
        this.leaseCache.clear();
        this.pendingSessions.clear();
    }
}
