import type {
    DecryptedGrantPayload,
} from './crypto';

export type AiScope = 'account' | 'password' | 'totp_code' | 'notes' | 'approval' | 'otp_relay';
export type AiRequestType = 'credential' | 'approval' | 'otp_input';
export type AiApprovalCategory = 'agreement' | 'action' | 'payment' | 'deploy' | 'other';
export type AiRiskLevel = 'low' | 'medium' | 'high';
export type AiOtpChannel = 'sms' | 'email' | 'app' | 'other';

export interface PendingInfo {
    requestId: string;
    requestType: AiRequestType;
    targetDomain: string;
    matchCode: string | null;
    expiresAt: string;
    minClientVersion: string | null;
    compatiblePushDevices?: number;
    clientVersionWarning?: string | null;
}

export interface RequestCredentialInput {
    targetDomain: string;
    scopes: AiScope[];
    reason: string;
    workspace?: string;
    taskSummary?: string;
    accountHint?: string;
    requireMatchCode?: boolean;
    onPending?: (info: PendingInfo) => void;
}

export interface RequestApprovalInput {
    targetDomain: string;
    title: string;
    summary: string;
    reason: string;
    category?: AiApprovalCategory;
    riskLevel?: AiRiskLevel;
    details?: Array<{ label: string; value: string }>;
    options?: Array<{ id: string; label: string; style?: 'primary' | 'default' | 'danger' }>;
    referenceUrl?: string;
    allowNote?: boolean;
    workspace?: string;
    taskSummary?: string;
    ttlSeconds?: number;
    requireMatchCode?: boolean;
    onPending?: (info: PendingInfo) => void;
}

export interface RequestOtpInput {
    targetDomain: string;
    channel: AiOtpChannel;
    reason: string;
    title?: string;
    destinationHint?: string;
    senderHint?: string;
    codeLength?: number;
    alphanumeric?: boolean;
    workspace?: string;
    taskSummary?: string;
    ttlSeconds?: number;
    requireMatchCode?: boolean;
    onPending?: (info: PendingInfo) => void;
}

export interface RequestCredentialResult {
    requestId: string;
    requestType?: 'credential';
    targetDomain: string;
    fromLeaseCache: boolean;
    matchCode: string | null;
    grant: DecryptedGrantPayload;
}

export interface ApprovalRequestResult {
    status: 'APPROVED' | 'REJECTED';
    requestId: string;
    requestType: 'approval';
    targetDomain: string;
    minClientVersion: string | null;
    matchCode: string | null;
    approved: boolean;
    selectedOptionId: string | null;
    selectedOptionLabel: string | null;
    userNote: string | null;
    decidedAt: string | null;
}

export interface OtpRequestResult {
    status: 'APPROVED' | 'REJECTED';
    requestId: string;
    requestType: 'otp_input';
    targetDomain: string;
    minClientVersion: string | null;
    matchCode: string | null;
    approved: boolean;
    channel: AiOtpChannel;
    code: string | null;
    userNote: string | null;
    submittedAt: string | null;
}

export type UniversalRequestResult =
    | RequestCredentialResult
    | ApprovalRequestResult
    | OtpRequestResult;

export interface InitiateRequestResult {
    status: 'CACHED' | 'PENDING_APPROVAL';
    requestId: string;
    requestType: AiRequestType;
    targetDomain: string;
    matchCode: string | null;
    expiresAt?: string;
    minClientVersion: string | null;
    compatiblePushDevices?: number;
    clientVersionWarning?: string | null;
    result?: RequestCredentialResult;
}

export type InitiateCredentialResult = InitiateRequestResult;

export interface PendingSession {
    requestId: string;
    requestType: AiRequestType;
    targetDomain: string;
    accountHint?: string;
    otpChannel?: AiOtpChannel;
    scopes: AiScope[];
    matchCode: string | null;
    minClientVersion: string | null;
    clientVersionWarning?: string | null;
    ephemeralPrivateKeyHex: string;
    createdAtMs: number;
    expiresAtMs: number;
}

export interface CachedLease {
    requestId: string;
    scopes: AiScope[];
    grant: DecryptedGrantPayload;
    expiresAtMs: number;
}

export class McpWaitTimeoutError extends Error {
    constructor(
        public readonly requestId: string,
        public readonly requestType: AiRequestType = 'credential',
        public readonly targetDomain: string = '',
        public readonly expiresAt: string = '',
        public readonly minClientVersion: string | null = null,
        public readonly clientVersionWarning: string | null = null,
        message = '等待用户审批超时',
    ) {
        super(message);
        this.name = 'McpWaitTimeoutError';
    }
}

export class McpHttpError extends Error {
    constructor(
        public readonly status: number,
        message: string,
        public readonly code?: string,
    ) {
        super(message);
        this.name = 'McpHttpError';
    }
}
