import type {
    DecryptedGrantPayload,
} from './crypto';
import type { PasskeySignClientResult } from './passkey/passkeyProtocol';

export type AiScope = 'account' | 'password' | 'totp_code' | 'notes' | 'approval' | 'otp_relay' | 'credential_write' | 'passkey';
export type AiRequestType = 'credential' | 'approval' | 'otp_input' | 'save_credential' | 'passkey_sign';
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

export interface DecryptedCredentialRejectionPayload {
    kind?: 'credential_rejection';
    approved?: boolean;
    reasonCode?: string;
    userNote?: string;
    decidedAt?: string;
}

export interface CredentialRejectionResult {
    status: 'REJECTED';
    requestId: string;
    requestType: 'credential';
    targetDomain: string;
    minClientVersion: string | null;
    matchCode: string | null;
    approved: false;
    reasonCode: string | null;
    userNote: string | null;
    decidedAt: string | null;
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

export interface WriteResult {
    requestId: string;
    requestType: 'save_credential';
    status: 'APPROVED' | 'REJECTED' | 'CONSUMED' | 'EXPIRED' | 'PENDING';
    committed: boolean;
    statusOnly?: true;
    matchCode?: string;
    expiresAt?: string;
    nextAction?: string;
    operation?: 'create' | 'update';
    fields?: string[];
    editedFields?: string[];
    omittedFields?: string[];
}

export type UniversalRequestResult =
    | WriteResult
    | RequestCredentialResult
    | CredentialRejectionResult
    | ApprovalRequestResult
    | OtpRequestResult
    | PasskeySignClientResult;

export interface InitiateRequestResult {
    status: 'PENDING_APPROVAL';
    requestId: string;
    requestType: AiRequestType;
    targetDomain: string;
    matchCode: string | null;
    expiresAt?: string;
    minClientVersion: string | null;
    compatiblePushDevices?: number;
    clientVersionWarning?: string | null;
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
    writeOperation?: "create" | "update";
    writeFields?: string[];
    ephemeralPrivateKeyHex: string;
    createdAtMs: number;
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
        public readonly retryAfterSeconds?: number,
    ) {
        super(message);
        this.name = 'McpHttpError';
    }
}
