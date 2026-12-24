import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import {
    CLEARABLE_FIELDS,
    MAX_PROPOSAL_BYTES,
    MAX_WRITE_DEVICES,
    isSpecificReason,
    normalizeTarget,
    validWriteFieldNames,
    type WriteField,
} from './shared/aiWriteContract';
import {
    MAX_ATTACHMENTS_PER_RECORD,
    MAX_ATTACHMENT_BYTES,
    inferAttachmentMimeType,
    sanitizeAttachmentFileName,
    validateRawKeyAttachment,
} from './shared/attachmentLimits';
import {
    MAX_CUSTOM_FIELDS,
    TOTP_ALGORITHMS,
    normalizeCredentialSecret,
    validateCredentialFields,
} from './shared/credentialFields';
import {
    generateEphemeralP256KeyPair,
    sealBytesWithSymmetricKey,
    sealEnvelope,
} from './crypto';
import type { PendingSession, WriteResult } from './types';

export interface WriteAttachmentInput {
    filePath: string;
    fileName?: string;
}

interface PreparedAttachmentDescriptor {
    id: string;
    fileName: string;
    mimeType: string;
    sizeBytes: number;
    sha256: string;
    wrapKeyBase64: string;
}

export interface WriteProposal {
    operation: 'create' | 'update';
    targetDomain: string;
    reason: string;
    fields?: Partial<Record<WriteField, unknown>>;
    clearFields?: string[];
    waitTimeoutSeconds?: number;
}

type Device = { keyId: string; publicKey: string };

function invalid(): never {
    throw new Error(
        'Invalid credential proposal. Check operation, targetDomain, reason, fields and clearFields.',
    );
}

function only(obj: unknown, keys: readonly string[]): obj is Record<string, any> {
    return (
        !!obj &&
        typeof obj === 'object' &&
        !Array.isArray(obj) &&
        Object.keys(obj).every((k) => keys.includes(k))
    );
}

export function prepareWrite(input: WriteProposal) {
    if (!only(input, ['operation', 'targetDomain', 'reason', 'fields', 'clearFields', 'waitTimeoutSeconds']))
        invalid();
    const targetDomain = normalizeTarget(input.targetDomain);
    const { operation, fields = {}, clearFields = [] } = input;
    const reason = typeof input.reason === 'string' ? input.reason.trim() : '';
    if (
        !targetDomain ||
        input.targetDomain.length > 255 ||
        !isSpecificReason(reason) ||
        !['create', 'update'].includes(operation) ||
        !only(fields, Object.keys(WRITE_PROPERTIES)) ||
        !Array.isArray(clearFields) ||
        !clearFields.every((k) => CLEARABLE_FIELDS.some((c) => c === k)) ||
        (input.waitTimeoutSeconds !== undefined &&
            (!Number.isInteger(input.waitTimeoutSeconds) ||
                input.waitTimeoutSeconds < 1 ||
                input.waitTimeoutSeconds > 300))
    )
        invalid();
    const names = [...Object.keys(fields), ...clearFields];
    if (!validWriteFieldNames(names) || (operation === 'create' && (!fields.account || clearFields.length)))
        invalid();
    let preparedAttachments: PreparedAttachmentDescriptor[] | undefined;
    let attachmentBlobs: Record<string, string> | undefined;
    for (const [key, value] of Object.entries(fields)) {
        if (key === 'totp') {
            if (
                !only(value, ['secret', 'digits', 'period', 'algorithm']) ||
                !normalizeCredentialSecret(value.secret) ||
                (value.algorithm !== undefined && !TOTP_ALGORITHMS.some((a) => a === value.algorithm))
            )
                invalid();
            validateCredentialFields(value, true);
        } else if (key === 'customFields') {
            if (
                !Array.isArray(value) ||
                !value.length ||
                value.some(
                    (f) =>
                        !only(f, ['name', 'type', 'value']) ||
                        (f.type !== undefined && !['text', 'multiline', 'url', 'hidden'].includes(f.type)),
                )
            )
                invalid();
        } else if (key === 'attachments') {
            if (!Array.isArray(value) || !value.length || value.length > MAX_ATTACHMENTS_PER_RECORD) {
                invalid();
            }
            preparedAttachments = [];
            attachmentBlobs = {};
            for (const item of value) {
                if (
                    !only(item, ['filePath', 'fileName']) ||
                    typeof item.filePath !== 'string' ||
                    !item.filePath ||
                    item.filePath.includes('\0') ||
                    !path.isAbsolute(item.filePath) ||
                    (item.fileName !== undefined &&
                        (typeof item.fileName !== 'string' || !item.fileName.trim() || item.fileName.includes('\0')))
                ) {
                    invalid();
                }
                const st = statSync(item.filePath);
                if (!st.isFile() || st.size <= 0 || st.size > MAX_ATTACHMENT_BYTES) {
                    throw new Error(`Attachment must be a regular file between 1 byte and ${MAX_ATTACHMENT_BYTES} bytes.`);
                }
                const buf = readFileSync(item.filePath);
                if (buf.length !== st.size || buf.length <= 0 || buf.length > MAX_ATTACHMENT_BYTES) {
                    throw new Error(`Attachment size changed while reading or exceeds ${MAX_ATTACHMENT_BYTES} bytes.`);
                }
                const fileName = sanitizeAttachmentFileName(item.fileName ?? path.basename(item.filePath));
                validateRawKeyAttachment(fileName, buf);
                const sha256 = createHash('sha256').update(buf).digest('hex');
                const mimeType = inferAttachmentMimeType(fileName);
                const id = `att_${randomBytes(16).toString('hex')}`;
                const wrapKey = randomBytes(32);
                attachmentBlobs[id] = sealBytesWithSymmetricKey(buf, wrapKey);
                preparedAttachments.push({
                    id,
                    fileName,
                    mimeType,
                    sizeBytes: buf.length,
                    sha256,
                    wrapKeyBase64: wrapKey.toString('base64'),
                });
            }
        } else if (typeof value !== 'string' || !(key === 'password' ? value : value.trim())) invalid();
    }
    validateCredentialFields({ ...fields, name: fields.account }, true);
    const sanitizedFields = preparedAttachments
        ? { ...fields, attachments: preparedAttachments }
        : fields;
    const requestId = randomUUID();
    const ephemeral = generateEphemeralP256KeyPair();
    const body = {
        kind: 'save_credential',
        requestId,
        operation,
        targetDomain,
        reason,
        replyKey: ephemeral.publicKeyBase64,
        fields: sanitizedFields,
        clearFields,
    };
    if (Buffer.byteLength(JSON.stringify(body)) > MAX_PROPOSAL_BYTES)
        throw new Error('Proposal exceeds 32 KiB.');
    return {
        requestId,
        targetDomain,
        ephemeral,
        reason,
        operation,
        names,
        forDevices(keys: Device[]) {
            if (!Array.isArray(keys) || !keys.length || keys.length > MAX_WRITE_DEVICES) invalid();
            const envelopes: Record<string, string> = {};
            for (const { keyId, publicKey } of keys) {
                if (!/^[a-f0-9]{64}$/.test(keyId) || envelopes[keyId]) invalid();
                envelopes[keyId] = sealEnvelope(publicKey, body);
            }
            return {
                operation,
                fields: names,
                envelopes,
                ...(attachmentBlobs ? { attachmentBlobs } : {}),
            };
        },
    };
}

// Whitelist the receipt; a field's value or the chosen record ID may never be
// forwarded to the model, even if a client accidentally included one.
export function approvedWriteResult(session: PendingSession, receipt: Record<string, unknown>): WriteResult {
    const { operation, fields, editedFields, omittedFields } = receipt;
    if (
        receipt.requestId !== session.requestId ||
        receipt.kind !== 'save_credential' ||
        (operation !== 'create' && operation !== 'update') ||
        operation !== session.writeOperation ||
        !validWriteFieldNames(fields) ||
        !validWriteFieldNames(editedFields, true) ||
        !validWriteFieldNames(omittedFields, true) ||
        editedFields.some((f) => !fields.includes(f)) ||
        !validWriteFieldNames([...fields, ...omittedFields]) ||
        !session.writeFields ||
        [...fields, ...omittedFields].some((f) => !session.writeFields!.includes(f)) ||
        fields.length + omittedFields.length !== session.writeFields.length
    ) {
        throw new Error('Invalid write receipt. Check the original request in LazyCoffee before retrying.');
    }
    return {
        requestId: session.requestId,
        requestType: 'save_credential' as const,
        status: 'APPROVED' as const,
        operation,
        committed: true,
        fields,
        editedFields,
        omittedFields,
    };
}

const text = { type: 'string', minLength: 1 };
const WRITE_PROPERTIES = {
    account: { ...text, description: 'Set the account name. Do not use this for finding the target.' },
    issuer: text,
    websiteUrl: text,
    folder: text,
    notes: text,
    password: text,
    totp: {
        type: 'object',
        additionalProperties: false,
        required: ['secret'],
        properties: {
            secret: text,
            digits: { enum: [6, 8] },
            period: { type: 'integer', minimum: 10, maximum: 120 },
            algorithm: { enum: TOTP_ALGORITHMS },
        },
    },
    customFields: {
        type: 'array',
        minItems: 1,
        maxItems: MAX_CUSTOM_FIELDS,
        description: 'Upsert by name. Existing fields with other names are retained.',
        items: {
            type: 'object',
            additionalProperties: false,
            required: ['name', 'value'],
            properties: { name: text, value: { type: 'string' }, type: { enum: ['text', 'multiline', 'hidden', 'url'] } },
        },
    },
    attachments: {
        type: 'array',
        minItems: 1,
        maxItems: MAX_ATTACHMENTS_PER_RECORD,
        description:
            'Key or certificate files on the local machine to append to this credential (max 5 files, 256 KiB each; .pem/.p8/.key/.p12/.pfx/.jks/.keystore/.crt/.cer/.der/.pub/.ppk or Google SA/JWK .json). Pass absolute local filePath only — bytes are read and E2EE-sealed locally without entering model context. Append-only; never replaces existing attachments.',
        items: {
            type: 'object',
            additionalProperties: false,
            required: ['filePath'],
            properties: {
                filePath: { type: 'string', description: 'Absolute path to a local key/certificate file (<= 256 KiB).' },
                fileName: { type: 'string', description: 'Optional display file name override (must keep a supported key/certificate extension).' },
            },
        },
    },
};

export const WRITE_TOOL = {
    name: 'lazycoffee_save_credential',
    description:
        'Propose creating or updating one vault record after an explicit user request. ' +
        'The user chooses the account and reviews changes in the phone or desktop app. ' +
        'Never fetch accounts to disambiguate. Omitted fields stay unchanged. ' +
        'Key/certificate attachments may be proposed via local absolute filePath (append-only, up to 5 files x 256 KiB); no deletion or archiving. ' +
        'Use non-sensitive reason and domain only, written in the user\'s current conversation language. Max 32 KiB metadata. Resume with the same requestId on timeout.',
    inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['operation', 'targetDomain', 'reason'],
        properties: {
            operation: { enum: ['create', 'update'] },
            targetDomain: { ...text, maxLength: 255 },
            reason: {
                type: 'string',
                minLength: 4,
                maxLength: 500,
                description: 'Specific reason written in the user\'s current conversation language.',
            },
            fields: { type: 'object', additionalProperties: false, properties: WRITE_PROPERTIES },
            clearFields: { type: 'array', items: { enum: CLEARABLE_FIELDS }, uniqueItems: true },
            waitTimeoutSeconds: { type: 'integer', minimum: 1, maximum: 300 },
        },
        oneOf: [
            {
                properties: {
                    operation: { const: 'create' },
                    fields: { required: ['account'] },
                    clearFields: { maxItems: 0 },
                },
                required: ['fields'],
            },
            {
                properties: { operation: { const: 'update' } },
                anyOf: [
                    { required: ['fields'], properties: { fields: { minProperties: 1 } } },
                    { required: ['clearFields'], properties: { clearFields: { minItems: 1 } } },
                ],
            },
        ],
    },
};

// Status recovery is deliberately separate from envelope consumption. Only
// the initial receipt carries field names. No ephemeral key goes to disk.
export function recoveredWriteStatus(id: string, raw: Record<string, unknown>): WriteResult {
    const { requestId, requestType, status, expiresAt, matchCode, committed } = raw;
    if (
        requestId !== id ||
        requestType !== 'save_credential' ||
        (status !== 'PENDING' &&
            status !== 'APPROVED' &&
            status !== 'REJECTED' &&
            status !== 'EXPIRED' &&
            status !== 'CONSUMED') ||
        committed !== (status === 'APPROVED' || status === 'CONSUMED')
    ) {
        throw new Error('Could not confirm write status. Check the request in LazyCoffee before retrying.');
    }
    const result: WriteResult = { requestId: id, requestType, status, committed, statusOnly: true };
    if (status === 'PENDING') {
        if (typeof expiresAt === 'string' && Number.isFinite(Date.parse(expiresAt))) {
            result.expiresAt = new Date(expiresAt).toISOString();
        }
        if (typeof matchCode === 'string' && /^\d{2}$/.test(matchCode)) result.matchCode = matchCode;
        result.nextAction =
            'Show the matchCode if present and wait for the user. Recheck this same requestId. Do not resubmit.';
    }
    return result;
}
