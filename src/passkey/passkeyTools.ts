import type { LazyCoffeeMcpClient } from '../client';
import { McpWaitTimeoutError } from '../types';
import type { CdpPasskeyBridge } from './cdpBridge';
import {
    credentialSuffix,
    toMinimalPasskeySummary,
    verifyDecryptedPasskeySign,
    type PasskeySignClientResult,
    type PasskeySignToolSummary,
} from './passkeyProtocol';

export const PASSKEY_TOOLS = [
    {
        name: 'lazycoffee_passkey_attach',
        description:
            'Attach LazyCoffee passkey bridge to a local loopback CDP browser endpoint (127.0.0.1 / localhost / ::1). Installs a WebAuthn hook so passkey ceremonies are fulfilled by the real LazyCoffee App after biometric confirmation — private keys never leave LazyCoffee.',
        inputSchema: {
            type: 'object',
            properties: {
                cdpEndpoint: {
                    type: 'string',
                    description:
                        'Optional loopback http:// or ws:// CDP endpoint (defaults to LAZYCOFFEE_CDP_ENDPOINT). Non-loopback hosts are rejected.',
                },
                urlAllowlist: {
                    type: 'array',
                    items: { type: 'string' },
                    description: 'Optional list of allowed URL prefixes or wildcard patterns.',
                },
            },
        },
    },
    {
        name: 'lazycoffee_passkey_sign',
        description:
            'Fulfill a pending browser passkey registration or sign-in ceremony via LazyCoffee App biometric approval (v3.8.0+ with passkey scope). Origin and challenge are captured strictly from CDP top-level frame metadata — never supplied by the model. Returns only status and summary without cryptographic signature bytes.',
        inputSchema: {
            type: 'object',
            properties: {
                reason: {
                    type: 'string',
                    description: 'Specific task context explaining why passkey sign-in or registration is needed right now.',
                },
                taskSummary: {
                    type: 'string',
                    description: 'Brief task summary in the user conversation language.',
                },
                workspace: {
                    type: 'string',
                },
                targetId: {
                    type: 'string',
                    description: 'Optional CDP page targetId to pull the ceremony from.',
                },
                expectedRpId: {
                    type: 'string',
                    description: 'Optional extra safety check: reject if captured rpId does not match.',
                },
                waitForCeremonySeconds: {
                    type: 'number',
                    minimum: 5,
                    maximum: 120,
                    description: 'Max seconds to wait for the page to invoke navigator.credentials.create/get (default 30).',
                },
                waitTimeoutSeconds: {
                    type: 'number',
                    minimum: 10,
                    maximum: 300,
                    description: 'Max seconds to wait for user biometric approval (default 120).',
                },
            },
            required: ['reason'],
        },
    },
    {
        name: 'lazycoffee_passkey_detach',
        description:
            'Detach the LazyCoffee passkey CDP bridge, remove injected page hooks, cancel any pending ceremonies with NotAllowedError, and close the WebSocket.',
        inputSchema: {
            type: 'object',
            properties: {},
        },
    },
];

export async function finalizePasskeyResult(
    requestId: string,
    result: PasskeySignClientResult,
    bridge: CdpPasskeyBridge,
): Promise<PasskeySignToolSummary> {
    const ceremony = bridge.ceremonyStore.removeByRequestId(requestId);
    if (!result.approved || result.status !== 'APPROVED' || !result.payload) {
        if (ceremony) {
            await bridge.failCeremony(
                ceremony,
                'NotAllowedError',
                result.userNote || 'User declined passkey request',
            );
        }
        return toMinimalPasskeySummary('REJECTED', ceremony, {
            requestId,
            matchCode: result.matchCode,
            minClientVersion: result.minClientVersion,
        });
    }

    if (!ceremony) {
        return toMinimalPasskeySummary('EXPIRED', undefined, {
            requestId,
            message: 'No active browser ceremony bound to this requestId (tab may have closed or detached).',
        });
    }

    try {
        verifyDecryptedPasskeySign(ceremony, requestId, result.payload);
    } catch (err) {
        const msg = err instanceof Error ? err.message : 'Passkey response verification failed';
        await bridge.failCeremony(ceremony, 'SecurityError', msg);
        throw new Error(msg);
    }

    await bridge.completeCeremony(
        ceremony,
        result.payload as unknown as Record<string, unknown>,
    );
    return toMinimalPasskeySummary('APPROVED', ceremony, {
        requestId,
        credentialIdSuffix: credentialSuffix(result.payload.credentialId),
        matchCode: result.matchCode,
        minClientVersion: result.minClientVersion,
    });
}

function resolveSeconds(raw: unknown, fallback: number, min: number, max: number): number {
    if (raw === undefined || raw === null) return fallback;
    const n = Number(raw);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, n));
}

export function isPasskeyTool(toolName: string): boolean {
    return (
        toolName === 'lazycoffee_passkey_attach' ||
        toolName === 'lazycoffee_passkey_sign' ||
        toolName === 'lazycoffee_passkey_detach'
    );
}

export async function handlePasskeyToolCall(
    toolName: string,
    args: Record<string, any>,
    clientFactory: () => LazyCoffeeMcpClient,
    bridge: CdpPasskeyBridge,
): Promise<unknown> {
    if (toolName === 'lazycoffee_passkey_attach') {
        return bridge.attach({
            cdpEndpoint: args.cdpEndpoint ? String(args.cdpEndpoint) : undefined,
            urlAllowlist: Array.isArray(args.urlAllowlist)
                ? args.urlAllowlist.map(String)
                : undefined,
        });
    }

    if (toolName === 'lazycoffee_passkey_detach') {
        return bridge.detach();
    }

    // lazycoffee_passkey_sign
    if (!bridge.isAttached) {
        throw new Error('Passkey bridge is not attached. Call lazycoffee_passkey_attach first.');
    }

    const waitCeremonySec = resolveSeconds(args.waitForCeremonySeconds, 30, 0.1, 120);
    const waitApprovalMs = resolveSeconds(args.waitTimeoutSeconds, 120, 1, 300) * 1000;
    const targetId = args.targetId ? String(args.targetId).trim() || undefined : undefined;
    const ceremony = await bridge.ceremonyStore.waitForNext(targetId, waitCeremonySec * 1000);
    if (!ceremony) {
        return toMinimalPasskeySummary('NO_CEREMONY', undefined, {
            message: 'No pending top-level WebAuthn ceremony detected before timeout.',
        });
    }

    if (args.expectedRpId !== undefined && args.expectedRpId !== null && String(args.expectedRpId).trim()) {
        const expected = String(args.expectedRpId).trim().toLowerCase().replace(/\.+$/, '');
        if (expected !== ceremony.rpId) {
            await bridge.failCeremony(
                ceremony,
                'SecurityError',
                `expectedRpId "${expected}" does not match captured rpId "${ceremony.rpId}"`,
            );
            throw new Error(`expectedRpId "${expected}" does not match captured rpId "${ceremony.rpId}"`);
        }
    }

    const client = clientFactory();
    let init;
    try {
        init = await client.initiatePasskeySignRequest({
            ceremony: ceremony.ceremony,
            rpId: ceremony.rpId,
            origin: ceremony.origin,
            rpName: ceremony.rpName,
            user: ceremony.user,
            challenge: ceremony.challenge,
            allowCredentialIds: ceremony.allowCredentialIds,
            excludeCredentialIds: ceremony.excludeCredentialIds,
            userVerification: ceremony.userVerification,
            residentKey: ceremony.residentKey,
            algs: ceremony.algs,
            reason: String(args.reason || ''),
            taskSummary: args.taskSummary ? String(args.taskSummary) : undefined,
            workspace: args.workspace ? String(args.workspace) : undefined,
            onPending: (info) => {
                if (info.matchCode) {
                    process.stderr.write(`[LazyCoffee] 请在 LazyCoffee App 中点击安全匹配码: ${info.matchCode}\n`);
                }
            },
        });
    } catch (err) {
        await bridge.failCeremony(
            ceremony,
            'NotAllowedError',
            err instanceof Error ? err.message : 'Passkey approval request failed',
        );
        throw err;
    }

    bridge.ceremonyStore.bindToRequest(init.requestId, ceremony);

    if (init.matchCode) {
        return toMinimalPasskeySummary('PENDING_USER_APPROVAL', ceremony, {
            requestId: init.requestId,
            matchCode: init.matchCode,
            minClientVersion: init.minClientVersion,
            clientVersionWarning: init.clientVersionWarning,
            nextAction:
                'Display the 2-digit security matchCode to the user right now and STOP your current turn. Wait until the user confirms approval in LazyCoffee, then call lazycoffee_wait_for_request with this requestId.',
        });
    }

    try {
        const result = (await client.waitAndConsumeAnyRequest(init.requestId, {
            maxWaitMs: waitApprovalMs,
        })) as PasskeySignClientResult;
        return await finalizePasskeyResult(init.requestId, result, bridge);
    } catch (err) {
        if (err instanceof McpWaitTimeoutError) {
            return toMinimalPasskeySummary('WAITING_TIMEOUT', ceremony, {
                requestId: err.requestId,
                minClientVersion: err.minClientVersion,
                clientVersionWarning: err.clientVersionWarning,
                nextAction:
                    '等待用户响应超时。若请求仍在有效期内，可调用 lazycoffee_wait_for_request 继续等待并自动回填页面。',
            });
        }
        bridge.ceremonyStore.removeByRequestId(init.requestId);
        await bridge.failCeremony(
            ceremony,
            'NotAllowedError',
            err instanceof Error ? err.message : 'Passkey signing failed or expired',
        );
        throw err;
    }
}
