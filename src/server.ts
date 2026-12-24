import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import pkg from '../package.json';
import {
    LazyCoffeeMcpClient,
    McpWaitTimeoutError,
    type AiScope,
    type InitiateRequestResult,
} from './client';
import { SERVER_INSTRUCTIONS } from './instructions';
import { CdpPasskeyBridge } from './passkey/cdpBridge';
import type { PasskeySignClientResult } from './passkey/passkeyProtocol';
import {
    finalizePasskeyResult,
    handlePasskeyToolCall,
    isPasskeyTool,
} from './passkey/passkeyTools';
import { McpHttpError } from './types';
import { TOOLS } from './tools';

export * from './crypto';
export * from './client';
export * from './instructions';
export * from './types';
export { CdpPasskeyBridge } from './passkey/cdpBridge';
export * from './passkey/passkeyProtocol';

export const SERVER_NAME = pkg.name;
export const SERVER_VERSION = pkg.version;

export interface JsonRpcRequest {
    jsonrpc: '2.0';
    id?: string | number | null;
    method: string;
    params?: Record<string, any>;
}

function writeMessage(msg: Record<string, unknown>): void {
    process.stdout.write(`${JSON.stringify(msg)}\n`);
}

let cachedClientEntry: { cacheKey: string; client: LazyCoffeeMcpClient } | null = null;
const defaultPasskeyBridge = new CdpPasskeyBridge();
let stdioStarted = false;

function readMcpConfigFallback(): { agentToken?: string; baseUrl?: string } {
    try {
        const configPath = path.join(os.homedir(), '.gemini', 'config', 'mcp_config.json');
        if (!fs.existsSync(configPath)) return {};
        const raw = JSON.parse(fs.readFileSync(configPath, 'utf8')) as {
            mcpServers?: { lazycoffee?: { env?: Record<string, string> } };
        };
        const env = raw.mcpServers?.lazycoffee?.env;
        return {
            agentToken: env?.LAZYCOFFEE_AGENT_TOKEN?.trim(),
            baseUrl: env?.LAZYCOFFEE_API_URL?.trim(),
        };
    } catch {
        return {};
    }
}

function createMcpClientFromEnv(): LazyCoffeeMcpClient {
    let agentToken = (process.env.LAZYCOFFEE_AGENT_TOKEN || '').trim();
    let baseUrl = (process.env.LAZYCOFFEE_API_URL || '').trim();
    if (!agentToken || agentToken.startsWith('REPLACE_')) {
        const fallback = readMcpConfigFallback();
        if (fallback.agentToken && !fallback.agentToken.startsWith('REPLACE_')) {
            agentToken = fallback.agentToken;
        }
        if (!baseUrl && fallback.baseUrl) {
            baseUrl = fallback.baseUrl;
        }
    }
    if (!agentToken || agentToken.startsWith('REPLACE_')) {
        throw new Error('Missing LAZYCOFFEE_AGENT_TOKEN environment variable');
    }
    if (!baseUrl) {
        baseUrl = 'https://www.lazycoffee.com';
    }
    const cacheKey = `${baseUrl}::${agentToken}`;
    if (!cachedClientEntry || cachedClientEntry.cacheKey !== cacheKey) {
        cachedClientEntry = {
            cacheKey,
            client: new LazyCoffeeMcpClient({ baseUrl, agentToken }),
        };
    }
    return cachedClientEntry.client;
}

function mcpTextResult(payload: unknown, isError = false): Record<string, unknown> {
    const text = typeof payload === 'string' ? payload : JSON.stringify(payload);
    return isError
        ? { isError: true, content: [{ type: 'text', text }] }
        : { content: [{ type: 'text', text }] };
}

function resolveWaitMs(rawSeconds?: unknown): number | undefined {
    if (rawSeconds === undefined || rawSeconds === null) return undefined;
    const n = Number(rawSeconds);
    if (!Number.isFinite(n)) return undefined;
    return Math.min(300, Math.max(1, n)) * 1000;
}

async function finishOrTimeoutResponse(
    id: string | number | null | undefined,
    client: LazyCoffeeMcpClient,
    init: InitiateRequestResult,
    waitMs?: number,
): Promise<Record<string, unknown>> {
    if (init.matchCode) {
        const waitTool = init.requestType === 'credential'
            ? 'lazycoffee_wait_for_credential'
            : 'lazycoffee_wait_for_request';
        return {
            jsonrpc: '2.0',
            id: id ?? null,
            result: mcpTextResult({
                status: 'PENDING_USER_APPROVAL',
                requestId: init.requestId,
                requestType: init.requestType,
                targetDomain: init.targetDomain,
                matchCode: init.matchCode,
                expiresAt: init.expiresAt,
                minClientVersion: init.minClientVersion,
                ...(init.clientVersionWarning ? { clientVersionWarning: init.clientVersionWarning } : {}),
                nextAction:
                    `Display the 2-digit security matchCode to the user right now and STOP your current turn so the user sees it immediately (do NOT call ${waitTool} in the same turn). Wait until the user confirms they approved in LazyCoffee, then call ${waitTool} with this requestId.`,
            }),
        };
    }

    try {
        const result = await client.waitAndConsumeAnyRequest(init.requestId, waitMs ? { maxWaitMs: waitMs } : undefined);
        return { jsonrpc: '2.0', id: id ?? null, result: mcpTextResult(result) };
    } catch (waitErr) {
        if (waitErr instanceof McpWaitTimeoutError) {
            return {
                jsonrpc: '2.0',
                id: id ?? null,
                result: mcpTextResult({
                    status: 'WAITING_TIMEOUT',
                    requestId: waitErr.requestId,
                    requestType: waitErr.requestType,
                    targetDomain: waitErr.targetDomain,
                    expiresAt: waitErr.expiresAt,
                    minClientVersion: waitErr.minClientVersion,
                    ...(waitErr.clientVersionWarning
                        ? { clientVersionWarning: waitErr.clientVersionWarning }
                        : {}),
                    nextAction:
                        '等待用户响应超时。若请求仍在有效期内，可调用 lazycoffee_wait_for_request 继续等待审批结果。',
                    message:
                        '等待用户审批超时，请保留原 requestId 并调用 lazycoffee_wait_for_request 续等，避免重复提交。',
                }),
            };
        }
        throw waitErr;
    }
}

export async function handleMcpRequest(
    req: JsonRpcRequest,
    clientFactory: () => LazyCoffeeMcpClient = createMcpClientFromEnv,
    passkeyBridge: CdpPasskeyBridge = defaultPasskeyBridge,
): Promise<Record<string, unknown> | null> {
    if (req.id === undefined || req.method.startsWith('notifications/')) {
        return null;
    }

    if (req.method === 'initialize') {
        return {
            jsonrpc: '2.0',
            id: req.id ?? null,
            result: {
                protocolVersion: '2024-11-05',
                capabilities: { tools: {} },
                serverInfo: {
                    name: SERVER_NAME,
                    version: SERVER_VERSION,
                },
                instructions: SERVER_INSTRUCTIONS,
            },
        };
    }

    if (req.method === 'ping') {
        return { jsonrpc: '2.0', id: req.id ?? null, result: {} };
    }
    if (req.method === 'resources/list') {
        return { jsonrpc: '2.0', id: req.id ?? null, result: { resources: [] } };
    }
    if (req.method === 'prompts/list') {
        return { jsonrpc: '2.0', id: req.id ?? null, result: { prompts: [] } };
    }
    if (req.method === 'tools/list') {
        return { jsonrpc: '2.0', id: req.id ?? null, result: { tools: TOOLS } };
    }

    if (req.method === 'tools/call') {
        const toolName = req.params?.name as string;
        const args = (req.params?.arguments || {}) as Record<string, any>;
        try {
            if (isPasskeyTool(toolName)) {
                const payload = await handlePasskeyToolCall(toolName, args, clientFactory, passkeyBridge);
                return { jsonrpc: '2.0', id: req.id ?? null, result: mcpTextResult(payload) };
            }

            const client = clientFactory();

            if (toolName === 'lazycoffee_wait_for_credential' || toolName === 'lazycoffee_wait_for_request') {
                const requestId = String(args.requestId || '').trim();
                if (!requestId) {
                    return {
                        jsonrpc: '2.0',
                        id: req.id ?? null,
                        result: mcpTextResult('Missing required argument: requestId', true),
                    };
                }
                const waitMs = resolveWaitMs(args.waitTimeoutSeconds);
                try {
                    const result = await client.waitAndConsumeAnyRequest(
                        requestId,
                        waitMs ? { maxWaitMs: waitMs } : undefined,
                    );
                    if (result.requestType === 'passkey_sign') {
                        const summary = await finalizePasskeyResult(
                            requestId,
                            result as PasskeySignClientResult,
                            passkeyBridge,
                        );
                        return { jsonrpc: '2.0', id: req.id ?? null, result: mcpTextResult(summary) };
                    }
                    return { jsonrpc: '2.0', id: req.id ?? null, result: mcpTextResult(result) };
                } catch (waitErr) {
                    if (waitErr instanceof McpWaitTimeoutError) {
                        return {
                            jsonrpc: '2.0',
                            id: req.id ?? null,
                            result: mcpTextResult({
                                status: 'WAITING_TIMEOUT',
                                requestId: waitErr.requestId,
                                requestType: waitErr.requestType,
                                targetDomain: waitErr.targetDomain,
                                expiresAt: waitErr.expiresAt,
                                minClientVersion: waitErr.minClientVersion,
                                ...(waitErr.clientVersionWarning
                                    ? { clientVersionWarning: waitErr.clientVersionWarning }
                                    : {}),
                                nextAction: '用户尚未确认，可在确认后再次调用 lazycoffee_wait_for_request。',
                            }),
                        };
                    }
                    throw waitErr;
                }
            }

            if (toolName === 'lazycoffee_save_credential') {
                const init = await client.initiateWriteRequest(args as import('./writeProposal').WriteProposal);
                return await finishOrTimeoutResponse(req.id, client, init, resolveWaitMs(args.waitTimeoutSeconds));
            }

            if (toolName === 'lazycoffee_request_approval') {
                const init = await client.initiateApprovalRequest({
                    targetDomain: String(args.targetDomain || ''),
                    title: String(args.title || ''),
                    summary: String(args.summary || ''),
                    reason: String(args.reason || ''),
                    category: args.category,
                    riskLevel: args.riskLevel,
                    details: Array.isArray(args.details) ? args.details : undefined,
                    options: Array.isArray(args.options) ? args.options : undefined,
                    referenceUrl: args.referenceUrl ? String(args.referenceUrl) : undefined,
                    allowNote: typeof args.allowNote === 'boolean' ? args.allowNote : undefined,
                    workspace: args.workspace ? String(args.workspace) : undefined,
                    taskSummary: args.taskSummary ? String(args.taskSummary) : undefined,
                    ttlSeconds: args.ttlSeconds !== undefined ? Number(args.ttlSeconds) : undefined,
                    onPending: (info) => {
                        if (info.matchCode) {
                            process.stderr.write(`[LazyCoffee] 请在 LazyCoffee App 中点击安全匹配码: ${info.matchCode}\n`);
                        }
                    },
                });
                return await finishOrTimeoutResponse(req.id, client, init, resolveWaitMs(args.waitTimeoutSeconds));
            }

            if (toolName === 'lazycoffee_request_otp') {
                const init = await client.initiateOtpRequest({
                    targetDomain: String(args.targetDomain || ''),
                    channel: args.channel,
                    reason: String(args.reason || ''),
                    title: args.title ? String(args.title) : undefined,
                    destinationHint: args.destinationHint ? String(args.destinationHint) : undefined,
                    senderHint: args.senderHint ? String(args.senderHint) : undefined,
                    codeLength: args.codeLength !== undefined ? Number(args.codeLength) : undefined,
                    alphanumeric: typeof args.alphanumeric === 'boolean' ? args.alphanumeric : undefined,
                    workspace: args.workspace ? String(args.workspace) : undefined,
                    taskSummary: args.taskSummary ? String(args.taskSummary) : undefined,
                    ttlSeconds: args.ttlSeconds !== undefined ? Number(args.ttlSeconds) : undefined,
                    onPending: (info) => {
                        if (info.matchCode) {
                            process.stderr.write(`[LazyCoffee] 请在 LazyCoffee App 中点击安全匹配码: ${info.matchCode}\n`);
                        }
                    },
                });
                return await finishOrTimeoutResponse(req.id, client, init, resolveWaitMs(args.waitTimeoutSeconds));
            }

            if (toolName !== 'lazycoffee_request_credential' && toolName !== 'lazycoffee_get_totp_code') {
                return {
                    jsonrpc: '2.0',
                    id: req.id ?? null,
                    result: mcpTextResult(`Unknown tool: ${toolName}`, true),
                };
            }

            const scopes: AiScope[] =
                toolName === 'lazycoffee_get_totp_code'
                    ? ['totp_code']
                    : (args.scopes as AiScope[]);

            const init = await client.initiateCredentialRequest({
                targetDomain: String(args.targetDomain || ''),
                scopes,
                reason: String(args.reason || ''),
                workspace: args.workspace ? String(args.workspace) : undefined,
                taskSummary: args.taskSummary ? String(args.taskSummary) : undefined,
                accountHint: args.accountHint ? String(args.accountHint) : undefined,
                onPending: (info) => {
                    if (info.matchCode) {
                        process.stderr.write(
                            `[LazyCoffee] 请在 LazyCoffee App 中点击安全匹配码: ${info.matchCode}\n`,
                        );
                    }
                },
            });

            return await finishOrTimeoutResponse(req.id, client, init, resolveWaitMs(args.waitTimeoutSeconds));
        } catch (err) {
            const issue = err instanceof McpHttpError && err.status === 429 ? {
                status: err.code === 'REQUEST_PENDING' ? err.code : 'RATE_LIMIT_EXCEEDED',
                retryAfterSeconds: err.retryAfterSeconds,
                nextAction: err.code === 'REQUEST_PENDING'
                    ? 'Do not resubmit. Wait using the original requestId if available.'
                    : 'Stop automatic retries. Tell the user and wait for a new instruction.',
            } : err instanceof Error ? err.message : String(err);
            return {
                jsonrpc: '2.0',
                id: req.id ?? null,
                result: mcpTextResult(issue, true),
            };
        }
    }

    return {
        jsonrpc: '2.0',
        id: req.id ?? null,
        error: { code: -32601, message: `Method not found: ${req.method}` },
    };
}

export function startStdioServer(): void {
    if (stdioStarted) return;
    stdioStarted = true;

    let buffer = '';
    const processLine = async (rawLine: string): Promise<void> => {
        const trimmed = rawLine.trim();
        if (!trimmed) return;
        try {
            const parsed = JSON.parse(trimmed) as JsonRpcRequest;
            const response = await handleMcpRequest(parsed);
            if (response) writeMessage(response);
        } catch (err) {
            writeMessage({
                jsonrpc: '2.0',
                id: null,
                error: {
                    code: -32700,
                    message: err instanceof Error ? err.message : 'Parse error',
                },
            });
        }
    };

    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk: string) => {
        buffer += chunk;
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';
        for (const line of lines) {
            void processLine(line);
        }
    });
    process.stdin.on('end', () => {
        if (buffer.trim()) {
            const trailing = buffer;
            buffer = '';
            void processLine(trailing);
        }
    });
}
