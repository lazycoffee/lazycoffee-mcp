import crypto from 'node:crypto';
import { CeremonyStore, type CapturedCeremony } from './ceremonyStore';
import { buildPasskeyPageHookSource } from './pageHook';
import { assertLoopbackCdpUrl, validatePasskeyOriginAndRpId } from './rpValidator';
import { connectWebSocket, type SimpleWebSocket } from './wsClient';

interface PendingRpc {
    resolve: (result: any) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
}

interface SessionState {
    sessionId: string;
    targetId: string;
    topFrameId: string;
    topUrl: string;
    contextToFrame: Map<number, string>;
    scriptIdentifier?: string;
    initPromise?: Promise<void>;
}

interface AttachOptions {
    cdpEndpoint?: string;
    urlAllowlist?: string[];
}

export interface AttachResult {
    status: 'ATTACHED';
    browserVersion: string;
    pages: Array<{ targetId: string; url: string }>;
}

function matchesAllowlist(url: string, allowlist?: string[]): boolean {
    if (!allowlist || allowlist.length === 0) return true;
    for (const pattern of allowlist) {
        const clean = pattern.trim();
        if (!clean) continue;
        if (clean === '*') return true;
        const escaped = clean
            .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
            .replace(/\*/g, '.*');
        if (new RegExp(`^${escaped}$`, 'i').test(url)) return true;
        if (!clean.includes('*') && url.toLowerCase().startsWith(clean.toLowerCase())) {
            return true;
        }
    }
    return false;
}

export class CdpPasskeyBridge {
    readonly ceremonyStore = new CeremonyStore();

    private ws: SimpleWebSocket | null = null;
    private rpcId = 1;
    private readonly pendingRpc = new Map<number, PendingRpc>();
    private readonly sessions = new Map<string, SessionState>();
    private readonly pendingInits: Promise<void>[] = [];
    private bindingName = '';
    private resolverProp = '';
    private hookSource = '';
    private urlAllowlist?: string[];
    private browserVersion = '';

    get isAttached(): boolean {
        return this.ws !== null;
    }

    private send<T = any>(
        method: string,
        params: Record<string, unknown> = {},
        sessionId?: string,
        timeoutMs = 10_000,
    ): Promise<T> {
        const ws = this.ws;
        if (!ws) {
            return Promise.reject(new Error('CDP bridge is not attached'));
        }
        const id = this.rpcId++;
        const message: Record<string, unknown> = { id, method, params };
        if (sessionId) message.sessionId = sessionId;
        return new Promise<T>((resolve, reject) => {
            const timer = setTimeout(() => {
                this.pendingRpc.delete(id);
                reject(new Error(`CDP call timed out: ${method}`));
            }, timeoutMs);
            this.pendingRpc.set(id, { resolve, reject, timer });
            ws.send(JSON.stringify(message));
        });
    }

    private handleRawMessage(text: string): void {
        let msg: any;
        try {
            msg = JSON.parse(text);
        } catch {
            return;
        }
        if (typeof msg.id === 'number') {
            const rpc = this.pendingRpc.get(msg.id);
            if (!rpc) return;
            this.pendingRpc.delete(msg.id);
            clearTimeout(rpc.timer);
            if (msg.error) {
                rpc.reject(new Error(msg.error.message || `CDP error ${msg.error.code}`));
            } else {
                rpc.resolve(msg.result);
            }
            return;
        }
        if (typeof msg.method === 'string') {
            void this.handleEvent(msg.method, msg.params || {}, msg.sessionId);
        }
    }

    private async resolveWsEndpoint(endpoint: string): Promise<string> {
        const parsed = assertLoopbackCdpUrl(endpoint);
        if (parsed.protocol === 'ws:') {
            return parsed.toString();
        }
        const versionUrl = new URL('/json/version', parsed.origin).toString();
        const res = await fetch(versionUrl);
        if (!res.ok) {
            throw new Error(`Failed to fetch CDP version metadata (${res.status}) from ${versionUrl}`);
        }
        const info = (await res.json()) as {
            Browser?: string;
            webSocketDebuggerUrl?: string;
        };
        if (!info.webSocketDebuggerUrl) {
            throw new Error(`Missing webSocketDebuggerUrl from ${versionUrl}`);
        }
        this.browserVersion = info.Browser || '';
        return assertLoopbackCdpUrl(info.webSocketDebuggerUrl).toString();
    }

    async attach(options: AttachOptions = {}): Promise<AttachResult> {
        if (this.ws) {
            await this.detach();
        }
        const endpoint = (options.cdpEndpoint || process.env.LAZYCOFFEE_CDP_ENDPOINT || '').trim();
        const wsUrl = await this.resolveWsEndpoint(endpoint);
        const ws = await connectWebSocket(wsUrl);
        this.ws = ws;
        this.urlAllowlist = options.urlAllowlist?.filter((u) => typeof u === 'string' && u.trim());
        const nonce = crypto.randomBytes(8).toString('hex');
        this.bindingName = `__lcPkBind_${nonce}`;
        this.resolverProp = `__lcPkRes_${nonce}`;
        this.hookSource = buildPasskeyPageHookSource(this.bindingName, this.resolverProp);

        ws.onMessage((text) => this.handleRawMessage(text));
        ws.onClose(() => this.handleDisconnect());
        ws.onError(() => {});

        try {
            if (!this.browserVersion) {
                const ver = await this.send<{ product?: string }>('Browser.getVersion');
                this.browserVersion = ver.product || 'Chromium';
            }
            await this.send('Target.setDiscoverTargets', { discover: true });
            await this.send('Target.setAutoAttach', {
                autoAttach: true,
                waitForDebuggerOnStart: false,
                flatten: true,
            });
            // Allow queued initial Target.attachedToTarget events to finish injecting.
            await new Promise((r) => setTimeout(r, 80));
            await Promise.allSettled(this.pendingInits.splice(0));
            const pages = Array.from(this.sessions.values()).map((s) => ({
                targetId: s.targetId,
                url: s.topUrl,
            }));
            return {
                status: 'ATTACHED',
                browserVersion: this.browserVersion,
                pages,
            };
        } catch (err) {
            await this.detach();
            throw err;
        }
    }

    private async initSession(session: SessionState): Promise<void> {
        if (!this.ws) return;
        try {
            await this.send('Page.enable', {}, session.sessionId);
            await this.send('Runtime.enable', {}, session.sessionId);
            await this.refreshFrameTree(session);
            await this.send('Runtime.addBinding', { name: this.bindingName }, session.sessionId);
            let needFallbackEval = false;
            try {
                const added = await this.send<{ identifier?: string }>(
                    'Page.addScriptToEvaluateOnNewDocument',
                    { source: this.hookSource, runImmediately: true },
                    session.sessionId,
                );
                session.scriptIdentifier = added?.identifier;
            } catch {
                const added = await this.send<{ identifier?: string }>(
                    'Page.addScriptToEvaluateOnNewDocument',
                    { source: this.hookSource },
                    session.sessionId,
                );
                session.scriptIdentifier = added?.identifier;
                needFallbackEval = true;
            }
            if (needFallbackEval && /^https?:/i.test(session.topUrl)) {
                await this.send(
                    'Runtime.evaluate',
                    { expression: this.hookSource },
                    session.sessionId,
                ).catch(() => {});
            }
        } catch {
            // Target may have closed mid-initialization
        }
    }

    private async refreshFrameTree(session: SessionState): Promise<void> {
        try {
            const res = await this.send<{
                frameTree?: { frame?: { id?: string; url?: string } };
            }>('Page.getFrameTree', {}, session.sessionId);
            const frame = res.frameTree?.frame;
            if (frame?.id) session.topFrameId = frame.id;
            if (typeof frame?.url === 'string') session.topUrl = frame.url;
        } catch {
            // ignore
        }
    }

    private async handleEvent(method: string, params: any, sessionId?: string): Promise<void> {
        if (method === 'Target.attachedToTarget') {
            const info = params.targetInfo;
            const attachedSessionId = params.sessionId as string | undefined;
            if (!attachedSessionId || info?.type !== 'page') return;
            const session: SessionState = {
                sessionId: attachedSessionId,
                targetId: String(info.targetId || ''),
                topFrameId: '',
                topUrl: String(info.url || ''),
                contextToFrame: new Map(),
            };
            this.sessions.set(attachedSessionId, session);
            const initPromise = this.initSession(session);
            session.initPromise = initPromise;
            this.pendingInits.push(initPromise);
            return;
        }

        if (method === 'Target.detachedFromTarget') {
            const detachedId = params.sessionId as string | undefined;
            if (!detachedId) return;
            this.sessions.delete(detachedId);
            this.ceremonyStore.dropBySession(detachedId);
            return;
        }

        if (!sessionId) return;
        const session = this.sessions.get(sessionId);
        if (!session) return;

        if (method === 'Page.frameNavigated') {
            const frame = params.frame;
            if (frame && !frame.parentId) {
                session.topFrameId = String(frame.id || session.topFrameId);
                session.topUrl = String(frame.url || session.topUrl);
            }
            return;
        }

        if (method === 'Runtime.executionContextCreated') {
            const ctx = params.context;
            const ctxId = ctx?.id;
            const frameId = ctx?.auxData?.frameId;
            if (typeof ctxId === 'number' && typeof frameId === 'string') {
                session.contextToFrame.set(ctxId, frameId);
            }
            return;
        }

        if (method === 'Runtime.executionContextDestroyed') {
            if (typeof params.executionContextId === 'number') {
                session.contextToFrame.delete(params.executionContextId);
            }
            return;
        }

        if (method === 'Runtime.executionContextsCleared') {
            session.contextToFrame.clear();
            return;
        }

        if (method === 'Runtime.bindingCalled' && params.name === this.bindingName) {
            await this.handleBindingCalled(session, params.executionContextId, params.payload);
        }
    }

    private async handleBindingCalled(
        session: SessionState,
        executionContextId: number,
        rawPayload: unknown,
    ): Promise<void> {
        let parsed: any;
        try {
            parsed = JSON.parse(String(rawPayload || ''));
        } catch {
            return;
        }
        if (!parsed || typeof parsed !== 'object') return;

        if (parsed.kind === 'aborted' && typeof parsed.id === 'number') {
            this.ceremonyStore.abortByHookId(session.sessionId, parsed.id);
            return;
        }

        if (parsed.kind === 'iframe_blocked') {
            this.ceremonyStore.recordIframeBlocked({
                sessionId: session.sessionId,
                ceremony: String(parsed.ceremony || ''),
                rpId: String(parsed.rpId || ''),
                timestampMs: Date.now(),
            });
            return;
        }

        if (parsed.kind !== 'ceremony' || typeof parsed.id !== 'number') return;

        // Always re-read top frame metadata from CDP; NEVER trust any JS-reported origin.
        await this.refreshFrameTree(session);
        const frameId = session.contextToFrame.get(executionContextId);
        if (!session.topFrameId || !frameId || frameId !== session.topFrameId) {
            await this.evalResolver(session.sessionId, executionContextId, {
                action: 'fail',
                id: parsed.id,
                name: 'NotAllowedError',
                message: 'Passkey ceremonies in iframes are not supported',
            });
            return;
        }

        if (!matchesAllowlist(session.topUrl, this.urlAllowlist)) {
            await this.evalResolver(session.sessionId, executionContextId, {
                action: 'fail',
                id: parsed.id,
                name: 'NotAllowedError',
                message: 'Origin is not permitted by urlAllowlist',
            });
            return;
        }

        const rpCheck = validatePasskeyOriginAndRpId(session.topUrl, parsed.rpId || null);
        if (!rpCheck.ok) {
            await this.evalResolver(session.sessionId, executionContextId, {
                action: 'fail',
                id: parsed.id,
                name: 'SecurityError',
                message: `Passkey origin/rpId validation failed: ${rpCheck.reason}`,
            });
            return;
        }

        const ceremony: CapturedCeremony = {
            ceremonyId: crypto.randomUUID(),
            hookId: parsed.id,
            sessionId: session.sessionId,
            targetId: session.targetId,
            executionContextId,
            ceremony: parsed.ceremony === 'create' ? 'create' : 'get',
            rpId: rpCheck.rpId,
            origin: rpCheck.origin,
            ...(parsed.rpName ? { rpName: String(parsed.rpName) } : {}),
            ...(parsed.user ? { user: parsed.user } : {}),
            challenge: String(parsed.challenge || ''),
            ...(Array.isArray(parsed.allowCredentialIds)
                ? { allowCredentialIds: parsed.allowCredentialIds.map(String) }
                : {}),
            ...(Array.isArray(parsed.excludeCredentialIds)
                ? { excludeCredentialIds: parsed.excludeCredentialIds.map(String) }
                : {}),
            userVerification:
                parsed.userVerification === 'required' || parsed.userVerification === 'discouraged'
                    ? parsed.userVerification
                    : 'preferred',
            ...(parsed.residentKey === 'required' ||
            parsed.residentKey === 'preferred' ||
            parsed.residentKey === 'discouraged'
                ? { residentKey: parsed.residentKey }
                : {}),
            ...(Array.isArray(parsed.algs) ? { algs: parsed.algs.map(Number) } : {}),
            createdAtMs: Date.now(),
        };
        this.ceremonyStore.enqueue(ceremony);
    }

    private async evalResolver(
        sessionId: string,
        executionContextId: number,
        message: Record<string, unknown>,
    ): Promise<void> {
        if (!this.ws || !this.resolverProp) return;
        const propJson = JSON.stringify(this.resolverProp);
        const msgJson = JSON.stringify(message);
        const expression = `(() => { const fn = window[${propJson}]; return typeof fn === 'function' ? fn(${msgJson}) : false; })()`;
        await this.send(
            'Runtime.evaluate',
            { expression, contextId: executionContextId },
            sessionId,
        ).catch(() => {});
    }

    async completeCeremony(
        ceremony: CapturedCeremony,
        resp: Record<string, unknown>,
    ): Promise<void> {
        await this.evalResolver(ceremony.sessionId, ceremony.executionContextId, {
            action: 'complete',
            id: ceremony.hookId,
            resp,
        });
    }

    async failCeremony(
        ceremony: CapturedCeremony,
        name: string,
        message: string,
    ): Promise<void> {
        await this.evalResolver(ceremony.sessionId, ceremony.executionContextId, {
            action: 'fail',
            id: ceremony.hookId,
            name,
            message,
        });
    }

    private handleDisconnect(): void {
        this.ws = null;
        for (const rpc of this.pendingRpc.values()) {
            clearTimeout(rpc.timer);
            rpc.reject(new Error('CDP connection closed'));
        }
        this.pendingRpc.clear();
        this.sessions.clear();
        this.ceremonyStore.drainAll();
    }

    async detach(): Promise<{ status: 'DETACHED'; cancelledCeremonies: number }> {
        const ws = this.ws;
        const pending = this.ceremonyStore.drainAll();
        if (ws) {
            for (const c of pending) {
                await this.failCeremony(c, 'NotAllowedError', 'LazyCoffee passkey bridge detached');
            }
            const uninstallExpr = `(() => { const fn = window[${JSON.stringify(this.resolverProp)}]; return typeof fn === 'function' ? fn({ action: 'uninstall' }) : false; })()`;
            for (const session of this.sessions.values()) {
                await this.send('Runtime.evaluate', { expression: uninstallExpr }, session.sessionId).catch(() => {});
                if (session.scriptIdentifier) {
                    await this.send(
                        'Page.removeScriptToEvaluateOnNewDocument',
                        { identifier: session.scriptIdentifier },
                        session.sessionId,
                    ).catch(() => {});
                }
                if (this.bindingName) {
                    await this.send(
                        'Runtime.removeBinding',
                        { name: this.bindingName },
                        session.sessionId,
                    ).catch(() => {});
                }
            }
        }
        this.ws = null;
        for (const rpc of this.pendingRpc.values()) {
            clearTimeout(rpc.timer);
            rpc.reject(new Error('CDP bridge detached'));
        }
        this.pendingRpc.clear();
        this.sessions.clear();
        if (ws) ws.close();
        return { status: 'DETACHED', cancelledCeremonies: pending.length };
    }
}
