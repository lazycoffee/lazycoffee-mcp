export interface CapturedCeremony {
    ceremonyId: string;
    hookId: number;
    sessionId: string;
    targetId: string;
    executionContextId: number;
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
    createdAtMs: number;
}

export interface IframeBlockedEvent {
    sessionId: string;
    ceremony: string;
    rpId: string;
    timestampMs: number;
}

const CEREMONY_TTL_MS = 5 * 60 * 1000;

export class CeremonyStore {
    private queue: CapturedCeremony[] = [];
    private readonly boundByRequestId = new Map<string, CapturedCeremony>();
    private readonly waiters = new Set<{
        targetId?: string;
        resolve: (c: CapturedCeremony | null) => void;
        timer: ReturnType<typeof setTimeout>;
    }>();
    private lastIframeBlocked: IframeBlockedEvent | null = null;

    private prune(now = Date.now()): void {
        this.queue = this.queue.filter((c) => now - c.createdAtMs <= CEREMONY_TTL_MS);
        for (const [reqId, c] of this.boundByRequestId.entries()) {
            if (now - c.createdAtMs > 15 * 60 * 1000) {
                this.boundByRequestId.delete(reqId);
            }
        }
    }

    enqueue(ceremony: CapturedCeremony): void {
        this.prune();
        for (const waiter of this.waiters) {
            if (!waiter.targetId || waiter.targetId === ceremony.targetId) {
                clearTimeout(waiter.timer);
                this.waiters.delete(waiter);
                waiter.resolve(ceremony);
                return;
            }
        }
        this.queue.push(ceremony);
    }

    abortByHookId(sessionId: string, hookId: number): void {
        this.queue = this.queue.filter(
            (c) => !(c.sessionId === sessionId && c.hookId === hookId),
        );
        for (const [reqId, c] of this.boundByRequestId.entries()) {
            if (c.sessionId === sessionId && c.hookId === hookId) {
                this.boundByRequestId.delete(reqId);
            }
        }
    }

    dropBySession(sessionId: string): CapturedCeremony[] {
        const dropped = this.queue.filter((c) => c.sessionId === sessionId);
        this.queue = this.queue.filter((c) => c.sessionId !== sessionId);
        for (const [reqId, c] of this.boundByRequestId.entries()) {
            if (c.sessionId === sessionId) {
                this.boundByRequestId.delete(reqId);
            }
        }
        return dropped;
    }

    popNext(targetId?: string): CapturedCeremony | null {
        this.prune();
        const idx = targetId
            ? this.queue.findIndex((c) => c.targetId === targetId)
            : 0;
        if (idx < 0 || idx >= this.queue.length) return null;
        return this.queue.splice(idx, 1)[0];
    }

    waitForNext(targetId: string | undefined, timeoutMs: number): Promise<CapturedCeremony | null> {
        const immediate = this.popNext(targetId);
        if (immediate) return Promise.resolve(immediate);
        const safeTimeoutMs = Math.max(50, timeoutMs);
        return new Promise((resolve) => {
            const waiter = {
                targetId,
                resolve,
                timer: setTimeout(() => {
                    this.waiters.delete(waiter);
                    resolve(null);
                }, safeTimeoutMs),
            };
            this.waiters.add(waiter);
        });
    }

    bindToRequest(requestId: string, ceremony: CapturedCeremony): void {
        this.boundByRequestId.set(requestId, ceremony);
    }

    getByRequestId(requestId: string): CapturedCeremony | undefined {
        this.prune();
        return this.boundByRequestId.get(requestId);
    }

    removeByRequestId(requestId: string): CapturedCeremony | undefined {
        const item = this.boundByRequestId.get(requestId);
        this.boundByRequestId.delete(requestId);
        return item;
    }

    drainAll(): CapturedCeremony[] {
        for (const waiter of this.waiters) {
            clearTimeout(waiter.timer);
            waiter.resolve(null);
        }
        this.waiters.clear();
        const all = [...this.queue, ...this.boundByRequestId.values()];
        this.queue = [];
        this.boundByRequestId.clear();
        return all;
    }

    recordIframeBlocked(ev: IframeBlockedEvent): void {
        this.lastIframeBlocked = ev;
    }

    getLastIframeBlocked(): IframeBlockedEvent | null {
        return this.lastIframeBlocked;
    }
}
