import crypto from 'node:crypto';
import net from 'node:net';

export interface SimpleWebSocket {
    send(text: string): void;
    close(): void;
    onMessage(handler: (text: string) => void): void;
    onClose(handler: () => void): void;
    onError(handler: (err: Error) => void): void;
}

class NativeWebSocketAdapter implements SimpleWebSocket {
    private readonly ws: WebSocket;

    constructor(ws: WebSocket) {
        this.ws = ws;
    }

    send(text: string): void {
        if (this.ws.readyState === 1) {
            this.ws.send(text);
        }
    }

    close(): void {
        try {
            this.ws.close();
        } catch {
            // ignore close error
        }
    }

    onMessage(handler: (text: string) => void): void {
        this.ws.addEventListener('message', (event) => {
            const data = event.data;
            if (typeof data === 'string') {
                handler(data);
            } else if (data instanceof ArrayBuffer) {
                handler(Buffer.from(data).toString('utf8'));
            } else if (ArrayBuffer.isView(data)) {
                handler(Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString('utf8'));
            }
        });
    }

    onClose(handler: () => void): void {
        this.ws.addEventListener('close', () => handler());
    }

    onError(handler: (err: Error) => void): void {
        this.ws.addEventListener('error', (event) => {
            const maybeErr = (event as { error?: unknown }).error;
            handler(maybeErr instanceof Error ? maybeErr : new Error('WebSocket error'));
        });
    }
}

export function encodeClientFrame(opcode: number, payload: Buffer): Buffer {
    const mask = crypto.randomBytes(4);
    const len = payload.length;
    let header: Buffer;
    if (len < 126) {
        header = Buffer.alloc(2);
        header[0] = 0x80 | (opcode & 0x0f);
        header[1] = 0x80 | len;
    } else if (len <= 0xffff) {
        header = Buffer.alloc(4);
        header[0] = 0x80 | (opcode & 0x0f);
        header[1] = 0x80 | 126;
        header.writeUInt16BE(len, 2);
    } else {
        header = Buffer.alloc(10);
        header[0] = 0x80 | (opcode & 0x0f);
        header[1] = 0x80 | 127;
        header.writeBigUInt64BE(BigInt(len), 2);
    }
    const masked = Buffer.alloc(len);
    for (let i = 0; i < len; i += 1) {
        masked[i] = payload[i] ^ mask[i & 3];
    }
    return Buffer.concat([header, mask, masked]);
}

export interface DecodedFrame {
    fin: boolean;
    opcode: number;
    payload: Buffer;
    bytesConsumed: number;
}

export function tryDecodeServerFrame(buf: Buffer): DecodedFrame | null {
    if (buf.length < 2) return null;
    const b0 = buf[0];
    const b1 = buf[1];
    const fin = (b0 & 0x80) !== 0;
    const opcode = b0 & 0x0f;
    const isMasked = (b1 & 0x80) !== 0;
    let payloadLen = b1 & 0x7f;
    let offset = 2;

    if (payloadLen === 126) {
        if (buf.length < 4) return null;
        payloadLen = buf.readUInt16BE(2);
        offset = 4;
    } else if (payloadLen === 127) {
        if (buf.length < 10) return null;
        const bigLen = buf.readBigUInt64BE(2);
        if (bigLen > BigInt(64 * 1024 * 1024)) {
            throw new Error('WebSocket frame exceeds 64 MiB limit');
        }
        payloadLen = Number(bigLen);
        offset = 10;
    }

    const maskLen = isMasked ? 4 : 0;
    if (buf.length < offset + maskLen + payloadLen) return null;

    let payload: Buffer;
    if (isMasked) {
        const mask = buf.subarray(offset, offset + 4);
        offset += 4;
        payload = Buffer.alloc(payloadLen);
        for (let i = 0; i < payloadLen; i += 1) {
            payload[i] = buf[offset + i] ^ mask[i & 3];
        }
    } else {
        payload = Buffer.from(buf.subarray(offset, offset + payloadLen));
    }

    return {
        fin,
        opcode,
        payload,
        bytesConsumed: offset + payloadLen,
    };
}

class RawNodeWebSocket implements SimpleWebSocket {
    private readonly socket: net.Socket;
    private buffer: Buffer = Buffer.alloc(0);
    private fragChunks: Buffer[] = [];
    private fragOpcode = 0;
    private closed = false;
    private msgHandlers: Array<(text: string) => void> = [];
    private closeHandlers: Array<() => void> = [];
    private errHandlers: Array<(err: Error) => void> = [];

    constructor(socket: net.Socket, leftover: Buffer) {
        this.socket = socket;
        this.socket.on('data', (chunk: Buffer) => this.handleChunk(chunk));
        this.socket.on('close', () => this.emitClose());
        this.socket.on('error', (err) => this.emitError(err));
        if (leftover.length > 0) {
            this.handleChunk(leftover);
        }
    }

    private handleChunk(chunk: Buffer): void {
        if (this.closed) return;
        this.buffer = Buffer.concat([this.buffer, chunk]);
        try {
            while (this.buffer.length > 0) {
                const frame = tryDecodeServerFrame(this.buffer);
                if (!frame) break;
                this.buffer = this.buffer.subarray(frame.bytesConsumed);

                if (frame.opcode === 0x8) {
                    this.close();
                    break;
                }
                if (frame.opcode === 0x9) {
                    this.socket.write(encodeClientFrame(0x0a, frame.payload));
                    continue;
                }
                if (frame.opcode === 0x0a) continue;

                if (frame.opcode === 0x1 || frame.opcode === 0x2) {
                    if (frame.fin) {
                        const text = frame.payload.toString('utf8');
                        for (const h of this.msgHandlers) h(text);
                    } else {
                        this.fragOpcode = frame.opcode;
                        this.fragChunks = [frame.payload];
                    }
                } else if (frame.opcode === 0x0 && this.fragOpcode !== 0) {
                    this.fragChunks.push(frame.payload);
                    if (frame.fin) {
                        const text = Buffer.concat(this.fragChunks).toString('utf8');
                        this.fragChunks = [];
                        this.fragOpcode = 0;
                        for (const h of this.msgHandlers) h(text);
                    }
                }
            }
        } catch (err) {
            this.emitError(err instanceof Error ? err : new Error(String(err)));
            this.close();
        }
    }

    private emitClose(): void {
        if (this.closed) return;
        this.closed = true;
        for (const h of this.closeHandlers) h();
    }

    private emitError(err: Error): void {
        for (const h of this.errHandlers) h(err);
    }

    send(text: string): void {
        if (this.closed || this.socket.destroyed) return;
        this.socket.write(encodeClientFrame(0x1, Buffer.from(text, 'utf8')));
    }

    close(): void {
        if (this.closed) return;
        try {
            if (!this.socket.destroyed) {
                this.socket.write(encodeClientFrame(0x8, Buffer.alloc(0)));
                this.socket.end();
            }
        } catch {
            // ignore
        }
        this.emitClose();
    }

    onMessage(handler: (text: string) => void): void {
        this.msgHandlers.push(handler);
    }

    onClose(handler: () => void): void {
        this.closeHandlers.push(handler);
    }

    onError(handler: (err: Error) => void): void {
        this.errHandlers.push(handler);
    }
}

export function connectRawWebSocket(wsUrl: string): Promise<SimpleWebSocket> {
    const parsed = new URL(wsUrl);
    if (parsed.protocol !== 'ws:') {
        return Promise.reject(new Error(`Only ws:// loopback endpoints are supported by fallback client: ${wsUrl}`));
    }
    const host = parsed.hostname.replace(/^\[|\]$/g, '');
    const port = parsed.port ? Number(parsed.port) : 80;
    const reqPath = `${parsed.pathname || '/'}${parsed.search || ''}`;
    const key = crypto.randomBytes(16).toString('base64');
    const expectedAccept = crypto
        .createHash('sha1')
        .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
        .digest('base64');

    return new Promise((resolve, reject) => {
        const socket = net.createConnection({ host, port });
        let handshaked = false;
        let headerBuf: Buffer = Buffer.alloc(0);

        const cleanupReject = (err: Error) => {
            if (handshaked) return;
            handshaked = true;
            socket.destroy();
            reject(err);
        };

        socket.setTimeout(10_000, () => cleanupReject(new Error('CDP WebSocket handshake timed out')));
        socket.on('error', (err) => cleanupReject(err));
        socket.on('connect', () => {
            socket.write(
                `GET ${reqPath} HTTP/1.1\r\n` +
                `Host: ${parsed.host}\r\n` +
                'Upgrade: websocket\r\n' +
                'Connection: Upgrade\r\n' +
                `Sec-WebSocket-Key: ${key}\r\n` +
                'Sec-WebSocket-Version: 13\r\n\r\n',
            );
        });
        const onData = (chunk: Buffer) => {
            headerBuf = Buffer.concat([headerBuf, chunk]);
            const sep = headerBuf.indexOf('\r\n\r\n');
            if (sep === -1) return;
            socket.removeListener('data', onData);
            socket.setTimeout(0);
            const head = headerBuf.subarray(0, sep).toString('utf8');
            const leftover = headerBuf.subarray(sep + 4);
            if (!/^HTTP\/1\.[01] 101\b/i.test(head)) {
                cleanupReject(new Error(`CDP WebSocket upgrade failed: ${head.split('\r\n')[0]}`));
                return;
            }
            const acceptMatch = head.match(/^sec-websocket-accept:\s*(.+)$/im);
            if (!acceptMatch || acceptMatch[1].trim() !== expectedAccept) {
                cleanupReject(new Error('CDP WebSocket Sec-WebSocket-Accept mismatch'));
                return;
            }
            handshaked = true;
            resolve(new RawNodeWebSocket(socket, leftover));
        };
        socket.on('data', onData);
    });
}

export async function connectWebSocket(wsUrl: string): Promise<SimpleWebSocket> {
    if (typeof globalThis.WebSocket === 'function') {
        return new Promise<SimpleWebSocket>((resolve, reject) => {
            const ws = new globalThis.WebSocket(wsUrl);
            let settled = false;
            const timer = setTimeout(() => {
                if (settled) return;
                settled = true;
                try {
                    ws.close();
                } catch {
                    // ignore
                }
                reject(new Error('CDP WebSocket connection timed out'));
            }, 10_000);
            ws.addEventListener('open', () => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                resolve(new NativeWebSocketAdapter(ws));
            });
            ws.addEventListener('error', (event) => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                const maybeErr = (event as { error?: unknown }).error;
                reject(maybeErr instanceof Error ? maybeErr : new Error(`Failed to connect to CDP WebSocket: ${wsUrl}`));
            });
        });
    }
    return connectRawWebSocket(wsUrl);
}
