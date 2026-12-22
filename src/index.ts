#!/usr/bin/env bun
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { startStdioServer } from './server';

export * from './server';
export * from './client';
export * from './crypto';
export * from './types';

function isExecutedDirectly(): boolean {
    const entry = process.argv[1];
    if (!entry) return false;
    try {
        return fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(entry);
    } catch {
        return false;
    }
}

if (isExecutedDirectly()) {
    startStdioServer();
}
