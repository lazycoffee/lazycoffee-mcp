import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const pkgRoot = path.resolve(__dirname, '..');
const cliPath = path.join(pkgRoot, 'dist', 'cli.js');
const indexPath = path.join(pkgRoot, 'dist', 'index.js');

const EXPECTED_TOOLS = [
    'lazycoffee_request_credential',
    'lazycoffee_get_totp_code',
    'lazycoffee_wait_for_credential',
    'lazycoffee_request_approval',
    'lazycoffee_request_otp',
    'lazycoffee_wait_for_request',
    'lazycoffee_save_credential',
    'lazycoffee_passkey_attach',
    'lazycoffee_passkey_sign',
    'lazycoffee_passkey_detach',
];

async function runSmokeTests() {
    const pkg = JSON.parse(fs.readFileSync(path.join(pkgRoot, 'package.json'), 'utf8'));
    assert.ok(fs.existsSync(cliPath), 'dist/cli.js must exist');
    assert.ok(fs.existsSync(indexPath), 'dist/index.js must exist');

    const cliFirstLine = fs.readFileSync(cliPath, 'utf8').split(/\r?\n/, 1)[0];
    assert.equal(cliFirstLine, '#!/usr/bin/env node', 'dist/cli.js must start with node shebang');

    // 1. --version check
    const versionOut = execFileSync(process.execPath, [cliPath, '--version'], {
        encoding: 'utf8',
    });
    assert.equal(versionOut.trim(), `lazycoffee-mcp ${pkg.version}`);

    // 2. --help check
    const helpOut = execFileSync(process.execPath, [cliPath, '--help'], {
        encoding: 'utf8',
    });
    assert.ok(helpOut.includes('npx -y lazycoffee-mcp@latest'));

    // 3. Stdio JSON-RPC round-trip (ensures exactly 1 response per request, no double-listener)
    const requests = [
        { jsonrpc: '2.0', id: 1, method: 'initialize' },
        { jsonrpc: '2.0', id: 2, method: 'tools/list' },
        { jsonrpc: '2.0', id: 3, method: 'ping' },
        { jsonrpc: '2.0', id: 4, method: 'resources/list' },
        { jsonrpc: '2.0', id: 5, method: 'prompts/list' },
    ];

    const stdioResult = await new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [cliPath], {
            stdio: ['pipe', 'pipe', 'pipe'],
        });
        let stdout = '';
        let stderr = '';
        const timer = setTimeout(() => {
            child.kill('SIGKILL');
            reject(new Error(`Node smoke stdio test timed out. stdout=${stdout} stderr=${stderr}`));
        }, 5000);

        child.stdout.setEncoding('utf8');
        child.stderr.setEncoding('utf8');
        child.stdout.on('data', (chunk) => {
            stdout += chunk;
        });
        child.stderr.on('data', (chunk) => {
            stderr += chunk;
        });
        child.on('error', (err) => {
            clearTimeout(timer);
            reject(err);
        });
        child.on('close', (code) => {
            clearTimeout(timer);
            resolve({ code, stdout, stderr });
        });

        child.stdin.write(`${requests.map((r) => JSON.stringify(r)).join('\n')}\n`);
        child.stdin.end();
    });

    assert.equal(stdioResult.code, 0, `Expected exit code 0, got ${stdioResult.code}. stderr=${stdioResult.stderr}`);
    assert.equal(stdioResult.stderr, '', `Expected empty stderr, got: ${stdioResult.stderr}`);

    const lines = stdioResult.stdout
        .trim()
        .split('\n')
        .filter(Boolean);
    assert.equal(lines.length, requests.length, `Expected ${requests.length} JSON-RPC lines, got ${lines.length}`);

    const responses = lines.map((line) => JSON.parse(line));
    const initResp = responses.find((r) => r.id === 1);
    assert.deepEqual(initResp?.result?.serverInfo, {
        name: 'lazycoffee-mcp',
        version: pkg.version,
    });
    assert.equal(typeof initResp?.result?.instructions, 'string');
    assert.ok(initResp.result.instructions.includes('lazycoffee_request_otp'));
    assert.ok(initResp.result.instructions.includes('lazycoffee_passkey_sign'));

    const toolsResp = responses.find((r) => r.id === 2);
    const toolNames = (toolsResp?.result?.tools || []).map((t) => t.name);
    for (const expected of EXPECTED_TOOLS) {
        assert.ok(toolNames.includes(expected), `Missing tool in tools/list: ${expected}`);
    }
    assert.equal(toolNames.length, EXPECTED_TOOLS.length, 'Unexpected extra/missing tools count');

    const pingResp = responses.find((r) => r.id === 3);
    assert.deepEqual(pingResp, { jsonrpc: '2.0', id: 3, result: {} });

    const resResp = responses.find((r) => r.id === 4);
    assert.deepEqual(resResp, { jsonrpc: '2.0', id: 4, result: { resources: [] } });

    const promptsResp = responses.find((r) => r.id === 5);
    assert.deepEqual(promptsResp, { jsonrpc: '2.0', id: 5, result: { prompts: [] } });

    // 4. Library import test in pure Node.js (must NOT start stdio listener or hang)
    const mod = await import(pathToFileURL(indexPath).href);
    const directPing = await mod.handleMcpRequest({ jsonrpc: '2.0', id: 99, method: 'ping' });
    assert.deepEqual(directPing, { jsonrpc: '2.0', id: 99, result: {} });

    console.log('✅ Pure Node.js smoke test passed (5/5 stdio RPCs + CLI flags + library import)');
}

runSmokeTests().catch((err) => {
    console.error('❌ Node smoke test failed:', err);
    process.exit(1);
});
