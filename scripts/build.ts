import fs from 'node:fs';
import path from 'node:path';

const packageRoot = path.resolve(import.meta.dir, '..');
const distDir = path.join(packageRoot, 'dist');

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

const cliBuild = await Bun.build({
    entrypoints: [path.join(packageRoot, 'src/cli.ts')],
    outdir: distDir,
    naming: 'cli.js',
    target: 'node',
    format: 'esm',
    minify: false,
});

if (!cliBuild.success) {
    for (const log of cliBuild.logs) {
        console.error(log);
    }
    process.exit(1);
}

const indexBuild = await Bun.build({
    entrypoints: [path.join(packageRoot, 'src/server.ts')],
    outdir: distDir,
    naming: 'index.js',
    target: 'node',
    format: 'esm',
    minify: false,
});

if (!indexBuild.success) {
    for (const log of indexBuild.logs) {
        console.error(log);
    }
    process.exit(1);
}

function stripLeadingShebangs(code: string): string {
    return code.replace(/^(?:#![^\r\n]*\r?\n)+/, '');
}

function assertNodeCompatible(filePath: string, code: string): void {
    const forbidden: Array<{ label: string; pattern: RegExp }> = [
        { label: 'import.meta.main', pattern: /\bimport\.meta\.main\b/ },
        { label: 'Bun global API', pattern: /\bBun\./ },
        { label: 'JSON import attribute (with { type: "json" })', pattern: /\bwith\s*\{\s*type\s*:\s*["']json["']\s*\}/ },
    ];
    for (const check of forbidden) {
        if (check.pattern.test(code)) {
            throw new Error(`Forbidden runtime construct (${check.label}) found in ${filePath}`);
        }
    }
}

const cliPath = path.join(distDir, 'cli.js');
const cliCode = `#!/usr/bin/env node\n${stripLeadingShebangs(fs.readFileSync(cliPath, 'utf8'))}`;
assertNodeCompatible(cliPath, cliCode);
fs.writeFileSync(cliPath, cliCode, 'utf8');
fs.chmodSync(cliPath, 0o755);

const indexPath = path.join(distDir, 'index.js');
const indexCode = stripLeadingShebangs(fs.readFileSync(indexPath, 'utf8'));
assertNodeCompatible(indexPath, indexCode);
fs.writeFileSync(indexPath, indexCode, 'utf8');

console.log('✅ Built dist/cli.js and dist/index.js for Node.js >= 18');
