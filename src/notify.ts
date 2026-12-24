import { execFile } from 'node:child_process';

/**
 * Best-effort local desktop notification so the user sees the 2-digit security matchCode
 * immediately even when the AI agent keeps running in the background.
 */
export function notifyDesktopMatchCode(params: {
    targetDomain: string;
    matchCode: string;
}): void {
    if (
        process.env.LAZYCOFFEE_DISABLE_NOTIFY === '1' ||
        process.env.NODE_ENV === 'test' ||
        process.platform !== 'darwin'
    ) {
        return;
    }

    const cleanCode = params.matchCode.replace(/[^\dA-Za-z-]/g, '').slice(0, 12);
    const cleanDomain = params.targetDomain.replace(/[\r\n\t]/g, ' ').trim().slice(0, 100);
    if (!cleanCode) return;

    const title = 'LazyCoffee AI 授权确认码';
    const body = `请在客户端点选安全确认码：${cleanCode}（目标：${cleanDomain || '未知站点'}）`;
    const script =
        'on run argv\n  display notification (item 1 of argv) with title (item 2 of argv) sound name "Glass"\nend run';

    try {
        const child = execFile('osascript', ['-e', script, body, title], { timeout: 3000 }, () => {});
        child.unref();
    } catch {
        // Non-fatal: notification is best-effort
    }
}
