import { SERVER_NAME, SERVER_VERSION, startStdioServer } from './server';

const args = process.argv.slice(2);

if (args.includes('--version') || args.includes('-v')) {
    process.stdout.write(`${SERVER_NAME} ${SERVER_VERSION}\n`);
    process.exit(0);
}

if (args.includes('--help') || args.includes('-h')) {
    process.stdout.write(
        [
            `${SERVER_NAME} v${SERVER_VERSION}`,
            'LazyCoffee Human-in-the-Loop AI Credential Broker MCP Server (stdio)',
            '',
            'Usage:',
            '  npx -y lazycoffee-mcp@latest',
            '',
            'Environment variables:',
            '  LAZYCOFFEE_AGENT_TOKEN   Required agent token (lca_...) created in LazyCoffee App',
            '  LAZYCOFFEE_API_URL       Optional API base URL (default: https://www.lazycoffee.com)',
            '',
            'Docs:',
            '  https://www.lazycoffee.com/docs/guides/ai-auth',
            '',
        ].join('\n'),
    );
    process.exit(0);
}

startStdioServer();
