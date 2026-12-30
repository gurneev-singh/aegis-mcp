#!/usr/bin/env node
import path from 'node:path';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { verifyFlightLog } from './engine/flight-recorder.js';
import { createAegisServer } from './server.js';

function printHelp(): void {
  const helpText = [
    'aegis-mcp — Zero-config MCP security proxy & containment server',
    '',
    'Usage:',
    '  aegis-mcp                         Start the MCP stdio proxy server',
    '  aegis-mcp verify [log-path]       Verify cryptographic hash chain of flight log',
    '                                    (default: .aegis/flight-log.jsonl)',
    '  aegis-mcp --help | -h             Show this help message',
    '  aegis-mcp --version | -v          Show version',
    '',
    'Environment Variables:',
    '  AEGIS_WORKSPACE                   Override safe workspace root (default: cwd)',
    '  AEGIS_FLIGHT_LOG                  Override flight log file path',
    '  AEGIS_RESET_TOKEN                 Human-approval token for session taint reset',
  ].join('\n');
  process.stdout.write(`${helpText}\n`);
}

async function runVerifyCli(targetPath?: string): Promise<number> {
  const logPath = path.resolve(
    targetPath ?? path.join(process.cwd(), '.aegis', 'flight-log.jsonl'),
  );
  const result = await verifyFlightLog(logPath);

  if (result.valid) {
    process.stdout.write(
      [
        `[AEGIS VERIFY] VALID hash chain`,
        `  File:          ${result.filePath}`,
        `  Entries:       ${result.totalEntries}`,
        `  Latest Hash:   ${result.latestHash}`,
      ].join('\n') + '\n',
    );
    return 0;
  }

  process.stderr.write(
    [
      `[AEGIS VERIFY] TAMPER DETECTED`,
      `  File:          ${result.filePath}`,
      `  Entries:       ${result.totalEntries}`,
      ...(result.brokenAtLine !== undefined
        ? [`  Broken Line:   ${result.brokenAtLine}`]
        : []),
      ...(result.expectedHash
        ? [`  Expected Hash: ${result.expectedHash}`]
        : []),
      ...(result.actualHash ? [`  Actual Hash:   ${result.actualHash}`] : []),
      ...(result.error ? [`  Reason:        ${result.error}`] : []),
    ].join('\n') + '\n',
  );
  return 1;
}

async function runMcpServer(): Promise<void> {
  const workspaceRoot = process.env['AEGIS_WORKSPACE'] || process.cwd();
  const flightLogPath = process.env['AEGIS_FLIGHT_LOG'];

  const { server } = createAegisServer({
    workspaceRoot,
    ...(flightLogPath ? { flightLogPath } : {}),
  });

  const transport = new StdioServerTransport();
  let shuttingDown = false;

  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    process.stderr.write(`[aegis-mcp] Shutting down (${signal})...\n`);
    try {
      await server.close();
    } catch {
      // Ignore close errors during shutdown
    }
    process.exit(0);
  };

  process.on('SIGINT', () => {
    void shutdown('SIGINT');
  });
  process.on('SIGTERM', () => {
    void shutdown('SIGTERM');
  });
  process.stdin.on('close', () => {
    void shutdown('stdin-close');
  });

  await server.connect(transport);
  process.stderr.write(
    `[aegis-mcp] Security proxy active on stdio (workspace: ${path.resolve(workspaceRoot)})\n`,
  );
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
    printHelp();
    return;
  }

  if (cmd === '--version' || cmd === '-v') {
    process.stdout.write('1.0.0\n');
    return;
  }

  if (cmd === 'verify') {
    const code = await runVerifyCli(args[1]);
    process.exitCode = code;
    return;
  }

  await runMcpServer();
}

main().catch((err) => {
  process.stderr.write(
    `[aegis-mcp] Fatal error: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`,
  );
  process.exit(1);
});
