#!/usr/bin/env node
import path from 'node:path';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { verifyFlightLog } from './engine/flight-recorder.js';
import { protectConfigs, unprotectConfigs } from './protect.js';
import { runWrapProxy } from './proxy.js';
import { createAegisServer } from './server.js';
import {
  loadFlightLogForVisual,
  renderTerminalDashboard,
  writeHtmlDashboard,
} from './visual.js';

const VERSION = '2.0.1';

function printHelp(): void {
  const helpText = [
    'aegis-mcp — Zero-config MCP security proxy & universal containment firewall',
    '',
    'Usage:',
    '  aegis-mcp                               Start standalone 4-tool MCP stdio proxy server',
    '  aegis-mcp wrap -- <cmd> [args...]       Wrap ANY downstream MCP stdio server with Aegis firewall',
    '  aegis-mcp protect [options]             Auto-wrap MCP servers in .cursor/mcp.json, .mcp.json, .vscode/mcp.json',
    '  aegis-mcp unprotect [options]           Unwrap Aegis proxy from MCP config files',
    '  aegis-mcp verify [log-path]             Verify cryptographic hash chain of flight log',
    '                                          (default: .aegis/flight-log.jsonl)',
    '  aegis-mcp inspect [--html] [log-path]   Visual timeline & hash-chain dashboard (--html writes HTML report)',
    '  aegis-mcp --help | -h                   Show this help message',
    '  aegis-mcp --version | -v                Show version',
    '',
    'Protect/Unprotect Options:',
    '  --dry-run                               Preview config changes without writing files',
    '  --global                                Include ~/.cursor/mcp.json and ~/.claude.json',
    '  --file <path>                           Target a specific MCP JSON config file',
    '',
    'Environment Variables:',
    '  AEGIS_WORKSPACE                         Override safe workspace root (default: cwd)',
    '  AEGIS_FLIGHT_LOG                        Override flight log file path',
    '  AEGIS_RESET_TOKEN                       Human-approval token for session taint reset',
  ].join('\n');
  process.stdout.write(`${helpText}\n`);
}

async function runInspectCli(args: string[]): Promise<number> {
  let htmlMode = false;
  let outPath: string | undefined;
  let targetLog: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--html') {
      htmlMode = true;
    } else if (arg === '--out' && args[i + 1]) {
      outPath = args[i + 1];
      htmlMode = true;
      i++;
    } else if (!arg.startsWith('-')) {
      targetLog = arg;
    }
  }

  const logPath = path.resolve(
    targetLog ?? path.join(process.cwd(), '.aegis', 'flight-log.jsonl'),
  );

  if (htmlMode) {
    const { htmlPath, parsed } = await writeHtmlDashboard(logPath, outPath);
    process.stdout.write(renderTerminalDashboard(parsed));
    process.stdout.write(`[AEGIS INSPECT] Interactive HTML report written to: ${htmlPath}\n`);
    return parsed.verification.valid ? 0 : 1;
  }

  const parsed = await loadFlightLogForVisual(logPath);
  process.stdout.write(renderTerminalDashboard(parsed));
  return parsed.verification.valid ? 0 : 1;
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

function parseProtectFlags(args: string[]): {
  dryRun: boolean;
  includeGlobal: boolean;
  file?: string;
} {
  let dryRun = false;
  let includeGlobal = false;
  let file: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--dry-run') {
      dryRun = true;
    } else if (arg === '--global') {
      includeGlobal = true;
    } else if (arg === '--file' && args[i + 1]) {
      file = args[i + 1];
      i++;
    }
  }

  return {
    dryRun,
    includeGlobal,
    ...(file !== undefined ? { file } : {}),
  };
}

async function runProtectCli(mode: 'protect' | 'unprotect', args: string[]): Promise<number> {
  const workspaceRoot = process.env['AEGIS_WORKSPACE'] || process.cwd();
  const flags = parseProtectFlags(args);
  const summary =
    mode === 'protect'
      ? await protectConfigs({ workspaceRoot, ...flags })
      : await unprotectConfigs({ workspaceRoot, ...flags });

  if (summary.files.length === 0) {
    process.stdout.write(
      `[aegis-mcp] No MCP config files found (checked .cursor/mcp.json, .mcp.json, .vscode/mcp.json).\n`,
    );
    return 0;
  }

  const label = summary.dryRun ? `${mode.toUpperCase()} (DRY RUN)` : mode.toUpperCase();
  for (const f of summary.files) {
    process.stdout.write(`[AEGIS ${label}] ${f.filePath}\n`);
    if (f.wrapped.length > 0) {
      process.stdout.write(`  Wrapped:   ${f.wrapped.join(', ')}\n`);
    }
    if (f.unwrapped.length > 0) {
      process.stdout.write(`  Unwrapped: ${f.unwrapped.join(', ')}\n`);
    }
    if (f.skipped.length > 0) {
      process.stdout.write(`  Skipped:   ${f.skipped.join(', ')}\n`);
    }
    if (f.backupPath) {
      process.stdout.write(`  Backup:    ${f.backupPath}\n`);
    }
  }

  return 0;
}

async function runWrapCli(args: string[]): Promise<void> {
  const dashIdx = args.indexOf('--');
  const cmdTokens = dashIdx !== -1 ? args.slice(dashIdx + 1) : args;

  const downstreamCommand = cmdTokens[0];
  if (!downstreamCommand) {
    process.stderr.write(
      'Usage: aegis-mcp wrap -- <downstream-command> [args...]\n',
    );
    process.exit(1);
  }

  const downstreamArgs = cmdTokens.slice(1);
  const workspaceRoot = process.env['AEGIS_WORKSPACE'] || process.cwd();
  const flightLogPath = process.env['AEGIS_FLIGHT_LOG'];

  await runWrapProxy({
    downstreamCommand,
    downstreamArgs,
    workspaceRoot,
    ...(flightLogPath ? { flightLogPath } : {}),
  });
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
    process.stdout.write(`${VERSION}\n`);
    return;
  }

  if (cmd === 'verify') {
    const code = await runVerifyCli(args[1]);
    process.exitCode = code;
    return;
  }

  if (cmd === 'inspect') {
    const code = await runInspectCli(args.slice(1));
    process.exitCode = code;
    return;
  }

  if (cmd === 'protect') {
    const code = await runProtectCli('protect', args.slice(1));
    process.exitCode = code;
    return;
  }

  if (cmd === 'unprotect') {
    const code = await runProtectCli('unprotect', args.slice(1));
    process.exitCode = code;
    return;
  }

  if (cmd === 'wrap') {
    await runWrapCli(args.slice(1));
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
