import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

export interface McpServerConfigEntry {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  [key: string]: unknown;
}

export interface McpConfigDocument {
  mcpServers?: Record<string, McpServerConfigEntry>;
  [key: string]: unknown;
}

export interface ProtectOptions {
  workspaceRoot: string;
  dryRun?: boolean;
  includeGlobal?: boolean;
  file?: string;
}

export interface ProtectFileReport {
  filePath: string;
  wrapped: string[];
  unwrapped: string[];
  skipped: string[];
  backupPath?: string;
}

export interface ProtectSummary {
  dryRun: boolean;
  files: ProtectFileReport[];
}

export function isAegisServerName(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower === 'aegis' ||
    lower === 'aegis-mcp' ||
    lower === 'aegis-firewall'
  );
}

export function isWrappedEntry(entry: McpServerConfigEntry): boolean {
  if (!entry.command || !Array.isArray(entry.args)) {
    return false;
  }
  const wrapIdx = entry.args.indexOf('wrap');
  const dashIdx = entry.args.indexOf('--');
  if (wrapIdx === -1 || dashIdx === -1 || dashIdx <= wrapIdx) {
    return false;
  }
  const cmdBase = path.basename(entry.command).toLowerCase();
  if (cmdBase.startsWith('aegis-mcp') || cmdBase.startsWith('aegis-firewall')) {
    return true;
  }
  return entry.args.some(
    (arg) =>
      arg === 'aegis-firewall' ||
      arg.endsWith('/aegis-firewall') ||
      arg.endsWith('\\aegis-firewall') ||
      arg === 'aegis-mcp' ||
      arg.endsWith('/aegis-mcp') ||
      arg.endsWith('\\aegis-mcp'),
  );
}

export function wrapServerEntry(
  entry: McpServerConfigEntry,
): McpServerConfigEntry {
  if (!entry.command) {
    return entry;
  }
  const originalArgs = Array.isArray(entry.args) ? entry.args : [];
  return {
    ...entry,
    command: 'npx',
    args: ['-y', 'aegis-firewall', 'wrap', '--', entry.command, ...originalArgs],
  };
}

export function unwrapServerEntry(
  entry: McpServerConfigEntry,
): McpServerConfigEntry | null {
  if (!isWrappedEntry(entry) || !Array.isArray(entry.args)) {
    return null;
  }
  const dashIdx = entry.args.indexOf('--');
  if (dashIdx === -1 || dashIdx + 1 >= entry.args.length) {
    return null;
  }

  const originalCommand = entry.args[dashIdx + 1]!;
  const originalArgs = entry.args.slice(dashIdx + 2);
  const rest: McpServerConfigEntry = { ...entry };
  rest.command = originalCommand;
  if (originalArgs.length > 0) {
    rest.args = originalArgs;
  } else {
    delete rest.args;
  }
  return rest;
}

async function fileExists(targetPath: string): Promise<boolean> {
  try {
    const stat = await fs.stat(targetPath);
    return stat.isFile();
  } catch {
    return false;
  }
}

export async function discoverConfigFiles(
  workspaceRoot: string,
  includeGlobal = false,
  explicitFile?: string,
): Promise<string[]> {
  if (explicitFile) {
    const resolved = path.resolve(workspaceRoot, explicitFile);
    return (await fileExists(resolved)) ? [resolved] : [];
  }

  const candidates = [
    path.join(workspaceRoot, '.cursor', 'mcp.json'),
    path.join(workspaceRoot, '.mcp.json'),
    path.join(workspaceRoot, '.vscode', 'mcp.json'),
  ];

  if (includeGlobal) {
    const home = os.homedir();
    candidates.push(
      path.join(home, '.cursor', 'mcp.json'),
      path.join(home, '.claude.json'),
    );
  }

  const found: string[] = [];
  for (const candidate of candidates) {
    if (await fileExists(candidate)) {
      found.push(candidate);
    }
  }
  return found;
}

export async function protectConfigs(
  options: ProtectOptions,
): Promise<ProtectSummary> {
  const dryRun = options.dryRun ?? false;
  const targets = await discoverConfigFiles(
    options.workspaceRoot,
    options.includeGlobal ?? false,
    options.file,
  );

  const files: ProtectFileReport[] = [];

  for (const filePath of targets) {
    const raw = await fs.readFile(filePath, 'utf8');
    const doc = JSON.parse(raw) as McpConfigDocument;
    const report: ProtectFileReport = {
      filePath,
      wrapped: [],
      unwrapped: [],
      skipped: [],
    };

    if (!doc.mcpServers || typeof doc.mcpServers !== 'object') {
      files.push(report);
      continue;
    }

    let changed = false;
    const updatedServers: Record<string, McpServerConfigEntry> = {};

    for (const [name, entry] of Object.entries(doc.mcpServers)) {
      if (!entry || typeof entry !== 'object') {
        updatedServers[name] = entry;
        report.skipped.push(name);
        continue;
      }

      if (isAegisServerName(name) || isWrappedEntry(entry) || !entry.command) {
        updatedServers[name] = entry;
        report.skipped.push(name);
        continue;
      }

      updatedServers[name] = wrapServerEntry(entry);
      report.wrapped.push(name);
      changed = true;
    }

    if (changed && !dryRun) {
      const backupPath = `${filePath}.aegis-backup.json`;
      if (!(await fileExists(backupPath))) {
        await fs.writeFile(backupPath, raw, 'utf8');
      }
      report.backupPath = backupPath;
      const nextDoc: McpConfigDocument = { ...doc, mcpServers: updatedServers };
      await fs.writeFile(filePath, `${JSON.stringify(nextDoc, null, 2)}\n`, 'utf8');
    }

    files.push(report);
  }

  return { dryRun, files };
}

export async function unprotectConfigs(
  options: ProtectOptions,
): Promise<ProtectSummary> {
  const dryRun = options.dryRun ?? false;
  const targets = await discoverConfigFiles(
    options.workspaceRoot,
    options.includeGlobal ?? false,
    options.file,
  );

  const files: ProtectFileReport[] = [];

  for (const filePath of targets) {
    const raw = await fs.readFile(filePath, 'utf8');
    const doc = JSON.parse(raw) as McpConfigDocument;
    const report: ProtectFileReport = {
      filePath,
      wrapped: [],
      unwrapped: [],
      skipped: [],
    };

    if (!doc.mcpServers || typeof doc.mcpServers !== 'object') {
      files.push(report);
      continue;
    }

    let changed = false;
    const updatedServers: Record<string, McpServerConfigEntry> = {};

    for (const [name, entry] of Object.entries(doc.mcpServers)) {
      const unwrapped = entry && typeof entry === 'object' ? unwrapServerEntry(entry) : null;
      if (!unwrapped) {
        updatedServers[name] = entry;
        report.skipped.push(name);
        continue;
      }

      updatedServers[name] = unwrapped;
      report.unwrapped.push(name);
      changed = true;
    }

    if (changed && !dryRun) {
      const nextDoc: McpConfigDocument = { ...doc, mcpServers: updatedServers };
      await fs.writeFile(filePath, `${JSON.stringify(nextDoc, null, 2)}\n`, 'utf8');
    }

    files.push(report);
  }

  return { dryRun, files };
}
