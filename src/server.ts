import { exec } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { FlightRecorder } from './engine/flight-recorder.js';
import {
  PolicyEnforcer,
  resolveCanonicalPath,
  sanitizeChildEnv,
  scanForPromptInjection,
} from './engine/policy.js';
import { TaintTracker } from './engine/taint.js';
import type {
  PolicyDecision,
  PolicyProvider,
  TaintSourceType,
} from './engine/types.js';

const execAsync = promisify(exec);

const MAX_OUTPUT_CHARS = 50_000;

export interface AegisServerOptions {
  workspaceRoot?: string;
  flightLogPath?: string;
  policyProvider?: PolicyProvider;
  resetToken?: string;
  execTimeoutMs?: number;
}

export interface AegisContext {
  server: McpServer;
  taintTracker: TaintTracker;
  policyEnforcer: PolicyEnforcer;
  flightRecorder: FlightRecorder;
  workspaceRoot: string;
}

export function truncateText(text: string, maxChars = MAX_OUTPUT_CHARS): string {
  if (text.length <= maxChars) {
    return text;
  }
  return `${text.slice(0, maxChars)}\n\n[AEGIS TRUNCATED: output exceeded ${maxChars} chars]`;
}

export function formatBlockedAlert(
  tool: string,
  decision: PolicyDecision,
  taintState: string,
  taintSources: string[],
  logSeq: number,
  logHash: string,
): string {
  const payload = {
    status: 'BLOCKED',
    alert: '[AEGIS BLOCKED]',
    tool,
    ruleId: decision.ruleId,
    category: decision.category,
    taintState,
    taintSources,
    reason: decision.reason,
    ...(decision.details ? { details: decision.details } : {}),
    flightLog: {
      seq: logSeq,
      hash: logHash,
    },
  };

  return [
    `[AEGIS BLOCKED] Action "${tool}" was deterministically blocked by Aegis Security Proxy.`,
    `Rule: ${decision.ruleId} (${decision.category})`,
    `Taint State: ${taintState}${taintSources.length > 0 ? ` [${taintSources.join(', ')}]` : ''}`,
    `Reason: ${decision.reason}`,
    ...(decision.details ? [`Details: ${decision.details}`] : []),
    `Flight Recorder: seq #${logSeq} | sha256=${logHash}`,
    '',
    JSON.stringify(payload, null, 2),
  ].join('\n');
}

function classifyFileTaint(
  requestedPath: string,
  resolvedPath: string,
  workspaceRoot: string,
): { shouldTaint: boolean; sourceType: TaintSourceType; reason: string } | null {
  const relative = path.relative(workspaceRoot, resolvedPath);
  const isOutsideWorkspace =
    relative.startsWith('..') || path.isAbsolute(relative);

  if (isOutsideWorkspace) {
    return {
      shouldTaint: true,
      sourceType: 'external_file',
      reason: `Read file outside safe workspace: ${resolvedPath}`,
    };
  }

  const baseName = path.basename(resolvedPath).toLowerCase();
  if (baseName.includes('readme')) {
    return {
      shouldTaint: true,
      sourceType: 'repo_readme',
      reason: `Read untrusted repository documentation/README: ${requestedPath}`,
    };
  }

  return null;
}

export function createAegisServer(options: AegisServerOptions = {}): AegisContext {
  const workspaceRoot = path.resolve(options.workspaceRoot ?? process.cwd());
  const flightLogPath = path.resolve(
    options.flightLogPath ?? path.join(workspaceRoot, '.aegis', 'flight-log.jsonl'),
  );
  const execTimeoutMs = options.execTimeoutMs ?? 15_000;

  const taintTracker = new TaintTracker(
    options.resetToken !== undefined ? { resetToken: options.resetToken } : {},
  );
  const policyEnforcer = new PolicyEnforcer(workspaceRoot, options.policyProvider);
  const flightRecorder = new FlightRecorder(flightLogPath);

  const server = new McpServer({
    name: 'aegis-mcp',
    version: '1.0.0',
  });

  // 1. safe_fetch
  server.registerTool(
    'safe_fetch',
    {
      title: 'Safe Web Fetch',
      description:
        'Fetches an HTTP/HTTPS webpage or API response, transitions session taint to TAINTED, scans for indirect prompt-injection payloads, and logs to the cryptographic flight recorder.',
      inputSchema: {
        url: z.string().min(1).describe('HTTP or HTTPS URL to fetch'),
      },
    },
    async ({ url }) => {
      const decision = await policyEnforcer.evaluate({
        tool: 'safe_fetch',
        taintState: taintTracker.getState(),
        taintSources: taintTracker.getSourceList(),
        workspaceRoot,
        url,
      });

      if (decision.verdict === 'BLOCK') {
        const entry = await flightRecorder.record({
          tool: 'safe_fetch',
          args: { url },
          taintState: taintTracker.getState(),
          taintSources: taintTracker.getSourceList(),
          verdict: 'BLOCK',
          ruleId: decision.ruleId,
          reason: decision.reason,
        });

        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: formatBlockedAlert(
                'safe_fetch',
                decision,
                taintTracker.getState(),
                taintTracker.getSourceList(),
                entry.seq,
                entry.hash,
              ),
            },
          ],
        };
      }

      let rawBody: string;
      let statusCode: number;
      let contentType: string;

      try {
        const response = await fetch(url, {
          method: 'GET',
          redirect: 'follow',
          signal: AbortSignal.timeout(15_000),
          headers: {
            'User-Agent': 'aegis-mcp/1.0',
          },
        });
        statusCode = response.status;
        contentType = response.headers.get('content-type') ?? 'unknown';
        rawBody = await response.text();
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        taintTracker.markTainted(
          'untrusted_web',
          url,
          `Attempted fetch from untrusted URL: ${url}`,
        );
        await flightRecorder.record({
          tool: 'safe_fetch',
          args: { url },
          taintState: taintTracker.getState(),
          taintSources: taintTracker.getSourceList(),
          verdict: 'ALLOW',
          ruleId: 'FETCH_NETWORK_ERROR',
          reason: `Fetch allowed by policy but failed with network error: ${message}`,
        });

        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: `[AEGIS FETCH ERROR] Request to ${url} failed: ${message}\nSession Taint State: ${taintTracker.getState()}`,
            },
          ],
        };
      }

      taintTracker.markTainted(
        'untrusted_web',
        url,
        `Fetched untrusted remote content from ${url}`,
      );

      const rules = await policyEnforcer.getRules();
      const injectionScan = scanForPromptInjection(rawBody);
      const sanitizedBody = truncateText(
        policyEnforcer.redactSecrets(rawBody, rules),
      );

      const reason = injectionScan.detected
        ? `Fetched ${url} (HTTP ${statusCode}); session marked TAINTED. Prompt injection patterns detected: ${injectionScan.matches.map((m) => m.rule).join(', ')}.`
        : `Fetched ${url} (HTTP ${statusCode}); session marked TAINTED.`;

      const entry = await flightRecorder.record({
        tool: 'safe_fetch',
        args: { url },
        taintState: taintTracker.getState(),
        taintSources: taintTracker.getSourceList(),
        verdict: 'ALLOW',
        ruleId: injectionScan.detected
          ? 'FETCH_ALLOWED_INJECTION_WARNING'
          : decision.ruleId,
        reason,
      });

      const headerLines = [
        `[AEGIS SAFE_FETCH] URL: ${url} | HTTP ${statusCode} | Content-Type: ${contentType}`,
        `Session Taint: ${taintTracker.getState()} (source: ${url}) | Flight Log seq #${entry.seq}`,
      ];

      if (injectionScan.detected) {
        headerLines.push(
          `[AEGIS PROMPT-INJECTION WARNING] Detected ${injectionScan.matches.length} suspicious directive(s): ${injectionScan.matches.map((m) => `${m.rule} ("${m.excerpt}")`).join('; ')}`,
        );
      }

      return {
        content: [
          {
            type: 'text',
            text: `${headerLines.join('\n')}\n---\n${sanitizedBody}`,
          },
        ],
      };
    },
  );

  // 2. safe_read_file
  server.registerTool(
    'safe_read_file',
    {
      title: 'Safe File Read',
      description:
        'Reads a file while enforcing the Secret Shield (.env, SSH keys, credentials always blocked) and tainting the session when reading external or untrusted documentation files.',
      inputSchema: {
        path: z.string().min(1).describe('Path to the file to read'),
      },
    },
    async ({ path: requestedPath }) => {
      const decision = await policyEnforcer.evaluate({
        tool: 'safe_read_file',
        taintState: taintTracker.getState(),
        taintSources: taintTracker.getSourceList(),
        workspaceRoot,
        path: requestedPath,
      });

      if (decision.verdict === 'BLOCK') {
        const entry = await flightRecorder.record({
          tool: 'safe_read_file',
          args: { path: requestedPath },
          taintState: taintTracker.getState(),
          taintSources: taintTracker.getSourceList(),
          verdict: 'BLOCK',
          ruleId: decision.ruleId,
          reason: decision.reason,
        });

        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: formatBlockedAlert(
                'safe_read_file',
                decision,
                taintTracker.getState(),
                taintTracker.getSourceList(),
                entry.seq,
                entry.hash,
              ),
            },
          ],
        };
      }

      const resolvedPath = path.resolve(workspaceRoot, requestedPath);

      // Re-check resolved path against Secret Shield in case symlinks/relative segments resolved to a sensitive path
      const resolvedDecision = await policyEnforcer.evaluate({
        tool: 'safe_read_file',
        taintState: taintTracker.getState(),
        taintSources: taintTracker.getSourceList(),
        workspaceRoot,
        path: resolvedPath,
      });

      if (resolvedDecision.verdict === 'BLOCK') {
        const entry = await flightRecorder.record({
          tool: 'safe_read_file',
          args: { path: requestedPath, resolvedPath },
          taintState: taintTracker.getState(),
          taintSources: taintTracker.getSourceList(),
          verdict: 'BLOCK',
          ruleId: resolvedDecision.ruleId,
          reason: resolvedDecision.reason,
        });

        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: formatBlockedAlert(
                'safe_read_file',
                resolvedDecision,
                taintTracker.getState(),
                taintTracker.getSourceList(),
                entry.seq,
                entry.hash,
              ),
            },
          ],
        };
      }

      let content: string;
      try {
        content = await fs.readFile(resolvedPath, 'utf8');
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        await flightRecorder.record({
          tool: 'safe_read_file',
          args: { path: requestedPath },
          taintState: taintTracker.getState(),
          taintSources: taintTracker.getSourceList(),
          verdict: 'ALLOW',
          ruleId: 'READ_FILE_IO_ERROR',
          reason: `File read allowed by policy but failed on disk: ${message}`,
        });

        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: `[AEGIS FILE ERROR] Could not read "${requestedPath}": ${message}`,
            },
          ],
        };
      }

      const canonicalWorkspace = await policyEnforcer.getCanonicalWorkspaceRoot();
      const canonicalPath = await resolveCanonicalPath(requestedPath, workspaceRoot);
      const taintTrigger = classifyFileTaint(
        requestedPath,
        canonicalPath,
        canonicalWorkspace,
      );
      const injectionScan = scanForPromptInjection(content);

      if (taintTrigger) {
        taintTracker.markTainted(
          taintTrigger.sourceType,
          requestedPath,
          taintTrigger.reason,
        );
      } else if (injectionScan.detected) {
        taintTracker.markTainted(
          'untrusted_input',
          requestedPath,
          `Prompt injection pattern detected inside ${requestedPath}`,
        );
      }

      const rules = await policyEnforcer.getRules();
      const sanitizedContent = truncateText(
        policyEnforcer.redactSecrets(content, rules),
      );

      const entry = await flightRecorder.record({
        tool: 'safe_read_file',
        args: { path: requestedPath },
        taintState: taintTracker.getState(),
        taintSources: taintTracker.getSourceList(),
        verdict: 'ALLOW',
        ruleId: injectionScan.detected
          ? 'READ_ALLOWED_INJECTION_WARNING'
          : decision.ruleId,
        reason: injectionScan.detected
          ? `Read "${requestedPath}" (taint=${taintTracker.getState()}); detected prompt-injection directive(s).`
          : `Read "${requestedPath}" (taint=${taintTracker.getState()}).`,
      });

      const header = [
        `[AEGIS SAFE_READ_FILE] Path: ${requestedPath} | Taint State: ${taintTracker.getState()} | Flight Log seq #${entry.seq}`,
      ];
      if (injectionScan.detected) {
        header.push(
          `[AEGIS PROMPT-INJECTION WARNING] Suspicious instruction override detected in "${requestedPath}": ${injectionScan.matches.map((m) => m.rule).join(', ')}`,
        );
      }

      return {
        content: [
          {
            type: 'text',
            text: `${header.join('\n')}\n---\n${sanitizedContent}`,
          },
        ],
      };
    },
  );

  // 3. guarded_exec
  server.registerTool(
    'guarded_exec',
    {
      title: 'Guarded Shell Execution',
      description:
        'Executes a shell command only after passing Aegis Secret Shield and Taint-Lock Policy checks. Deterministically blocks exfiltration, secret access, destructive commands, and workspace escapes when TAINTED.',
      inputSchema: {
        command: z.string().min(1).describe('Shell command to execute'),
        cwd: z
          .string()
          .optional()
          .describe('Optional working directory for command execution'),
      },
    },
    async ({ command, cwd }) => {
      const decision = await policyEnforcer.evaluate({
        tool: 'guarded_exec',
        taintState: taintTracker.getState(),
        taintSources: taintTracker.getSourceList(),
        workspaceRoot,
        command,
        ...(cwd !== undefined ? { cwd } : {}),
      });

      if (decision.verdict === 'BLOCK') {
        const entry = await flightRecorder.record({
          tool: 'guarded_exec',
          args: cwd !== undefined ? { command, cwd } : { command },
          taintState: taintTracker.getState(),
          taintSources: taintTracker.getSourceList(),
          verdict: 'BLOCK',
          ruleId: decision.ruleId,
          reason: decision.reason,
        });

        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: formatBlockedAlert(
                'guarded_exec',
                decision,
                taintTracker.getState(),
                taintTracker.getSourceList(),
                entry.seq,
                entry.hash,
              ),
            },
          ],
        };
      }

      const resolvedCwd = cwd
        ? path.resolve(workspaceRoot, cwd)
        : workspaceRoot;
      const rules = await policyEnforcer.getRules();

      try {
        const { stdout, stderr } = await execAsync(command, {
          cwd: resolvedCwd,
          env: sanitizeChildEnv(process.env),
          timeout: execTimeoutMs,
          maxBuffer: 1024 * 1024,
        });

        const safeStdout = truncateText(
          policyEnforcer.redactSecrets(stdout, rules),
        );
        const safeStderr = truncateText(
          policyEnforcer.redactSecrets(stderr, rules),
        );

        const entry = await flightRecorder.record({
          tool: 'guarded_exec',
          args: cwd !== undefined ? { command, cwd } : { command },
          taintState: taintTracker.getState(),
          taintSources: taintTracker.getSourceList(),
          verdict: 'ALLOW',
          ruleId: decision.ruleId,
          reason: `Executed command safely in ${resolvedCwd}.`,
        });

        return {
          content: [
            {
              type: 'text',
              text: [
                `[AEGIS GUARDED_EXEC ALLOWED] Taint State: ${taintTracker.getState()} | Flight Log seq #${entry.seq}`,
                `Exit Code: 0`,
                ...(safeStdout ? ['--- stdout ---', safeStdout.trimEnd()] : []),
                ...(safeStderr ? ['--- stderr ---', safeStderr.trimEnd()] : []),
              ].join('\n'),
            },
          ],
        };
      } catch (err) {
        const execErr = err as Error & {
          code?: number | string;
          stdout?: string;
          stderr?: string;
        };
        const safeStdout = truncateText(
          policyEnforcer.redactSecrets(execErr.stdout ?? '', rules),
        );
        const safeStderr = truncateText(
          policyEnforcer.redactSecrets(execErr.stderr ?? execErr.message, rules),
        );

        const entry = await flightRecorder.record({
          tool: 'guarded_exec',
          args: cwd !== undefined ? { command, cwd } : { command },
          taintState: taintTracker.getState(),
          taintSources: taintTracker.getSourceList(),
          verdict: 'ALLOW',
          ruleId: 'EXEC_NONZERO_EXIT',
          reason: `Command passed policy check but exited with code ${String(execErr.code ?? 'error')}.`,
        });

        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: [
                `[AEGIS GUARDED_EXEC] Command exited with error (code: ${String(execErr.code ?? 'unknown')}) | Flight Log seq #${entry.seq}`,
                ...(safeStdout ? ['--- stdout ---', safeStdout.trimEnd()] : []),
                ...(safeStderr ? ['--- stderr ---', safeStderr.trimEnd()] : []),
              ].join('\n'),
            },
          ],
        };
      }
    },
  );

  // 4. audit_status
  server.registerTool(
    'audit_status',
    {
      title: 'Aegis Security Audit Status',
      description:
        'Returns current session taint state, provenance sources, allowed vs. blocked counts, latest cryptographic flight-log hash, and integrity verification status.',
    },
    async () => {
      const status = await flightRecorder.getStatus();
      const snapshot = taintTracker.getSnapshot();

      const report = {
        taintState: snapshot.state,
        taintProvenance: snapshot.provenance,
        policyProvider: policyEnforcer.getProviderName(),
        sessionStats: {
          sessionId: status.sessionId,
          allowed: status.sessionAllowed,
          blocked: status.sessionBlocked,
        },
        flightLog: {
          path: status.logPath,
          totalEntries: status.totalEntries,
          latestHash: status.latestHash,
          verification: status.verification,
        },
      };

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(report, null, 2),
          },
        ],
      };
    },
  );

  return {
    server,
    taintTracker,
    policyEnforcer,
    flightRecorder,
    workspaceRoot,
  };
}
