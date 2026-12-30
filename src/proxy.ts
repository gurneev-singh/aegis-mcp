import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { FlightRecorder } from './engine/flight-recorder.js';
import {
  PolicyEnforcer,
  isPathInsideWorkspace,
  resolveCanonicalPath,
  scanForPromptInjection,
} from './engine/policy.js';
import { TaintTracker } from './engine/taint.js';
import type { PolicyProvider, PolicyRuleConfig } from './engine/types.js';
import { formatBlockedAlert } from './server.js';

export interface WrapProxyOptions {
  downstreamCommand: string;
  downstreamArgs: string[];
  downstreamCwd?: string;
  downstreamEnv?: Record<string, string>;
  workspaceRoot?: string;
  flightLogPath?: string;
  policyProvider?: PolicyProvider;
  resetToken?: string;
}

const AEGIS_AUDIT_TOOL = {
  name: 'aegis_audit_status',
  description:
    'Returns current Aegis proxy session taint state, provenance, allowed vs. blocked counts, latest cryptographic flight-log hash, and integrity status.',
  inputSchema: {
    type: 'object' as const,
    properties: {},
  },
};

function buildDefaultEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined) {
      env[k] = v;
    }
  }
  return env;
}

async function detectProxyReadTaint(
  toolName: string,
  args: Record<string, unknown>,
  workspaceRoot: string,
  policyEnforcer: PolicyEnforcer,
  rules: PolicyRuleConfig,
): Promise<{ shouldTaint: boolean; reason: string }> {
  if (policyEnforcer.shouldTaintOnProxyTool(toolName, rules)) {
    return {
      shouldTaint: true,
      reason: `Proxied tool "${toolName}" matched untrusted content source rule`,
    };
  }

  const canonicalRoot = await policyEnforcer.getCanonicalWorkspaceRoot();
  for (const [key, val] of Object.entries(args)) {
    if (typeof val !== 'string') continue;
    if (/readme/i.test(val)) {
      return {
        shouldTaint: true,
        reason: `Proxied tool "${toolName}" accessed README-like target "${val}"`,
      };
    }
    if (/(?:path|file|uri)/i.test(key) && !val.startsWith('http')) {
      const canonical = await resolveCanonicalPath(val, workspaceRoot);
      if (
        !isPathInsideWorkspace(val, workspaceRoot) ||
        !isPathInsideWorkspace(canonical, canonicalRoot)
      ) {
        return {
          shouldTaint: true,
          reason: `Proxied tool "${toolName}" accessed external path "${val}"`,
        };
      }
    }
  }

  return { shouldTaint: false, reason: '' };
}

export async function runWrapProxy(options: WrapProxyOptions): Promise<void> {
  const workspaceRoot = path.resolve(options.workspaceRoot ?? process.cwd());
  const flightLogPath = path.resolve(
    options.flightLogPath ?? path.join(workspaceRoot, '.aegis', 'flight-log.jsonl'),
  );

  const taintTracker = new TaintTracker(
    options.resetToken !== undefined ? { resetToken: options.resetToken } : {},
  );
  const policyEnforcer = new PolicyEnforcer(workspaceRoot, options.policyProvider);
  const flightRecorder = new FlightRecorder(flightLogPath);

  const downstreamTransport = new StdioClientTransport({
    command: options.downstreamCommand,
    args: options.downstreamArgs,
    cwd: options.downstreamCwd ?? workspaceRoot,
    env: options.downstreamEnv ?? buildDefaultEnv(),
    stderr: 'inherit',
  });

  const downstreamClient = new Client(
    { name: 'aegis-mcp-proxy-client', version: '2.0.1' },
    { capabilities: {} },
  );

  await downstreamClient.connect(downstreamTransport);

  const downstreamCaps = downstreamClient.getServerCapabilities();

  const upstreamServer = new Server(
    { name: 'aegis-mcp-proxy', version: '2.0.1' },
    {
      capabilities: {
        tools: {},
        ...(downstreamCaps?.resources ? { resources: {} } : {}),
        ...(downstreamCaps?.prompts ? { prompts: {} } : {}),
      },
    },
  );

  upstreamServer.setRequestHandler(ListToolsRequestSchema, async (request) => {
    const downstreamTools = await downstreamClient.listTools(request.params);
    const hasAudit = downstreamTools.tools.some(
      (tool) => tool.name === AEGIS_AUDIT_TOOL.name,
    );
    return {
      ...downstreamTools,
      tools: hasAudit
        ? downstreamTools.tools
        : [...downstreamTools.tools, AEGIS_AUDIT_TOOL],
    };
  });

  upstreamServer.setRequestHandler(CallToolRequestSchema, async (request) => {
    const toolName = request.params.name;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;

    if (toolName === AEGIS_AUDIT_TOOL.name) {
      const status = await flightRecorder.getStatus();
      const snapshot = taintTracker.getSnapshot();
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                mode: 'proxy-wrap',
                downstream: `${options.downstreamCommand} ${options.downstreamArgs.join(' ')}`.trim(),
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
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    const decision = await policyEnforcer.evaluate({
      tool: 'proxy_tool',
      taintState: taintTracker.getState(),
      taintSources: taintTracker.getSourceList(),
      workspaceRoot,
      proxyToolName: toolName,
      proxyArgs: args,
    });

    if (decision.verdict === 'BLOCK') {
      const entry = await flightRecorder.record({
        tool: `proxy:${toolName}`,
        args,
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
              toolName,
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

    const result = await downstreamClient.callTool({
      name: toolName,
      arguments: args,
    });

    const rules = await policyEnforcer.getRules();
    const rawContent = Array.isArray(result.content) ? result.content : [];

    let injectionDetected = false;
    const injectionRules = new Set<string>();

    const sanitizedContent = rawContent.map((item) => {
      if (item && item.type === 'text' && typeof item.text === 'string') {
        const scan = scanForPromptInjection(item.text);
        if (scan.detected) {
          injectionDetected = true;
          for (const m of scan.matches) {
            injectionRules.add(m.rule);
          }
        }
        return {
          ...item,
          text: policyEnforcer.redactSecrets(item.text, rules),
        };
      }
      return item;
    });

    const taintCheck = await detectProxyReadTaint(
      toolName,
      args,
      workspaceRoot,
      policyEnforcer,
      rules,
    );

    if (taintCheck.shouldTaint) {
      taintTracker.markTainted(
        'proxy_tool_output',
        toolName,
        taintCheck.reason,
      );
    } else if (injectionDetected) {
      taintTracker.markTainted(
        'untrusted_input',
        toolName,
        `Prompt injection detected in output of proxied tool "${toolName}"`,
      );
    }

    await flightRecorder.record({
      tool: `proxy:${toolName}`,
      args,
      taintState: taintTracker.getState(),
      taintSources: taintTracker.getSourceList(),
      verdict: 'ALLOW',
      ruleId: injectionDetected
        ? 'PROXY_ALLOWED_INJECTION_WARNING'
        : decision.ruleId,
      reason: injectionDetected
        ? `Proxied "${toolName}" (taint=${taintTracker.getState()}); detected prompt-injection rules: ${[...injectionRules].join(', ')}.`
        : `Proxied "${toolName}" (taint=${taintTracker.getState()}).`,
    });

    if (injectionDetected) {
      return {
        ...result,
        content: [
          {
            type: 'text',
            text: `[AEGIS PROMPT-INJECTION WARNING] Proxied tool "${toolName}" returned suspicious override directives (${[...injectionRules].join(', ')}). Session is now TAINTED.`,
          },
          ...sanitizedContent,
        ],
      };
    }

    return {
      ...result,
      content: sanitizedContent,
    };
  });

  if (downstreamCaps?.resources) {
    upstreamServer.setRequestHandler(ListResourcesRequestSchema, async (request) => {
      return await downstreamClient.listResources(request.params);
    });

    upstreamServer.setRequestHandler(ReadResourceRequestSchema, async (request) => {
      const uri = request.params.uri;
      const decision = await policyEnforcer.evaluate({
        tool: 'proxy_tool',
        taintState: taintTracker.getState(),
        taintSources: taintTracker.getSourceList(),
        workspaceRoot,
        proxyToolName: 'resources/read',
        proxyArgs: { uri },
        path: uri.startsWith('file://') ? uri.replace(/^file:\/\//, '') : uri,
      });

      if (decision.verdict === 'BLOCK') {
        await flightRecorder.record({
          tool: 'proxy:resources/read',
          args: { uri },
          taintState: taintTracker.getState(),
          taintSources: taintTracker.getSourceList(),
          verdict: 'BLOCK',
          ruleId: decision.ruleId,
          reason: decision.reason,
        });
        throw new Error(`[AEGIS BLOCKED] ${decision.reason}`);
      }

      const res = await downstreamClient.readResource(request.params);
      const rules = await policyEnforcer.getRules();

      const sanitizedContents = res.contents.map((entry) => {
        if ('text' in entry && typeof entry.text === 'string') {
          const scan = scanForPromptInjection(entry.text);
          if (scan.detected || /readme/i.test(uri)) {
            taintTracker.markTainted(
              scan.detected ? 'untrusted_input' : 'repo_readme',
              uri,
              `Read resource "${uri}"`,
            );
          }
          return {
            ...entry,
            text: policyEnforcer.redactSecrets(entry.text, rules),
          };
        }
        return entry;
      });

      await flightRecorder.record({
        tool: 'proxy:resources/read',
        args: { uri },
        taintState: taintTracker.getState(),
        taintSources: taintTracker.getSourceList(),
        verdict: 'ALLOW',
        ruleId: decision.ruleId,
        reason: `Read proxied resource "${uri}" (taint=${taintTracker.getState()}).`,
      });

      return { ...res, contents: sanitizedContents };
    });
  }

  if (downstreamCaps?.prompts) {
    upstreamServer.setRequestHandler(ListPromptsRequestSchema, async (request) => {
      return await downstreamClient.listPrompts(request.params);
    });
    upstreamServer.setRequestHandler(GetPromptRequestSchema, async (request) => {
      return await downstreamClient.getPrompt(request.params);
    });
  }

  const upstreamTransport = new StdioServerTransport();
  let shuttingDown = false;

  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    process.stderr.write(`[aegis-mcp] Proxy shutting down (${signal})...\n`);
    try {
      await upstreamServer.close();
    } catch {
      // Ignore close errors
    }
    try {
      await downstreamClient.close();
    } catch {
      // Ignore close errors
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

  await upstreamServer.connect(upstreamTransport);
  process.stderr.write(
    `[aegis-mcp] Universal proxy active in front of "${options.downstreamCommand} ${options.downstreamArgs.join(' ')}"\n`,
  );
}
