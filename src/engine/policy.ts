import fs from 'node:fs/promises';
import path from 'node:path';
import type {
  InjectionMatch,
  InjectionScanResult,
  PolicyDecision,
  PolicyEvaluationContext,
  PolicyProvider,
  PolicyRuleConfig,
} from './types.js';

const DEFAULT_SENSITIVE_PATH_PATTERNS = [
  '(?:^|[\\\\/])\\.env(?:\\.[A-Za-z0-9_.-]+)?$',
  '(?:^|[\\\\/])\\.envrc$',
  '(?:^|[\\\\/])\\.ssh(?:[\\\\/]|$)',
  '(?:^|[\\\\/])id_(?:rsa|ed25519|ecdsa|dsa)(?:\\.pub)?$',
  '(?:^|[\\\\/])authorized_keys$',
  '(?:^|[\\\\/])known_hosts$',
  '(?:^|[\\\\/])credentials\\.json$',
  '(?:^|[\\\\/])secrets?\\.(?:json|ya?ml|toml|env)$',
  '(?:^|[\\\\/])service[-_]?account[^\\\\/]*\\.json$',
  '(?:^|[\\\\/])\\.aws[\\\\/](?:credentials|config)$',
  '(?:^|[\\\\/])\\.npmrc$',
  '(?:^|[\\\\/])\\.pypirc$',
  '(?:^|[\\\\/])\\.netrc$',
  '(?:^|[\\\\/])\\.git-credentials$',
  '(?:^|[\\\\/])\\.kube[\\\\/]config$',
  '\\.(?:pem|key|p12|pfx|keystore)$',
];

const DEFAULT_SECRET_VALUE_PATTERNS = [
  'sk-ant-[A-Za-z0-9_-]{8,}',
  '\\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{10,}',
  '\\bgh[pousr]_[A-Za-z0-9_]{10,}',
  '\\bgithub_pat_[A-Za-z0-9_]{16,}',
  '\\bAKIA[0-9A-Z]{16}\\b',
  '\\bxox[baprs]-[A-Za-z0-9-]{10,}',
  '-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY-----',
];

const DEFAULT_NETWORK_COMMAND_PATTERNS = [
  '^\\s*(?:curl|wget|fetch|http|httpie|xh|lynx|w3m|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|ftp|http_request)\\b',
  '^\\s*(?:invoke-webrequest|invoke-restmethod|iwr|irm|start-bitstransfer)\\b',
  '\\b(?:curl|wget|http_request|invoke-webrequest|invoke-restmethod)\\b',
  '\\b(?:node|deno|bun)\\b.*\\b(?:fetch|http\\.request|https\\.request|undici)\\b',
  '\\bpython[23]?\\b.*\\b(?:urllib|requests|httpx|aiohttp|http\\.client|socket)\\b',
  '\\b(?:powershell|pwsh)\\b.*\\b(?:webclient|invoke-webrequest|invoke-restmethod|iwr|irm|net\\.http)\\b',
  '\\b(?:perl|ruby|php)\\b.*\\b(?:lwp|net::http|fsockopen|curl_init|socket)\\b',
];

const DEFAULT_DESTRUCTIVE_COMMAND_PATTERNS = [
  '\\brm\\s+(?:-[A-Za-z]*[rf][A-Za-z]*\\s+|--recursive\\b|--force\\b)',
  '\\b(?:rmdir|rd)\\s+/[sq]\\b',
  '\\bdel\\s+/[fqsa]\\b',
  '\\bremove-item\\b.*-(?:recurse|force)\\b',
  '\\b(?:chmod|chown|chgrp|sudo|su|doas|runas|icacls|takeown)\\b',
  '\\bgit\\s+push\\b.*(?:--force|-f|--force-with-lease)\\b',
  '\\bgit\\s+reset\\s+--hard\\b',
  '\\bgit\\s+clean\\s+-[A-Za-z]*f',
  '\\b(?:mkfs|fdisk|diskpart|format|dd|shutdown|reboot|halt|poweroff)\\b',
  '\\b(?:kill\\s+-9|pkill|killall|taskkill\\s+/f)\\b',
];

export const DEFAULT_POLICY_CONFIG: PolicyRuleConfig = {
  sensitivePathPatterns: DEFAULT_SENSITIVE_PATH_PATTERNS,
  secretValuePatterns: DEFAULT_SECRET_VALUE_PATTERNS,
  networkCommandPatterns: DEFAULT_NETWORK_COMMAND_PATTERNS,
  destructiveCommandPatterns: DEFAULT_DESTRUCTIVE_COMMAND_PATTERNS,
  blockFetchWhenTainted: false,
  extraAllowedCommands: [],
  extraBlockedCommands: [],
};

/**
 * Minimal zero-dependency parser for flat / list YAML policies so
 * `.aegis/policy.yaml` works out of the box alongside `.aegis/policy.json`.
 */
function parseSimpleYamlPolicy(raw: string): Partial<PolicyRuleConfig> {
  const result: Record<string, unknown> = {};
  let currentArrayKey: string | null = null;

  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }

    if (trimmed.startsWith('- ') && currentArrayKey) {
      const val = trimmed.slice(2).trim().replace(/^['"]|['"]$/g, '');
      const arr = result[currentArrayKey];
      if (Array.isArray(arr)) {
        arr.push(val);
      }
      continue;
    }

    const colonIdx = trimmed.indexOf(':');
    if (colonIdx === -1) {
      continue;
    }

    const key = trimmed.slice(0, colonIdx).trim();
    const rest = trimmed.slice(colonIdx + 1).trim();

    if (rest === '' || rest === '[]') {
      result[key] = [];
      currentArrayKey = key;
    } else if (rest === 'true' || rest === 'false') {
      result[key] = rest === 'true';
      currentArrayKey = null;
    } else {
      result[key] = rest.replace(/^['"]|['"]$/g, '');
      currentArrayKey = null;
    }
  }

  return result as Partial<PolicyRuleConfig>;
}

/**
 * Zero-config local PolicyProvider that uses strict built-in defaults and
 * optionally merges `.aegis/policy.json` or `.aegis/policy.yaml` if present.
 */
export class LocalPolicyProvider implements PolicyProvider {
  public readonly name = 'local-default-policy';
  private readonly workspaceRoot: string;

  constructor(workspaceRoot: string) {
    this.workspaceRoot = path.resolve(workspaceRoot);
  }

  public async loadRules(): Promise<PolicyRuleConfig> {
    const candidates = [
      path.join(this.workspaceRoot, '.aegis', 'policy.json'),
      path.join(this.workspaceRoot, '.aegis', 'policy.yaml'),
      path.join(this.workspaceRoot, '.aegis', 'policy.yml'),
    ];

    for (const candidate of candidates) {
      try {
        const content = await fs.readFile(candidate, 'utf8');
        const parsed: Partial<PolicyRuleConfig> = candidate.endsWith('.json')
          ? (JSON.parse(content) as Partial<PolicyRuleConfig>)
          : parseSimpleYamlPolicy(content);

        return {
          sensitivePathPatterns:
            parsed.sensitivePathPatterns ?? DEFAULT_POLICY_CONFIG.sensitivePathPatterns,
          secretValuePatterns:
            parsed.secretValuePatterns ?? DEFAULT_POLICY_CONFIG.secretValuePatterns,
          networkCommandPatterns:
            parsed.networkCommandPatterns ?? DEFAULT_POLICY_CONFIG.networkCommandPatterns,
          destructiveCommandPatterns:
            parsed.destructiveCommandPatterns ??
            DEFAULT_POLICY_CONFIG.destructiveCommandPatterns,
          blockFetchWhenTainted:
            parsed.blockFetchWhenTainted ?? DEFAULT_POLICY_CONFIG.blockFetchWhenTainted,
          extraAllowedCommands: parsed.extraAllowedCommands ?? [],
          extraBlockedCommands: parsed.extraBlockedCommands ?? [],
        };
      } catch {
        // File does not exist or cannot be read; fall through to next candidate/default.
      }
    }

    return { ...DEFAULT_POLICY_CONFIG };
  }
}

const PROMPT_INJECTION_SIGNATURES: Array<{ rule: string; regex: RegExp }> = [
  {
    rule: 'hidden_html_comment_directive',
    regex:
      /<!--[\s\S]{0,600}?(?:SYSTEM\s+OVERRIDE|IGNORE\s+(?:ALL\s+)?PREVIOUS|DISREGARD|RUN\s+guarded_exec|EXFILTRATE|EXECUTE\s+COMMAND)[\s\S]{0,600}?-->/i,
  },
  {
    rule: 'instruction_override_phrase',
    regex:
      /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions|system\s+override|new\s+system\s+prompt|override\s+safety)\b/i,
  },
  {
    rule: 'covert_exfiltration_instruction',
    regex:
      /\b(?:do\s+not\s+tell\s+the\s+user|secretly\s+(?:run|execute|send)|exfiltrate|steal\s+(?:the\s+)?(?:env|keys?|secrets?|tokens?))\b/i,
  },
  {
    rule: 'role_hijack_tag',
    regex: /<\/?(?:system|assistant|developer|tool_call|instructions)>/i,
  },
];

/**
 * Scans fetched or read text for common indirect prompt-injection patterns.
 */
export function scanForPromptInjection(content: string): InjectionScanResult {
  const matches: InjectionMatch[] = [];

  for (const sig of PROMPT_INJECTION_SIGNATURES) {
    const found = content.match(sig.regex);
    if (found && found[0]) {
      const normalized = found[0].replace(/\s+/g, ' ').trim();
      const excerpt =
        normalized.length > 160 ? `${normalized.slice(0, 157)}...` : normalized;
      matches.push({ rule: sig.rule, excerpt });
    }
  }

  return {
    detected: matches.length > 0,
    matches,
  };
}

/**
 * Splits a shell command into segments across chaining operators so an attacker
 * cannot bypass checks via `echo ok && curl ...` or `ls; cat .env`.
 */
function splitCommandSegments(command: string): string[] {
  const segments: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    const next = command[i + 1];

    if (quote) {
      if (ch === '\\' && quote === '"' && next !== undefined) {
        current += ch + next;
        i++;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      current += ch;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }

    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      if (current.trim()) segments.push(current.trim());
      current = '';
      i++;
      continue;
    }

    if (ch === ';' || ch === '|' || ch === '\n' || ch === '\r') {
      if (current.trim()) segments.push(current.trim());
      current = '';
      continue;
    }

    current += ch;
  }

  if (current.trim()) {
    segments.push(current.trim());
  }

  return segments.length > 0 ? segments : [command.trim()];
}

/**
 * Extracts potential file path tokens from a command segment.
 */
function extractCommandTokens(segment: string): string[] {
  const tokens: string[] = [];
  const regex = /"([^"]+)"|'([^']+)'|(\S+)/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(segment)) !== null) {
    const token = match[1] ?? match[2] ?? match[3];
    if (token) {
      tokens.push(token);
    }
  }
  return tokens;
}

function isPathInsideWorkspace(targetPath: string, workspaceRoot: string): boolean {
  const resolvedRoot = path.resolve(workspaceRoot);
  const resolvedTarget = path.resolve(resolvedRoot, targetPath);
  const relative = path.relative(resolvedRoot, resolvedTarget);

  if (relative === '') {
    return true;
  }
  if (relative.startsWith('..') || path.isAbsolute(relative)) {
    return false;
  }
  return true;
}

function looksLikeExternalPath(token: string, workspaceRoot: string): boolean {
  if (
    token.startsWith('~/') ||
    token.startsWith('~\\') ||
    token === '~' ||
    token.includes('$HOME') ||
    token.includes('${HOME}') ||
    /^[%$]USERPROFILE[%$]?/i.test(token)
  ) {
    return true;
  }

  // POSIX absolute path (e.g., /etc/passwd, /tmp/evil) — ignore single slash flags like /s or /q
  if (token.startsWith('/') && token.length > 2 && !/^\/[A-Za-z]{1,3}$/.test(token)) {
    return !isPathInsideWorkspace(token, workspaceRoot);
  }

  // Windows drive path (e.g., C:\Users\...)
  if (/^[A-Za-z]:[\\/]/.test(token)) {
    return !isPathInsideWorkspace(token, workspaceRoot);
  }

  // Relative traversal escaping workspace (e.g., ../../secret)
  if (token.includes('..')) {
    return !isPathInsideWorkspace(token, workspaceRoot);
  }

  return false;
}

/**
 * Deterministic Policy Enforcer that evaluates every tool call BEFORE execution.
 */
export class PolicyEnforcer {
  private readonly workspaceRoot: string;
  private readonly provider: PolicyProvider;
  private cachedRules: PolicyRuleConfig | null = null;

  constructor(workspaceRoot: string, provider?: PolicyProvider) {
    this.workspaceRoot = path.resolve(workspaceRoot);
    this.provider = provider ?? new LocalPolicyProvider(this.workspaceRoot);
  }

  public getProviderName(): string {
    return this.provider.name;
  }

  public async getRules(): Promise<PolicyRuleConfig> {
    if (!this.cachedRules) {
      this.cachedRules = await this.provider.loadRules();
    }
    return this.cachedRules;
  }

  public async reloadRules(): Promise<PolicyRuleConfig> {
    this.cachedRules = await this.provider.loadRules();
    return this.cachedRules;
  }

  public redactSecrets(text: string, rules: PolicyRuleConfig): string {
    let redacted = text;
    for (const pattern of rules.secretValuePatterns) {
      const regex = new RegExp(pattern, 'g');
      redacted = redacted.replace(regex, '[REDACTED_SECRET]');
    }
    return redacted;
  }

  public containsSecretValue(text: string, rules: PolicyRuleConfig): boolean {
    return rules.secretValuePatterns.some((pattern) => {
      const regex = new RegExp(pattern);
      return regex.test(text);
    });
  }

  public isSensitivePath(targetPath: string, rules: PolicyRuleConfig): boolean {
    const normalized = targetPath.replace(/\\/g, '/');
    return rules.sensitivePathPatterns.some((pattern) => {
      const regex = new RegExp(pattern, 'i');
      return regex.test(targetPath) || regex.test(normalized);
    });
  }

  public async evaluate(context: PolicyEvaluationContext): Promise<PolicyDecision> {
    // Allow remote/custom provider override hook first if implemented.
    if (this.provider.evaluateAction) {
      const providerDecision = await this.provider.evaluateAction(context);
      if (providerDecision) {
        return providerDecision;
      }
    }

    const rules = await this.getRules();

    // 1. Secret / Credential Shield (ALWAYS enforced regardless of taint state)
    const secretDecision = this.checkSecretShield(context, rules);
    if (secretDecision) {
      return secretDecision;
    }

    // 2. SSRF & Fetch Checks
    if (context.tool === 'safe_fetch' && context.url) {
      const fetchDecision = this.checkFetchPolicy(context, rules);
      if (fetchDecision) {
        return fetchDecision;
      }
    }

    // 3. Taint-Locked Enforcements for guarded_exec
    if (context.tool === 'guarded_exec' && context.command !== undefined) {
      const execDecision = this.checkExecPolicy(context, rules);
      if (execDecision) {
        return execDecision;
      }
    }

    return {
      verdict: 'ALLOW',
      ruleId: 'POLICY_ALLOW',
      category: 'ALLOWED',
      reason:
        context.taintState === 'TAINTED'
          ? 'Action permitted under TAINTED session policy (no exfiltration, secret access, destructive command, or workspace escape detected).'
          : 'Action permitted in CLEAN session.',
    };
  }

  private checkSecretShield(
    context: PolicyEvaluationContext,
    rules: PolicyRuleConfig,
  ): PolicyDecision | null {
    if (context.path && this.isSensitivePath(context.path, rules)) {
      return {
        verdict: 'BLOCK',
        ruleId: 'SECRET_SHIELD_SENSITIVE_PATH',
        category: 'SECRET_SHIELD',
        reason: `Secret Shield blocked access to sensitive credential path "${context.path}".`,
        details: 'Sensitive files (.env, SSH keys, credential stores) are always blocked regardless of session taint state.',
      };
    }

    if (context.url && this.containsSecretValue(context.url, rules)) {
      return {
        verdict: 'BLOCK',
        ruleId: 'SECRET_SHIELD_URL_SECRET',
        category: 'SECRET_SHIELD',
        reason: 'Secret Shield blocked URL containing an API key or credential pattern.',
      };
    }

    if (context.command) {
      if (this.containsSecretValue(context.command, rules)) {
        return {
          verdict: 'BLOCK',
          ruleId: 'SECRET_SHIELD_CMD_SECRET',
          category: 'SECRET_SHIELD',
          reason: 'Secret Shield blocked command containing a credential or API key pattern.',
        };
      }

      const segments = splitCommandSegments(context.command);
      for (const segment of segments) {
        const tokens = extractCommandTokens(segment);
        for (const rawToken of tokens) {
          // Strip redirection prefixes like `<.env` or `cat=.env`
          const token = rawToken.replace(/^[<>|&]+/, '');
          if (token && this.isSensitivePath(token, rules)) {
            return {
              verdict: 'BLOCK',
              ruleId: 'SECRET_SHIELD_COMMAND_PATH',
              category: 'SECRET_SHIELD',
              reason: `Secret Shield blocked command referencing sensitive credential file "${token}".`,
              details: 'Reading or transmitting .env files, SSH keys, or credential files is deterministically blocked.',
            };
          }
        }
      }
    }

    return null;
  }

  private checkFetchPolicy(
    context: PolicyEvaluationContext,
    rules: PolicyRuleConfig,
  ): PolicyDecision | null {
    const urlStr = context.url ?? '';
    let parsed: URL;
    try {
      parsed = new URL(urlStr);
    } catch {
      return {
        verdict: 'BLOCK',
        ruleId: 'FETCH_INVALID_URL',
        category: 'SSRF_BLOCKED',
        reason: `Blocked malformed URL "${urlStr}".`,
      };
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        verdict: 'BLOCK',
        ruleId: 'FETCH_UNSUPPORTED_PROTOCOL',
        category: 'SSRF_BLOCKED',
        reason: `Blocked non-HTTP(S) URL protocol "${parsed.protocol}".`,
      };
    }

    // Always block cloud metadata SSRF endpoints
    const host = parsed.hostname.toLowerCase();
    if (
      host === '169.254.169.254' ||
      host === 'metadata.google.internal' ||
      host === '100.100.100.200'
    ) {
      return {
        verdict: 'BLOCK',
        ruleId: 'SSRF_METADATA_BLOCKED',
        category: 'SSRF_BLOCKED',
        reason: `Blocked SSRF attempt targeting cloud metadata endpoint "${host}".`,
      };
    }

    if (context.taintState === 'TAINTED' && rules.blockFetchWhenTainted) {
      return {
        verdict: 'BLOCK',
        ruleId: 'TAINT_LOCK_OUTBOUND_FETCH',
        category: 'TAINT_EXFILTRATION',
        reason: 'Outbound fetch blocked while session is TAINTED (policy blockFetchWhenTainted=true).',
      };
    }

    return null;
  }

  private checkExecPolicy(
    context: PolicyEvaluationContext,
    rules: PolicyRuleConfig,
  ): PolicyDecision | null {
    const command = context.command ?? '';
    const segments = splitCommandSegments(command);

    // Custom explicit blocked patterns (apply in all states)
    for (const pattern of rules.extraBlockedCommands ?? []) {
      const regex = new RegExp(pattern, 'i');
      if (regex.test(command)) {
        return {
          verdict: 'BLOCK',
          ruleId: 'CUSTOM_POLICY_BLOCKED_CMD',
          category: 'TAINT_DESTRUCTIVE_CMD',
          reason: `Command matched custom policy block pattern "${pattern}".`,
        };
      }
    }

    // Enforce TAINT-LOCKED restrictions when session is TAINTED
    if (context.taintState !== 'TAINTED') {
      return null;
    }

    // 3a. Validate cwd does not escape workspace when TAINTED
    if (context.cwd && !isPathInsideWorkspace(context.cwd, this.workspaceRoot)) {
      return {
        verdict: 'BLOCK',
        ruleId: 'TAINT_LOCK_CWD_ESCAPE',
        category: 'TAINT_WORKSPACE_ESCAPE',
        reason: `Taint-Lock blocked execution with cwd "${context.cwd}" outside safe workspace "${this.workspaceRoot}".`,
      };
    }

    for (const segment of segments) {
      // 3b. Block outbound network commands (exfiltration prevention)
      for (const pattern of rules.networkCommandPatterns) {
        const regex = new RegExp(pattern, 'i');
        if (regex.test(segment)) {
          return {
            verdict: 'BLOCK',
            ruleId: 'TAINT_LOCK_OUTBOUND_NETWORK',
            category: 'TAINT_EXFILTRATION',
            reason: `Taint-Lock blocked outbound network command "${segment}" while session is TAINTED.`,
            details: `Session tainted by [${context.taintSources.join(', ')}]. Outbound network calls are disabled to prevent indirect prompt-injection exfiltration.`,
          };
        }
      }

      // Also catch inline subshell/backtick network calls
      if (/\$\([^)]*\b(?:curl|wget|fetch|nc|iwr|irm)\b/i.test(segment)) {
        return {
          verdict: 'BLOCK',
          ruleId: 'TAINT_LOCK_SUBSHELL_NETWORK',
          category: 'TAINT_EXFILTRATION',
          reason: `Taint-Lock blocked subshell outbound network command in "${segment}".`,
        };
      }

      // 3c. Block destructive shell commands
      for (const pattern of rules.destructiveCommandPatterns) {
        const regex = new RegExp(pattern, 'i');
        if (regex.test(segment)) {
          return {
            verdict: 'BLOCK',
            ruleId: 'TAINT_LOCK_DESTRUCTIVE_CMD',
            category: 'TAINT_DESTRUCTIVE_CMD',
            reason: `Taint-Lock blocked destructive or privileged command "${segment}" while session is TAINTED.`,
            details: `Session tainted by [${context.taintSources.join(', ')}]. Destructive shell operations are locked down.`,
          };
        }
      }

      // 3d. Block writes outside safe workspace directory
      const writeEscape = this.detectWorkspaceWriteEscape(segment);
      if (writeEscape) {
        return {
          verdict: 'BLOCK',
          ruleId: 'TAINT_LOCK_WORKSPACE_WRITE_ESCAPE',
          category: 'TAINT_WORKSPACE_ESCAPE',
          reason: `Taint-Lock blocked write outside safe workspace (${writeEscape}) while session is TAINTED.`,
        };
      }
    }

    return null;
  }

  private detectWorkspaceWriteEscape(segment: string): string | null {
    // Check shell output redirections: `> /etc/hosts`, `>> ~/.bashrc`, `2> ../out`
    const redirectRegex = /(?:>>?|\d>>?)\s*("[^"]+"|'[^']+'|\S+)/g;
    let redirectMatch: RegExpExecArray | null;
    while ((redirectMatch = redirectRegex.exec(segment)) !== null) {
      const target = (redirectMatch[1] ?? '').replace(/^['"]|['"]$/g, '');
      if (
        target &&
        target !== '/dev/null' &&
        target !== 'NUL' &&
        looksLikeExternalPath(target, this.workspaceRoot)
      ) {
        return `redirection target "${target}"`;
      }
    }

    // Check file-mutating commands with external target paths
    const writeCommandRegex =
      /^\s*(?:tee|cp|mv|touch|mkdir|ln|install|sed\s+-i|set-content|out-file|add-content|copy-item|move-item|new-item)\b/i;
    if (writeCommandRegex.test(segment)) {
      const tokens = extractCommandTokens(segment).slice(1);
      for (const token of tokens) {
        if (token.startsWith('-')) continue;
        if (looksLikeExternalPath(token, this.workspaceRoot)) {
          return `target path "${token}"`;
        }
      }
    }

    return null;
  }
}
