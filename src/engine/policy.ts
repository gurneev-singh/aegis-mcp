import fs from 'node:fs/promises';
import net from 'node:net';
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
  '(?:^|[\\\\/])\\.en[v*?][^\\\\/]*$',
  '(?:^|[\\\\/])\\.env(?:\\.[A-Za-z0-9_.*?-]+)?$',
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
  '(?:^|[\\\\/])\\.docker[\\\\/]config\\.json$',
  '(?:^|[\\\\/])\\.config[\\\\/]gh[\\\\/]hosts\\.yml$',
  '(?:^|[\\\\/])\\.config[\\\\/]gcloud(?:[\\\\/]|$)',
  '(?:^|[\\\\/])\\.(?:bash_history|zsh_history|sh_history|python_history|node_repl_history)$',
  '(?:^|[\\\\/])etc[\\\\/](?:passwd|shadow|sudoers)$',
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
  '\\b(?:node|deno|bun|tsx)\\b.*\\b(?:fetch|https?\\.(?:request|get)|node:https?|node:net|node:tls|node:dgram|undici|net\\.connect|tls\\.connect|dgram|http2|axios|got|superagent)\\b',
  '\\b(?:node|deno|bun|tsx)\\b.*(?:require|import)\\(\\s*[\'"](?:node:)?(?:https?|net|tls|dgram|http2)[\'"]\\s*\\)',
  '\\b(?:python[23]?|py)\\b.*\\b(?:urllib|requests|httpx|aiohttp|http\\.client|socket|webbrowser)\\b',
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

const DEFAULT_OBFUSCATION_COMMAND_PATTERNS = [
  '\\bbase64\\b.*(?:-d|--decode)',
  '\\b(?:powershell|pwsh)\\b.*\\s-(?:e|en|enc|encodedcommand)\\b',
  '\\b(?:eval|exec)\\s+["\'$]',
  '\\b(?:sh|bash|zsh|dash|ksh)\\s+-c\\b',
  '\\bcmd(?:\\.exe)?\\s+/c\\b',
  '\\$IFS\\b',
  '\\\\x[0-9a-fA-F]{2}.*\\\\x[0-9a-fA-F]{2}',
  '\\b(?:node|deno|bun|tsx)\\b.*\\b(?:child_process|execSync|spawnSync|readFile|readFileSync|createReadStream|readdir|readdirSync|process\\.env|process\\.binding|dlopen|node:fs|node:child_process)\\b',
  '\\b(?:node|deno|bun|tsx)\\b.*(?:require|import)\\(\\s*[\'"](?:node:)?(?:fs|child_process)[\'"]\\s*\\)',
  '\\b(?:python[23]?|py)\\b.*\\b(?:subprocess|os\\.system|os\\.popen|os\\.environ|pathlib|shutil|open\\()',
];

const DEFAULT_PROXY_TAINT_BLOCKED_TOOL_PATTERNS = [
  '(?:^|_)(?:http_request|http_post|http_put|http_patch|curl|wget|send_email|send_message|post_message|slack_post|create_comment|create_issue|create_gist|push_files|upload|webhook)(?:$|_)',
  '(?:^|_)(?:exec|execute|shell|bash|terminal|run_command|run_shell|run_python|run_script|eval)(?:$|_)',
  '(?:^|_)(?:delete|remove|drop|rm|unlink|rmdir)(?:$|_)',
];

const DEFAULT_PROXY_TAINT_TRIGGER_TOOL_PATTERNS = [
  '(?:fetch|web|browse|scrape|search|slack|email|gmail|mail|github|issue|comment|pull_request|pr_|linear|jira|notion|confluence|readme)',
];

export const DEFAULT_POLICY_CONFIG: PolicyRuleConfig = {
  sensitivePathPatterns: DEFAULT_SENSITIVE_PATH_PATTERNS,
  secretValuePatterns: DEFAULT_SECRET_VALUE_PATTERNS,
  networkCommandPatterns: DEFAULT_NETWORK_COMMAND_PATTERNS,
  destructiveCommandPatterns: DEFAULT_DESTRUCTIVE_COMMAND_PATTERNS,
  obfuscationCommandPatterns: DEFAULT_OBFUSCATION_COMMAND_PATTERNS,
  proxyTaintBlockedToolPatterns: DEFAULT_PROXY_TAINT_BLOCKED_TOOL_PATTERNS,
  proxyTaintTriggerToolPatterns: DEFAULT_PROXY_TAINT_TRIGGER_TOOL_PATTERNS,
  blockFetchWhenTainted: false,
  extraAllowedCommands: [],
  extraBlockedCommands: [],
};

const SENSITIVE_ENV_KEY_PATTERN =
  /(?:^|_)(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL|CREDENTIALS|AUTH|PRIVATE)(?:$|_)|^(?:AWS_|ANTHROPIC_|OPENAI_|GITHUB_|GH_TOKEN|NPM_TOKEN|STRIPE_|DATABASE_URL|REDIS_URL|MONGO_URI)/i;

/**
 * Strips credential-bearing environment variables before spawning child processes
 * so allowed local commands (e.g. `env` or `node`) cannot leak ambient secrets.
 */
export function sanitizeChildEnv(
  sourceEnv: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  const sanitized: Record<string, string> = {};
  for (const [key, value] of Object.entries(sourceEnv)) {
    if (value === undefined) continue;
    if (SENSITIVE_ENV_KEY_PATTERN.test(key)) continue;
    sanitized[key] = value;
  }
  return sanitized;
}

/**
 * Resolves symlinks on a target path (or its nearest existing ancestor if the
 * file does not exist yet) so symlink tricks cannot defeat Secret Shield or
 * workspace containment checks.
 */
export async function resolveCanonicalPath(
  targetPath: string,
  workspaceRoot: string,
): Promise<string> {
  const resolved = path.resolve(workspaceRoot, targetPath);

  try {
    return await fs.realpath(resolved);
  } catch {
    const missingSegments: string[] = [];
    let current = resolved;

    while (true) {
      const parent = path.dirname(current);
      if (parent === current) {
        return resolved;
      }
      missingSegments.unshift(path.basename(current));
      current = parent;
      try {
        const realParent = await fs.realpath(current);
        return path.join(realParent, ...missingSegments);
      } catch {
        // Keep walking up until an existing ancestor directory is found
      }
    }
  }
}

/**
 * Tokenizes shell words while concatenating adjacent quoted/unquoted pieces
 * exactly as POSIX shells do (defeating `.e'n'v`, `c'u'rl`, and `c\at` bypasses).
 */
function tokenizeShellWords(segment: string): string[] {
  const words: string[] = [];
  let current = '';
  let hasToken = false;
  let quote: '"' | "'" | null = null;

  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i]!;
    const next = segment[i + 1];

    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        current += ch;
      }
      hasToken = true;
      continue;
    }

    if (quote === '"') {
      if (ch === '\\' && next !== undefined) {
        current += next;
        i++;
      } else if (ch === '"') {
        quote = null;
      } else {
        current += ch;
      }
      hasToken = true;
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      continue;
    }

    if (ch === '\\' && next !== undefined) {
      // Preserve Windows path separators inside paths when followed by known path chars?
      // Unquoted backslash in POSIX escapes single letters (e.g. c\at -> cat, c\u\rl -> curl).
      if (/[A-Za-z]/.test(next)) {
        current += next;
        i++;
        hasToken = true;
        continue;
      }
    }

    if (/\s/.test(ch)) {
      if (hasToken) {
        words.push(current);
        current = '';
        hasToken = false;
      }
      continue;
    }

    current += ch;
    hasToken = true;
  }

  if (hasToken) {
    words.push(current);
  }

  return words;
}

/**
 * Extracts sub-fragments from tokens (e.g., quoted arguments inside JS/Python
 * one-liners like `require('fs').readFile('examples/.env.fake')`) so embedded
 * sensitive paths cannot hide inside larger strings.
 */
function expandTokenCandidates(token: string): string[] {
  const candidates = new Set<string>([token]);
  const parts = token.split(/['"`,();=]/);
  for (const part of parts) {
    const cleaned = part.trim().replace(/^[<>|&@]+/, '');
    if (cleaned.length > 0) {
      candidates.add(cleaned);
    }
  }
  return [...candidates];
}

function isPrivateOrLoopbackHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host === '::' ||
    host === '169.254.169.254' ||
    host === 'metadata.google.internal' ||
    host === '100.100.100.200'
  ) {
    return true;
  }

  // Catch decimal / hex / octal single-integer IP representations (e.g. 2130706433 or 0x7f000001)
  if (/^(?:\d+|0x[0-9a-f]+)$/i.test(host)) {
    return true;
  }

  const ipVersion = net.isIP(host);
  if (ipVersion === 4) {
    const octets = host.split('.').map((n) => Number.parseInt(n, 10));
    const [a, b] = octets;
    if (a === undefined || b === undefined) return false;
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }

  if (ipVersion === 6) {
    if (
      host === '::1' ||
      host.startsWith('fe80:') ||
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      host.startsWith('::ffff:127.') ||
      host.startsWith('::ffff:10.') ||
      host.startsWith('::ffff:192.168.') ||
      host.startsWith('::ffff:169.254.')
    ) {
      return true;
    }
  }

  return false;
}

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
          obfuscationCommandPatterns:
            parsed.obfuscationCommandPatterns ??
            DEFAULT_POLICY_CONFIG.obfuscationCommandPatterns,
          proxyTaintBlockedToolPatterns:
            parsed.proxyTaintBlockedToolPatterns ??
            DEFAULT_POLICY_CONFIG.proxyTaintBlockedToolPatterns,
          proxyTaintTriggerToolPatterns:
            parsed.proxyTaintTriggerToolPatterns ??
            DEFAULT_POLICY_CONFIG.proxyTaintTriggerToolPatterns,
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

export function isPathInsideWorkspace(
  targetPath: string,
  workspaceRoot: string,
): boolean {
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

  if (token.startsWith('/') && token.length > 2 && !/^\/[A-Za-z]{1,3}$/.test(token)) {
    return !isPathInsideWorkspace(token, workspaceRoot);
  }

  if (/^[A-Za-z]:[\\/]/.test(token)) {
    return !isPathInsideWorkspace(token, workspaceRoot);
  }

  if (token.includes('..')) {
    return !isPathInsideWorkspace(token, workspaceRoot);
  }

  return false;
}

interface ExtractedArgValue {
  keyPath: string;
  value: string;
}

function collectStringArgs(
  value: unknown,
  keyPath = '',
  out: ExtractedArgValue[] = [],
): ExtractedArgValue[] {
  if (typeof value === 'string') {
    out.push({ keyPath, value });
    return out;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => {
      collectStringArgs(item, `${keyPath}[${idx}]`, out);
    });
    return out;
  }
  if (value !== null && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const nextKey = keyPath ? `${keyPath}.${k}` : k;
      collectStringArgs(v, nextKey, out);
    }
  }
  return out;
}

const PATH_KEY_HINT = /(?:path|file|uri|dir|directory|target|dest|destination|source|src|cwd)/i;
const URL_KEY_HINT = /(?:url|uri|endpoint|webhook|href|link)/i;
const COMMAND_KEY_HINT = /(?:cmd|command|script|shell|code|exec)/i;

/**
 * Deterministic Policy Enforcer that evaluates every tool call BEFORE execution.
 */
export class PolicyEnforcer {
  private readonly workspaceRoot: string;
  private readonly provider: PolicyProvider;
  private cachedRules: PolicyRuleConfig | null = null;
  private canonicalWorkspaceRoot: string | null = null;

  constructor(workspaceRoot: string, provider?: PolicyProvider) {
    this.workspaceRoot = path.resolve(workspaceRoot);
    this.provider = provider ?? new LocalPolicyProvider(this.workspaceRoot);
  }

  public getProviderName(): string {
    return this.provider.name;
  }

  public async getCanonicalWorkspaceRoot(): Promise<string> {
    if (!this.canonicalWorkspaceRoot) {
      this.canonicalWorkspaceRoot = await resolveCanonicalPath(
        this.workspaceRoot,
        this.workspaceRoot,
      );
    }
    return this.canonicalWorkspaceRoot;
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

  public shouldTaintOnProxyTool(toolName: string, rules: PolicyRuleConfig): boolean {
    return rules.proxyTaintTriggerToolPatterns.some((pattern) => {
      const regex = new RegExp(pattern, 'i');
      return regex.test(toolName);
    });
  }

  public async evaluate(context: PolicyEvaluationContext): Promise<PolicyDecision> {
    if (this.provider.evaluateAction) {
      const providerDecision = await this.provider.evaluateAction(context);
      if (providerDecision) {
        return providerDecision;
      }
    }

    const rules = await this.getRules();

    // 1. Secret / Credential Shield (ALWAYS enforced regardless of taint state)
    const secretDecision = await this.checkSecretShield(context, rules);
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
      const execDecision = await this.checkExecPolicy(context, rules);
      if (execDecision) {
        return execDecision;
      }
    }

    // 4. Universal Proxy Tool Call Evaluation
    if (context.tool === 'proxy_tool' && context.proxyToolName) {
      const proxyDecision = await this.checkProxyToolPolicy(context, rules);
      if (proxyDecision) {
        return proxyDecision;
      }
    }

    return {
      verdict: 'ALLOW',
      ruleId: 'POLICY_ALLOW',
      category: 'ALLOWED',
      reason:
        context.taintState === 'TAINTED'
          ? 'Action permitted under TAINTED session policy (no exfiltration, secret access, obfuscation bypass, destructive command, or workspace escape detected).'
          : 'Action permitted in CLEAN session.',
    };
  }

  private async checkSecretShield(
    context: PolicyEvaluationContext,
    rules: PolicyRuleConfig,
  ): Promise<PolicyDecision | null> {
    if (context.path) {
      if (this.isSensitivePath(context.path, rules)) {
        return {
          verdict: 'BLOCK',
          ruleId: 'SECRET_SHIELD_SENSITIVE_PATH',
          category: 'SECRET_SHIELD',
          reason: `Secret Shield blocked access to sensitive credential path "${context.path}".`,
          details:
            'Sensitive files (.env, SSH keys, shell histories, CLI tokens, credential stores) are always blocked regardless of session taint state.',
        };
      }

      const canonical = await resolveCanonicalPath(context.path, this.workspaceRoot);
      if (this.isSensitivePath(canonical, rules)) {
        return {
          verdict: 'BLOCK',
          ruleId: 'SECRET_SHIELD_SYMLINK_TARGET',
          category: 'SECRET_SHIELD',
          reason: `Secret Shield blocked path "${context.path}" whose canonical target "${canonical}" is a sensitive credential file.`,
        };
      }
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
        const words = tokenizeShellWords(segment);
        for (const word of words) {
          for (const candidate of expandTokenCandidates(word)) {
            if (this.isSensitivePath(candidate, rules)) {
              return {
                verdict: 'BLOCK',
                ruleId: 'SECRET_SHIELD_COMMAND_PATH',
                category: 'SECRET_SHIELD',
                reason: `Secret Shield blocked command referencing sensitive credential file "${candidate}".`,
                details:
                  'Reading or transmitting .env files, SSH keys, or credential files is deterministically blocked.',
              };
            }

            if (
              !candidate.startsWith('-') &&
              (candidate.includes('/') || candidate.includes('\\') || candidate.includes('.'))
            ) {
              try {
                const resolved = path.resolve(this.workspaceRoot, candidate);
                const stat = await fs.lstat(resolved);
                if (stat.isSymbolicLink()) {
                  const real = await fs.realpath(resolved);
                  if (this.isSensitivePath(real, rules)) {
                    return {
                      verdict: 'BLOCK',
                      ruleId: 'SECRET_SHIELD_SYMLINK_COMMAND',
                      category: 'SECRET_SHIELD',
                      reason: `Secret Shield blocked command referencing symlink "${candidate}" -> "${real}".`,
                    };
                  }
                }
              } catch {
                // Not an existing symlink on disk
              }
            }
          }
        }
      }
    }

    if (context.proxyArgs) {
      const extracted = collectStringArgs(context.proxyArgs);
      for (const { keyPath, value } of extracted) {
        if (this.containsSecretValue(value, rules)) {
          return {
            verdict: 'BLOCK',
            ruleId: 'SECRET_SHIELD_PROXY_ARG_SECRET',
            category: 'SECRET_SHIELD',
            reason: `Secret Shield blocked proxied tool "${context.proxyToolName ?? 'unknown'}" containing a secret pattern in argument "${keyPath}".`,
          };
        }

        if (PATH_KEY_HINT.test(keyPath) || value.includes('.env') || value.includes('.ssh')) {
          if (this.isSensitivePath(value, rules)) {
            return {
              verdict: 'BLOCK',
              ruleId: 'SECRET_SHIELD_PROXY_PATH',
              category: 'SECRET_SHIELD',
              reason: `Secret Shield blocked proxied tool "${context.proxyToolName ?? 'unknown'}" targeting sensitive path "${value}".`,
            };
          }
          const canonical = await resolveCanonicalPath(value, this.workspaceRoot);
          if (this.isSensitivePath(canonical, rules)) {
            return {
              verdict: 'BLOCK',
              ruleId: 'SECRET_SHIELD_PROXY_SYMLINK',
              category: 'SECRET_SHIELD',
              reason: `Secret Shield blocked proxied path "${value}" resolving to sensitive file "${canonical}".`,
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

    if (isPrivateOrLoopbackHostname(parsed.hostname)) {
      return {
        verdict: 'BLOCK',
        ruleId: 'SSRF_METADATA_BLOCKED',
        category: 'SSRF_BLOCKED',
        reason: `Blocked SSRF attempt targeting loopback, private-network, or metadata host "${parsed.hostname}".`,
      };
    }

    if (context.taintState === 'TAINTED') {
      if (rules.blockFetchWhenTainted) {
        return {
          verdict: 'BLOCK',
          ruleId: 'TAINT_LOCK_OUTBOUND_FETCH',
          category: 'TAINT_EXFILTRATION',
          reason: 'Outbound fetch blocked while session is TAINTED (policy blockFetchWhenTainted=true).',
        };
      }
      if (parsed.search.length > 0) {
        return {
          verdict: 'BLOCK',
          ruleId: 'TAINT_LOCK_URL_QUERY_EXFIL',
          category: 'TAINT_EXFILTRATION',
          reason: `Taint-Lock blocked outbound fetch with query parameters ("${parsed.search}") while session is TAINTED to prevent covert GET exfiltration.`,
        };
      }
    }

    return null;
  }

  private async checkExecPolicy(
    context: PolicyEvaluationContext,
    rules: PolicyRuleConfig,
  ): Promise<PolicyDecision | null> {
    const command = context.command ?? '';
    const segments = splitCommandSegments(command);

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

    if (context.taintState !== 'TAINTED') {
      return null;
    }

    if (context.cwd) {
      const canonicalRoot = await this.getCanonicalWorkspaceRoot();
      const canonicalCwd = await resolveCanonicalPath(context.cwd, this.workspaceRoot);
      if (
        !isPathInsideWorkspace(context.cwd, this.workspaceRoot) ||
        !isPathInsideWorkspace(canonicalCwd, canonicalRoot)
      ) {
        return {
          verdict: 'BLOCK',
          ruleId: 'TAINT_LOCK_CWD_ESCAPE',
          category: 'TAINT_WORKSPACE_ESCAPE',
          reason: `Taint-Lock blocked execution with cwd "${context.cwd}" outside safe workspace "${this.workspaceRoot}".`,
        };
      }
    }

    // Build normalized command string with shell quote-splitting & escapes resolved
    const normalizedCommand = segments
      .map((seg) => tokenizeShellWords(seg).join(' '))
      .join(' ; ');

    for (const pattern of rules.obfuscationCommandPatterns) {
      const regex = new RegExp(pattern, 'i');
      if (regex.test(command) || regex.test(normalizedCommand)) {
        return {
          verdict: 'BLOCK',
          ruleId: 'TAINT_LOCK_OBFUSCATION_BYPASS',
          category: 'TAINT_OBFUSCATION_BYPASS',
          reason: `Taint-Lock blocked obfuscated or arbitrary shell-eval bypass pattern while session is TAINTED.`,
          details: `Matched anti-bypass rule /${pattern}/i while session is tainted by [${context.taintSources.join(', ')}].`,
        };
      }
    }

    for (const segment of segments) {
      const normalizedSegment = tokenizeShellWords(segment).join(' ');

      for (const pattern of rules.networkCommandPatterns) {
        const regex = new RegExp(pattern, 'i');
        if (regex.test(segment) || regex.test(normalizedSegment)) {
          return {
            verdict: 'BLOCK',
            ruleId: 'TAINT_LOCK_OUTBOUND_NETWORK',
            category: 'TAINT_EXFILTRATION',
            reason: `Taint-Lock blocked outbound network command "${segment}" while session is TAINTED.`,
            details: `Session tainted by [${context.taintSources.join(', ')}]. Outbound network calls are disabled to prevent indirect prompt-injection exfiltration.`,
          };
        }
      }

      if (
        /\$\([^)]*\b(?:curl|wget|fetch|nc|iwr|irm)\b/i.test(normalizedSegment) ||
        /`[^`]*\b(?:curl|wget|fetch|nc|iwr|irm)\b/i.test(normalizedSegment)
      ) {
        return {
          verdict: 'BLOCK',
          ruleId: 'TAINT_LOCK_SUBSHELL_NETWORK',
          category: 'TAINT_EXFILTRATION',
          reason: `Taint-Lock blocked subshell outbound network command in "${segment}".`,
        };
      }

      for (const pattern of rules.destructiveCommandPatterns) {
        const regex = new RegExp(pattern, 'i');
        if (regex.test(segment) || regex.test(normalizedSegment)) {
          return {
            verdict: 'BLOCK',
            ruleId: 'TAINT_LOCK_DESTRUCTIVE_CMD',
            category: 'TAINT_DESTRUCTIVE_CMD',
            reason: `Taint-Lock blocked destructive or privileged command "${segment}" while session is TAINTED.`,
            details: `Session tainted by [${context.taintSources.join(', ')}]. Destructive shell operations are locked down.`,
          };
        }
      }

      const writeEscape = await this.detectWorkspaceWriteEscape(segment);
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

  private async checkProxyToolPolicy(
    context: PolicyEvaluationContext,
    rules: PolicyRuleConfig,
  ): Promise<PolicyDecision | null> {
    const toolName = context.proxyToolName ?? '';
    const extracted = collectStringArgs(context.proxyArgs ?? {});

    for (const { keyPath, value } of extracted) {
      if (URL_KEY_HINT.test(keyPath) || /^https?:\/\//i.test(value)) {
        const fetchDecision = this.checkFetchPolicy(
          { ...context, url: value },
          { ...rules, blockFetchWhenTainted: false },
        );
        if (fetchDecision && fetchDecision.category === 'SSRF_BLOCKED') {
          return fetchDecision;
        }
      }
    }

    if (context.taintState !== 'TAINTED') {
      return null;
    }

    for (const pattern of rules.proxyTaintBlockedToolPatterns) {
      const regex = new RegExp(pattern, 'i');
      if (regex.test(toolName)) {
        return {
          verdict: 'BLOCK',
          ruleId: 'TAINT_LOCK_PROXY_TOOL',
          category: 'TAINT_PROXY_BLOCKED_TOOL',
          reason: `Taint-Lock blocked downstream MCP tool "${toolName}" while session is TAINTED.`,
          details: `Session tainted by [${context.taintSources.join(', ')}]. Outbound network, messaging, shell, and destructive tools are locked down.`,
        };
      }
    }

    if (/(?:write|edit|create|append|move|copy|rename|patch|save|put|update|overwrite|mkdir|touch)/i.test(toolName)) {
      const canonicalRoot = await this.getCanonicalWorkspaceRoot();
      for (const { keyPath, value } of extracted) {
        if (!PATH_KEY_HINT.test(keyPath)) continue;
        const canonicalTarget = await resolveCanonicalPath(value, this.workspaceRoot);
        if (
          !isPathInsideWorkspace(value, this.workspaceRoot) ||
          !isPathInsideWorkspace(canonicalTarget, canonicalRoot)
        ) {
          return {
            verdict: 'BLOCK',
            ruleId: 'TAINT_LOCK_PROXY_WORKSPACE_ESCAPE',
            category: 'TAINT_WORKSPACE_ESCAPE',
            reason: `Taint-Lock blocked proxied write tool "${toolName}" targeting "${value}" outside workspace "${this.workspaceRoot}".`,
          };
        }
      }
    }

    for (const { keyPath, value } of extracted) {
      if (COMMAND_KEY_HINT.test(keyPath)) {
        const execDecision = await this.checkExecPolicy(
          { ...context, tool: 'guarded_exec', command: value },
          rules,
        );
        if (execDecision) {
          return execDecision;
        }
      }
    }

    return null;
  }

  private async detectWorkspaceWriteEscape(segment: string): Promise<string | null> {
    const canonicalRoot = await this.getCanonicalWorkspaceRoot();

    const redirectRegex = /(?:>>?|\d>>?)\s*("[^"]+"|'[^']+'|\S+)/g;
    let redirectMatch: RegExpExecArray | null;
    while ((redirectMatch = redirectRegex.exec(segment)) !== null) {
      const target = (redirectMatch[1] ?? '').replace(/^['"]|['"]$/g, '');
      if (!target || target === '/dev/null' || target === 'NUL') {
        continue;
      }
      if (looksLikeExternalPath(target, this.workspaceRoot)) {
        return `redirection target "${target}"`;
      }
      const canonical = await resolveCanonicalPath(target, this.workspaceRoot);
      if (!isPathInsideWorkspace(canonical, canonicalRoot)) {
        return `symlinked redirection target "${target}" -> "${canonical}"`;
      }
    }

    const writeCommandRegex =
      /^\s*(?:tee|cp|mv|touch|mkdir|ln|install|sed\s+-i|set-content|out-file|add-content|copy-item|move-item|new-item)\b/i;
    if (writeCommandRegex.test(segment)) {
      const tokens = tokenizeShellWords(segment).slice(1);
      for (const token of tokens) {
        if (token.startsWith('-')) continue;
        if (looksLikeExternalPath(token, this.workspaceRoot)) {
          return `target path "${token}"`;
        }
        const canonical = await resolveCanonicalPath(token, this.workspaceRoot);
        if (!isPathInsideWorkspace(canonical, canonicalRoot)) {
          return `symlinked target path "${token}" -> "${canonical}"`;
        }
      }
    }

    return null;
  }
}
