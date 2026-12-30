export type TaintState = 'CLEAN' | 'TAINTED';

export type TaintSourceType =
  | 'untrusted_web'
  | 'external_file'
  | 'repo_readme'
  | 'untrusted_input'
  | 'proxy_tool_output';

export interface TaintProvenance {
  sourceType: TaintSourceType;
  source: string;
  timestamp: string;
  reason: string;
}

export interface TaintSnapshot {
  state: TaintState;
  provenanceCount: number;
  provenance: TaintProvenance[];
}

export type PolicyVerdict = 'ALLOW' | 'BLOCK';

export type ToolActionType =
  | 'safe_fetch'
  | 'safe_read_file'
  | 'guarded_exec'
  | 'audit_status'
  | 'proxy_tool';

export interface PolicyEvaluationContext {
  tool: ToolActionType;
  taintState: TaintState;
  taintSources: string[];
  workspaceRoot: string;
  url?: string;
  path?: string;
  command?: string;
  cwd?: string;
  proxyToolName?: string;
  proxyArgs?: Record<string, unknown>;
}

export interface PolicyDecision {
  verdict: PolicyVerdict;
  ruleId: string;
  category:
    | 'ALLOWED'
    | 'SECRET_SHIELD'
    | 'TAINT_EXFILTRATION'
    | 'TAINT_DESTRUCTIVE_CMD'
    | 'TAINT_WORKSPACE_ESCAPE'
    | 'TAINT_OBFUSCATION_BYPASS'
    | 'TAINT_PROXY_BLOCKED_TOOL'
    | 'SSRF_BLOCKED'
    | 'REMOTE_POLICY';
  reason: string;
  details?: string;
}

export interface PolicyRuleConfig {
  sensitivePathPatterns: string[];
  secretValuePatterns: string[];
  networkCommandPatterns: string[];
  destructiveCommandPatterns: string[];
  obfuscationCommandPatterns: string[];
  proxyTaintBlockedToolPatterns: string[];
  proxyTaintTriggerToolPatterns: string[];
  blockFetchWhenTainted: boolean;
  extraAllowedCommands?: string[];
  extraBlockedCommands?: string[];
}

/**
 * Open-Core PolicyProvider abstraction.
 * Local JSON/YAML providers work zero-config out of the box,
 * and a remote cloud policy server can implement this interface
 * without refactoring the PolicyEnforcer or MCP server.
 */
export interface PolicyProvider {
  readonly name: string;
  loadRules(): Promise<PolicyRuleConfig> | PolicyRuleConfig;
  evaluateAction?(
    context: PolicyEvaluationContext,
  ): Promise<PolicyDecision | null> | PolicyDecision | null;
}

export interface InjectionMatch {
  rule: string;
  excerpt: string;
}

export interface InjectionScanResult {
  detected: boolean;
  matches: InjectionMatch[];
}

export interface FlightLogEntry {
  seq: number;
  timestamp: string;
  sessionId: string;
  tool: string;
  args: Record<string, unknown>;
  taintState: TaintState;
  taintSources: string[];
  verdict: PolicyVerdict;
  ruleId: string;
  reason: string;
  prevHash: string;
  hash: string;
}

export interface FlightLogVerificationResult {
  valid: boolean;
  filePath: string;
  totalEntries: number;
  latestHash: string;
  brokenAtLine?: number;
  expectedHash?: string;
  actualHash?: string;
  error?: string;
}
