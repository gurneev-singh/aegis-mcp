export { createAegisServer } from './server.js';
export type { AegisContext, AegisServerOptions } from './server.js';

export { runWrapProxy } from './proxy.js';
export type { WrapProxyOptions } from './proxy.js';

export {
  discoverConfigFiles,
  isWrappedEntry,
  protectConfigs,
  unprotectConfigs,
  unwrapServerEntry,
  wrapServerEntry,
} from './protect.js';
export type {
  McpConfigDocument,
  McpServerConfigEntry,
  ProtectFileReport,
  ProtectOptions,
  ProtectSummary,
} from './protect.js';

export {
  loadFlightLogForVisual,
  renderHtmlDashboard,
  renderTerminalDashboard,
  writeHtmlDashboard,
} from './visual.js';
export type { ParsedFlightLog } from './visual.js';

export { TaintTracker } from './engine/taint.js';
export type { TaintResetResult, TaintTrackerOptions } from './engine/taint.js';

export {
  DEFAULT_POLICY_CONFIG,
  LocalPolicyProvider,
  PolicyEnforcer,
  isPathInsideWorkspace,
  resolveCanonicalPath,
  sanitizeChildEnv,
  scanForPromptInjection,
} from './engine/policy.js';

export {
  FlightRecorder,
  GENESIS_HASH,
  computeEntryHash,
  verifyFlightLog,
} from './engine/flight-recorder.js';
export type { FlightRecorderStatus, RecordEventInput } from './engine/flight-recorder.js';

export type {
  FlightLogEntry,
  FlightLogVerificationResult,
  InjectionMatch,
  InjectionScanResult,
  PolicyDecision,
  PolicyEvaluationContext,
  PolicyProvider,
  PolicyRuleConfig,
  PolicyVerdict,
  TaintProvenance,
  TaintSnapshot,
  TaintSourceType,
  TaintState,
  ToolActionType,
} from './engine/types.js';
