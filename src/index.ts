export { createAegisServer } from './server.js';
export type { AegisContext, AegisServerOptions } from './server.js';

export { TaintTracker } from './engine/taint.js';
export type { TaintResetResult, TaintTrackerOptions } from './engine/taint.js';

export {
  DEFAULT_POLICY_CONFIG,
  LocalPolicyProvider,
  PolicyEnforcer,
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
