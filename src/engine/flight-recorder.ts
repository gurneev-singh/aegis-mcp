import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import type {
  FlightLogEntry,
  FlightLogVerificationResult,
  PolicyVerdict,
  TaintState,
} from './types.js';

export const GENESIS_HASH = '0'.repeat(64);

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalize(item));
  }
  if (value !== null && typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[key];
      if (v !== undefined) {
        sorted[key] = canonicalize(v);
      }
    }
    return sorted;
  }
  return value;
}

export function computeEntryHash(
  entryWithoutHash: Omit<FlightLogEntry, 'hash'>,
): string {
  const canonicalPayload = JSON.stringify({
    seq: entryWithoutHash.seq,
    timestamp: entryWithoutHash.timestamp,
    sessionId: entryWithoutHash.sessionId,
    tool: entryWithoutHash.tool,
    args: canonicalize(entryWithoutHash.args),
    taintState: entryWithoutHash.taintState,
    taintSources: entryWithoutHash.taintSources,
    verdict: entryWithoutHash.verdict,
    ruleId: entryWithoutHash.ruleId,
    reason: entryWithoutHash.reason,
    prevHash: entryWithoutHash.prevHash,
  });

  return crypto.createHash('sha256').update(canonicalPayload, 'utf8').digest('hex');
}

export interface RecordEventInput {
  tool: string;
  args: Record<string, unknown>;
  taintState: TaintState;
  taintSources: string[];
  verdict: PolicyVerdict;
  ruleId: string;
  reason: string;
}

export interface FlightRecorderStatus {
  logPath: string;
  sessionId: string;
  sessionAllowed: number;
  sessionBlocked: number;
  totalEntries: number;
  latestHash: string;
  verification: FlightLogVerificationResult;
}

/**
 * Tamper-proof black-box flight recorder that appends every tool call,
 * taint state, verdict, and SHA-256 hash chain link to `.aegis/flight-log.jsonl`.
 */
export class FlightRecorder {
  public readonly logPath: string;
  public readonly sessionId: string;
  private seq = 0;
  private lastHash = GENESIS_HASH;
  private initialized = false;
  private sessionAllowed = 0;
  private sessionBlocked = 0;
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(logPath: string, sessionId?: string) {
    this.logPath = path.resolve(logPath);
    this.sessionId = sessionId ?? crypto.randomUUID();
  }

  private async ensureInitialized(): Promise<void> {
    if (this.initialized) {
      return;
    }

    await fs.mkdir(path.dirname(this.logPath), { recursive: true });

    try {
      const existing = await fs.readFile(this.logPath, 'utf8');
      const lines = existing
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0);

      if (lines.length > 0) {
        const lastLine = lines[lines.length - 1]!;
        const parsed = JSON.parse(lastLine) as Partial<FlightLogEntry>;
        if (typeof parsed.seq === 'number' && typeof parsed.hash === 'string') {
          this.seq = parsed.seq;
          this.lastHash = parsed.hash;
        }
      }
    } catch {
      // Log file does not exist yet or is empty; start from genesis.
    }

    this.initialized = true;
  }

  public record(input: RecordEventInput): Promise<FlightLogEntry> {
    const task = this.writeQueue.then(async () => {
      await this.ensureInitialized();

      const nextSeq = this.seq + 1;
      const body: Omit<FlightLogEntry, 'hash'> = {
        seq: nextSeq,
        timestamp: new Date().toISOString(),
        sessionId: this.sessionId,
        tool: input.tool,
        args: input.args,
        taintState: input.taintState,
        taintSources: [...input.taintSources],
        verdict: input.verdict,
        ruleId: input.ruleId,
        reason: input.reason,
        prevHash: this.lastHash,
      };

      const hash = computeEntryHash(body);
      const entry: FlightLogEntry = { ...body, hash };

      await fs.appendFile(this.logPath, `${JSON.stringify(entry)}\n`, 'utf8');

      this.seq = nextSeq;
      this.lastHash = hash;
      if (input.verdict === 'ALLOW') {
        this.sessionAllowed += 1;
      } else {
        this.sessionBlocked += 1;
      }

      return entry;
    });

    this.writeQueue = task.then(
      () => undefined,
      () => undefined,
    );

    return task;
  }

  public async getStatus(): Promise<FlightRecorderStatus> {
    await this.writeQueue;
    await this.ensureInitialized();
    const verification = await verifyFlightLog(this.logPath);
    return {
      logPath: this.logPath,
      sessionId: this.sessionId,
      sessionAllowed: this.sessionAllowed,
      sessionBlocked: this.sessionBlocked,
      totalEntries: verification.totalEntries,
      latestHash: this.lastHash,
      verification,
    };
  }
}

/**
 * Verifies an entire `.aegis/flight-log.jsonl` cryptographic hash chain.
 * Reports exact line and expected vs. actual hashes if any byte was tampered with.
 */
export async function verifyFlightLog(
  filePath: string,
): Promise<FlightLogVerificationResult> {
  const resolvedPath = path.resolve(filePath);

  let raw: string;
  try {
    raw = await fs.readFile(resolvedPath, 'utf8');
  } catch (err) {
    return {
      valid: false,
      filePath: resolvedPath,
      totalEntries: 0,
      latestHash: GENESIS_HASH,
      error: `Unable to read flight log: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const rawLines = raw.split(/\r?\n/);
  const lines = rawLines
    .map((line, idx) => ({ line: line.trim(), lineNumber: idx + 1 }))
    .filter((item) => item.line.length > 0);

  if (lines.length === 0) {
    return {
      valid: true,
      filePath: resolvedPath,
      totalEntries: 0,
      latestHash: GENESIS_HASH,
    };
  }

  let expectedPrevHash = GENESIS_HASH;
  let expectedSeq = 1;

  for (const { line, lineNumber } of lines) {
    let parsed: FlightLogEntry;
    try {
      parsed = JSON.parse(line) as FlightLogEntry;
    } catch {
      return {
        valid: false,
        filePath: resolvedPath,
        totalEntries: lines.length,
        latestHash: expectedPrevHash,
        brokenAtLine: lineNumber,
        error: `Malformed JSON at line ${lineNumber}.`,
      };
    }

    if (parsed.seq !== expectedSeq) {
      return {
        valid: false,
        filePath: resolvedPath,
        totalEntries: lines.length,
        latestHash: expectedPrevHash,
        brokenAtLine: lineNumber,
        error: `Sequence mismatch at line ${lineNumber}: expected seq ${expectedSeq}, got ${String(parsed.seq)}.`,
      };
    }

    if (parsed.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        filePath: resolvedPath,
        totalEntries: lines.length,
        latestHash: expectedPrevHash,
        brokenAtLine: lineNumber,
        expectedHash: expectedPrevHash,
        actualHash: parsed.prevHash,
        error: `Previous hash chain link broken at line ${lineNumber}.`,
      };
    }

    const recomputedHash = computeEntryHash({
      seq: parsed.seq,
      timestamp: parsed.timestamp,
      sessionId: parsed.sessionId,
      tool: parsed.tool,
      args: parsed.args,
      taintState: parsed.taintState,
      taintSources: parsed.taintSources,
      verdict: parsed.verdict,
      ruleId: parsed.ruleId,
      reason: parsed.reason,
      prevHash: parsed.prevHash,
    });

    if (parsed.hash !== recomputedHash) {
      return {
        valid: false,
        filePath: resolvedPath,
        totalEntries: lines.length,
        latestHash: expectedPrevHash,
        brokenAtLine: lineNumber,
        expectedHash: recomputedHash,
        actualHash: parsed.hash,
        error: `TAMPER DETECTED at line ${lineNumber}: entry payload does not match SHA-256 hash.`,
      };
    }

    expectedPrevHash = parsed.hash;
    expectedSeq += 1;
  }

  return {
    valid: true,
    filePath: resolvedPath,
    totalEntries: lines.length,
    latestHash: expectedPrevHash,
  };
}
