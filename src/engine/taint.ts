import crypto from 'node:crypto';
import type {
  TaintProvenance,
  TaintSnapshot,
  TaintSourceType,
  TaintState,
} from './types.js';

export interface TaintTrackerOptions {
  /**
   * Optional human-approval PIN or token required to reset session taint.
   * Defaults to process.env.AEGIS_RESET_TOKEN, or an unguessable per-session
   * cryptographic token if unset.
   */
  resetToken?: string;
}

export interface TaintResetResult {
  ok: boolean;
  state: TaintState;
  reason: string;
}

/**
 * Tracks information-flow taint state (CLEAN vs. TAINTED) and provenance
 * for an Aegis MCP session. Once untrusted external content enters the
 * context, the session stays TAINTED unless explicitly reset with a valid
 * human-approved token or a fresh session is started.
 */
export class TaintTracker {
  private state: TaintState = 'CLEAN';
  private readonly provenance: TaintProvenance[] = [];
  private readonly resetToken: string;

  constructor(options: TaintTrackerOptions = {}) {
    const envToken = process.env['AEGIS_RESET_TOKEN']?.trim();
    this.resetToken =
      options.resetToken && options.resetToken.trim().length > 0
        ? options.resetToken.trim()
        : envToken && envToken.length > 0
          ? envToken
          : crypto.randomBytes(24).toString('hex');
  }

  public getState(): TaintState {
    return this.state;
  }

  public isTainted(): boolean {
    return this.state === 'TAINTED';
  }

  public getProvenance(): readonly TaintProvenance[] {
    return [...this.provenance];
  }

  public getSourceList(): string[] {
    return this.provenance.map((entry) => `${entry.sourceType}:${entry.source}`);
  }

  public getSnapshot(): TaintSnapshot {
    return {
      state: this.state,
      provenanceCount: this.provenance.length,
      provenance: [...this.provenance],
    };
  }

  /**
   * Transitions the session to TAINTED and records provenance.
   */
  public markTainted(
    sourceType: TaintSourceType,
    source: string,
    reason: string,
  ): TaintSnapshot {
    this.state = 'TAINTED';
    this.provenance.push({
      sourceType,
      source,
      timestamp: new Date().toISOString(),
      reason,
    });
    return this.getSnapshot();
  }

  /**
   * Explicitly resets session taint only when supplied with the matching
   * human-approved local PIN/token (constant-time comparison).
   */
  public reset_session_taint(pinOrToken: string): TaintResetResult {
    if (!pinOrToken || pinOrToken.length === 0) {
      return {
        ok: false,
        state: this.state,
        reason: 'Missing human-approval reset PIN/token.',
      };
    }

    const providedBuf = Buffer.from(pinOrToken, 'utf8');
    const expectedBuf = Buffer.from(this.resetToken, 'utf8');

    const lengthsMatch = providedBuf.length === expectedBuf.length;
    const matched =
      lengthsMatch && crypto.timingSafeEqual(providedBuf, expectedBuf);

    if (!matched) {
      return {
        ok: false,
        state: this.state,
        reason: 'Invalid reset PIN/token; session remains in its current taint state.',
      };
    }

    this.state = 'CLEAN';
    this.provenance.length = 0;
    return {
      ok: true,
      state: this.state,
      reason: 'Session taint reset to CLEAN after human-approved token verification.',
    };
  }
}
