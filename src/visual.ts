import fs from 'node:fs/promises';
import path from 'node:path';
import { verifyFlightLog } from './engine/flight-recorder.js';
import type {
  FlightLogEntry,
  FlightLogVerificationResult,
} from './engine/types.js';

export interface ParsedFlightLog {
  entries: FlightLogEntry[];
  verification: FlightLogVerificationResult;
}

export async function loadFlightLogForVisual(
  logPath: string,
): Promise<ParsedFlightLog> {
  const resolved = path.resolve(logPath);
  const verification = await verifyFlightLog(resolved);

  let raw = '';
  try {
    raw = await fs.readFile(resolved, 'utf8');
  } catch {
    return { entries: [], verification };
  }

  const entries: FlightLogEntry[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      entries.push(JSON.parse(trimmed) as FlightLogEntry);
    } catch {
      // Malformed line already flagged by verifyFlightLog
    }
  }

  return { entries, verification };
}

function summarizeArgs(args: Record<string, unknown>): string {
  const entries = Object.entries(args);
  if (entries.length === 0) return '(none)';
  const first = entries
    .map(([k, v]) => {
      const str = typeof v === 'string' ? v : JSON.stringify(v);
      const clipped = str.length > 68 ? `${str.slice(0, 65)}...` : str;
      return `${k}=${clipped}`;
    })
    .join(', ');
  return first;
}

export function renderTerminalDashboard(parsed: ParsedFlightLog): string {
  const { entries, verification } = parsed;
  const useColor = process.stdout.isTTY !== false;
  const c = useColor
    ? {
        reset: '\x1b[0m',
        bold: '\x1b[1m',
        dim: '\x1b[2m',
        red: '\x1b[31m',
        green: '\x1b[32m',
        yellow: '\x1b[33m',
        cyan: '\x1b[36m',
      }
    : {
        reset: '',
        bold: '',
        dim: '',
        red: '',
        green: '',
        yellow: '',
        cyan: '',
      };

  const allowed = entries.filter((e) => e.verdict === 'ALLOW').length;
  const blocked = entries.filter((e) => e.verdict === 'BLOCK').length;
  const latestTaint = entries[entries.length - 1]?.taintState ?? 'CLEAN';

  const statusBadge = verification.valid
    ? `${c.green}${c.bold}VALID HASH CHAIN${c.reset}`
    : `${c.red}${c.bold}TAMPER DETECTED (line ${String(verification.brokenAtLine ?? '?')})${c.reset}`;

  const taintBadge =
    latestTaint === 'TAINTED'
      ? `${c.yellow}${c.bold}TAINTED${c.reset}`
      : `${c.green}${c.bold}CLEAN${c.reset}`;

  const lines: string[] = [
    '',
    `${c.cyan}${c.bold}┌──────────────────────────────────────────────────────────────────────────┐${c.reset}`,
    `${c.cyan}${c.bold}│                  AEGIS-MCP SECURITY FLIGHT-LOG INSPECTOR                 │${c.reset}`,
    `${c.cyan}${c.bold}└──────────────────────────────────────────────────────────────────────────┘${c.reset}`,
    `  Log File:   ${verification.filePath}`,
    `  Integrity:  ${statusBadge}`,
    `  Taint Now:  ${taintBadge}   |   Allowed: ${c.green}${allowed}${c.reset}   |   Blocked: ${c.red}${blocked}${c.reset}   |   Total: ${entries.length}`,
    '',
  ];

  if (entries.length === 0) {
    lines.push(`  ${c.dim}No flight-log entries recorded yet.${c.reset}`, '');
    return lines.join('\n');
  }

  entries.forEach((entry, idx) => {
    const isBlock = entry.verdict === 'BLOCK';
    const verdictColor = isBlock ? c.red : c.green;
    const verdictLabel = isBlock ? 'BLOCKED' : 'ALLOWED';
    const taintColor = entry.taintState === 'TAINTED' ? c.yellow : c.green;
    const brokenHere =
      !verification.valid && verification.brokenAtLine === idx + 1;

    lines.push(
      `  ${verdictColor}${c.bold}[#${entry.seq}] ${verdictLabel}${c.reset}  ${c.bold}${entry.tool}${c.reset}  ${c.dim}(${entry.timestamp})${c.reset}${brokenHere ? `  ${c.red}${c.bold}<-- TAMPERED${c.reset}` : ''}`,
    );
    lines.push(`   ├─ Input:  ${summarizeArgs(entry.args)}`);
    lines.push(
      `   ├─ Taint:  ${taintColor}${entry.taintState}${c.reset}${entry.taintSources.length > 0 ? ` ${c.dim}[${entry.taintSources.join(', ')}]${c.reset}` : ''}`,
    );
    lines.push(`   ├─ Rule:   ${verdictColor}${entry.ruleId}${c.reset} — ${entry.reason}`);
    lines.push(
      `   └─ Chain:  ${c.dim}${entry.prevHash.slice(0, 10)}...${c.reset} ──► ${c.cyan}${entry.hash.slice(0, 10)}...${c.reset}`,
    );
    if (idx < entries.length - 1) {
      lines.push(`      ${c.dim}│${c.reset}`);
    }
  });

  lines.push('');
  return lines.join('\n');
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function renderHtmlDashboard(parsed: ParsedFlightLog): string {
  const { entries, verification } = parsed;
  const allowed = entries.filter((e) => e.verdict === 'ALLOW').length;
  const blocked = entries.filter((e) => e.verdict === 'BLOCK').length;
  const latestTaint = entries[entries.length - 1]?.taintState ?? 'CLEAN';

  const cardsHtml = entries
    .map((entry, idx) => {
      const isBlock = entry.verdict === 'BLOCK';
      const brokenHere =
        !verification.valid && verification.brokenAtLine === idx + 1;
      const cls = isBlock ? 'card block' : 'card allow';
      return `
      <div class="${cls}" data-verdict="${entry.verdict}">
        <div class="card-header">
          <div class="left">
            <span class="seq">#${entry.seq}</span>
            <span class="badge ${isBlock ? 'badge-block' : 'badge-allow'}">${isBlock ? 'BLOCKED' : 'ALLOWED'}</span>
            <span class="tool">${escapeHtml(entry.tool)}</span>
            <span class="taint ${entry.taintState === 'TAINTED' ? 'taint-bad' : 'taint-ok'}">${entry.taintState}</span>
            ${brokenHere ? '<span class="badge badge-block">TAMPERED LINE</span>' : ''}
          </div>
          <span class="time">${escapeHtml(entry.timestamp)}</span>
        </div>
        <div class="row"><strong>Input:</strong> <code>${escapeHtml(JSON.stringify(entry.args))}</code></div>
        <div class="row"><strong>Rule:</strong> <code>${escapeHtml(entry.ruleId)}</code> — ${escapeHtml(entry.reason)}</div>
        ${entry.taintSources.length > 0 ? `<div class="row"><strong>Taint Sources:</strong> <code>${escapeHtml(entry.taintSources.join(', '))}</code></div>` : ''}
        <div class="chain">
          <span>prev: <code>${entry.prevHash.slice(0, 16)}...</code></span>
          <span class="arrow">──►</span>
          <span>sha256: <code>${entry.hash.slice(0, 16)}...</code></span>
        </div>
      </div>`;
    })
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>aegis-mcp Security Flight Report</title>
  <style>
    :root { color-scheme: dark; --bg: #0b1017; --card: #121923; --border: #263142; --text: #e6edf3; --muted: #8b949e; --green: #34d399; --red: #f87171; --amber: #fbbf24; --cyan: #38bdf8; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 28px; }
    .wrap { max-width: 980px; margin: 0 auto; }
    .hero { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; border: 1px solid var(--border); background: var(--card); border-radius: 12px; padding: 20px 24px; margin-bottom: 20px; }
    .hero h1 { margin: 0 0 6px; font-size: 22px; color: var(--cyan); }
    .hero p { margin: 0; color: var(--muted); font-size: 13px; }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 20px; }
    .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
    .kpi .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }
    .kpi .val { font-size: 22px; font-weight: 700; margin-top: 6px; }
    .filters { display: flex; gap: 8px; margin-bottom: 16px; }
    button { background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 7px 14px; cursor: pointer; font-weight: 600; }
    button.active { border-color: var(--cyan); color: var(--cyan); }
    .timeline { display: flex; flex-direction: column; gap: 12px; }
    .card { background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--green); border-radius: 10px; padding: 14px 16px; }
    .card.block { border-left-color: var(--red); }
    .card-header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; }
    .left { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .seq { font-weight: 700; color: var(--muted); }
    .tool { font-weight: 700; font-size: 15px; }
    .time { font-size: 12px; color: var(--muted); }
    .badge, .taint { font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; }
    .badge-allow { background: rgba(52, 211, 153, 0.14); color: var(--green); }
    .badge-block { background: rgba(248, 113, 113, 0.16); color: var(--red); }
    .taint-ok { background: rgba(52, 211, 153, 0.12); color: var(--green); }
    .taint-bad { background: rgba(251, 191, 36, 0.16); color: var(--amber); }
    .row { font-size: 13px; margin: 5px 0; line-height: 1.45; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; background: rgba(255,255,255,0.05); padding: 2px 5px; border-radius: 4px; word-break: break-all; }
    .chain { margin-top: 10px; padding-top: 8px; border-top: 1px dashed var(--border); font-size: 12px; color: var(--muted); display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
    .arrow { color: var(--cyan); font-weight: 700; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <div>
        <h1>AEGIS-MCP Security Flight Report</h1>
        <p>${escapeHtml(verification.filePath)}</p>
      </div>
      <span class="badge ${verification.valid ? 'badge-allow' : 'badge-block'}">${verification.valid ? 'VALID SHA-256 HASH CHAIN' : 'TAMPER DETECTED'}</span>
    </div>
    <div class="kpis">
      <div class="kpi"><div class="label">Total Tool Calls</div><div class="val">${entries.length}</div></div>
      <div class="kpi"><div class="label">Allowed</div><div class="val" style="color:var(--green)">${allowed}</div></div>
      <div class="kpi"><div class="label">Attacks Blocked</div><div class="val" style="color:var(--red)">${blocked}</div></div>
      <div class="kpi"><div class="label">Session Taint</div><div class="val" style="color:${latestTaint === 'TAINTED' ? 'var(--amber)' : 'var(--green)'}">${latestTaint}</div></div>
    </div>
    <div class="filters">
      <button class="active" onclick="filterCards('ALL', this)">All (${entries.length})</button>
      <button onclick="filterCards('BLOCK', this)">Blocked (${blocked})</button>
      <button onclick="filterCards('ALLOW', this)">Allowed (${allowed})</button>
    </div>
    <div class="timeline" id="timeline">
      ${cardsHtml || '<div class="card">No entries recorded yet.</div>'}
    </div>
  </div>
  <script>
    function filterCards(mode, btn) {
      document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('.timeline .card').forEach(card => {
        card.style.display = (mode === 'ALL' || card.dataset.verdict === mode) ? '' : 'none';
      });
    }
  </script>
</body>
</html>
`;
}

export async function writeHtmlDashboard(
  logPath: string,
  outHtmlPath?: string,
): Promise<{ htmlPath: string; parsed: ParsedFlightLog }> {
  const parsed = await loadFlightLogForVisual(logPath);
  const resolvedOut = path.resolve(
    outHtmlPath ?? path.join(path.dirname(path.resolve(logPath)), 'flight-report.html'),
  );
  await fs.mkdir(path.dirname(resolvedOut), { recursive: true });
  await fs.writeFile(resolvedOut, renderHtmlDashboard(parsed), 'utf8');
  return { htmlPath: resolvedOut, parsed };
}
