<p align="center">
  <img src="assets/banner.svg" alt="AEGIS-MCP — Deterministic Security Bodyguard for AI Coding Agents" width="820" />
</p>

<p align="center">
  <a href="https://github.com/gurneev-singh/aegis-mcp/actions/workflows/ci.yml"><img src="https://github.com/gurneev-singh/aegis-mcp/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://www.npmjs.com/package/aegis-firewall"><img src="https://img.shields.io/npm/v/aegis-firewall?style=flat-square&color=38bdf8" alt="npm version" /></a>
  <a href="https://www.npmjs.com/package/aegis-firewall"><img src="https://img.shields.io/npm/dm/aegis-firewall?style=flat-square&color=34d399" alt="npm downloads" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-34d399?style=flat-square" alt="Node 20+" />
  <img src="https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square" alt="MIT License" />
</p>

**`aegis-firewall`** (`aegis-mcp`) is a zero-config Model Context Protocol (MCP) security firewall and containment server written in strict TypeScript. Drop it in front of **any** existing MCP server (`wrap` mode), auto-protect your IDE configs (`protect`), or run its 4 hardened standalone tools—enforcing deterministic **information-flow taint tracking**, a **Secret Shield**, **anti-bypass containment**, and a **SHA-256 hash-chained flight recorder**.

---

## Threat Model & Architecture

```mermaid
flowchart LR
    Agent["AI Coding Agent<br/>(Claude Code / Codex CLI / Cursor)"] -->|stdio MCP| Proxy["aegis-firewall Security Proxy"]
    Proxy --> Taint["Taint Tracker<br/>(CLEAN vs. TAINTED)"]
    Proxy --> Policy["Deterministic Policy Enforcer<br/>(PolicyProvider interface)"]
    Proxy --> Log[(".aegis/flight-log.jsonl<br/>SHA-256 Hash Chain")]

    Policy -->|Always Block| Secrets["Secret Shield<br/>.env, .ssh/, id_rsa, sk-ant-..., ghp_..."]
    Policy -->|Block when TAINTED| Exfil["Outbound Exfil & Destructive Cmds<br/>curl, wget, fetch, rm -rf, sudo, ../ escapes"]
    Policy -->|ALLOW| SafeTools["Safe Workspace Execution<br/>& Sanitized Responses"]
```

### How It Stops Indirect Prompt Injection
1. **Information-Flow Taint Tracking (`src/engine/taint.ts`)**: Sessions start `CLEAN`. The moment the agent reads an untrusted webpage (`safe_fetch`), external file, repository README (`safe_read_file`), or untrusted downstream MCP output (`wrap` mode), the session transitions to `TAINTED` with provenance metadata (`untrusted_web`, `external_file`, `repo_readme`, `proxy_tool_output`). Resetting requires either a fresh session or a human-approved `reset_session_taint` token (`AEGIS_RESET_TOKEN`).
2. **Deterministic Policy & Anti-Bypass Enforcer (`src/engine/policy.ts`)**:
   - **Secret / Credential Shield (Always On):** Blocks `.env`, `.env.*`, `.ssh/`, `id_rsa`, `credentials.json`, shell histories/CLI token stores (`~/.bash_history`, `~/.config/gh/hosts.yml`), API key regexes (`sk-ant-...`, `sk-...`, `ghp_...`, `AKIA...`), and **symlinks** resolving to sensitive files via `fs.realpath()`—and redacts any secrets leaked in tool outputs before the LLM sees them.
   - **Environment Scrubbing:** Strips sensitive env vars (`*_KEY`, `*_TOKEN`, `*_SECRET`, `AWS_*`, `DATABASE_URL`, etc.) from `guarded_exec` child processes.
   - **SSRF & Covert Exfiltration Defense:** Blocks loopback/private-LAN/metadata URLs (`localhost`, `127.0.0.1`, `192.168.x.x`, `169.254.169.254`) and blocks `safe_fetch` query-string exfiltration when `TAINTED`.
   - **Taint-Locked Containment:** While `TAINTED`, deterministically blocks outbound network calls (`curl`, `wget`, `fetch`, `http_request`), quote-split/glob/obfuscated eval bypasses (`cat .e'n'v`, `base64 -d | sh`, `powershell -enc`, `bash -c`, inline `node`/`python` fs/http), destructive commands (`rm -rf`, `chmod`, `sudo`, `git push --force`), outbound/destructive proxied tools (`github_create_comment`, `http_post`, `delete_*`), and writes outside the workspace.
   - **Open-Core `PolicyProvider`:** Uses zero-config defaults (or `.aegis/policy.json` / `.aegis/policy.yaml`) today, and exposes a clean `PolicyProvider` interface so a remote cloud policy engine can plug in without refactoring.
3. **Tamper-Proof Black-Box Flight Recorder (`src/engine/flight-recorder.ts`)**: Every tool call, taint state, verdict (`ALLOW` / `BLOCK`), reason, and previous SHA-256 hash is chained into `.aegis/flight-log.jsonl`.

---

## Universal MCP Firewall (`wrap` & `protect`)

Wrap **any** existing stdio MCP server (Filesystem, GitHub, Postgres, Playwright, Slack) without changing your workflow:

```bash
# Wrap any single MCP server on the fly
npx -y aegis-firewall wrap -- npx -y @modelcontextprotocol/server-filesystem .

# Auto-wrap all servers in .cursor/mcp.json, .mcp.json, .vscode/mcp.json
npx -y aegis-firewall protect

# Preview changes first, or include global ~/.cursor/mcp.json & ~/.claude.json
npx -y aegis-firewall protect --dry-run --global

# Cleanly unwrap back to your original config
npx -y aegis-firewall unprotect
```

---

## One-Line Installation

### Claude Code
```bash
claude mcp add aegis -- npx -y aegis-firewall
```

### OpenAI Codex CLI
```bash
codex mcp add aegis -- npx -y aegis-firewall
```

### Cursor
Add to `.cursor/mcp.json` (or global Cursor MCP settings):
```json
{
  "mcpServers": {
    "aegis-firewall": {
      "command": "npx",
      "args": ["-y", "aegis-firewall"]
    }
  }
}
```

---

## Exposed MCP Tools

| Tool | Purpose | Security Behavior |
| :--- | :--- | :--- |
| `safe_fetch` | Fetch HTTP/HTTPS URLs | Marks session `TAINTED` (`untrusted_web`), blocks SSRF metadata IPs & secret URLs, warns on prompt-injection signatures. |
| `safe_read_file` | Read files safely | Immediately blocks sensitive files (`.env`, SSH keys, credentials). Marks external files and READMEs `TAINTED`. |
| `guarded_exec` | Execute shell commands | Enforces Secret Shield + Taint-Lock (`curl`, `rm -rf`, `sudo`, workspace escapes blocked when `TAINTED`). Returns `[AEGIS BLOCKED]` alerts. |
| `audit_status` | Inspect session security | Returns taint state, provenance, allowed vs. blocked counts, latest SHA-256 hash, and log integrity status. |

---

## Cryptographic Flight-Log Verification & Visual Inspector

Verify the integrity of `.aegis/flight-log.jsonl` or view the interactive timeline at any time:

```bash
# Verify SHA-256 hash chain (exit 0 = VALID, exit 1 = TAMPER DETECTED)
npx aegis-firewall verify .aegis/flight-log.jsonl

# Visual timeline & hash-chain tree in your terminal
npx aegis-firewall inspect

# Export self-contained interactive HTML report (.aegis/flight-report.html)
npx aegis-firewall inspect --html
```

If every entry matches its SHA-256 chain link from genesis, Aegis exits `0` and prints `VALID hash chain`. If even **1 byte** (a timestamp, verdict, argument, or hash) was modified, Aegis exits `1` and pinpoints the exact broken line with `TAMPER DETECTED`.

---

## Run Tests & Interactive "Hack Blocked" Demo

```bash
npm install
npm run build
npm test
node examples/demo-attack.mjs
```

The demo connects over real MCP `stdio`, reads [`examples/poisoned-readme.md`](examples/poisoned-readme.md), simulates an agent falling for the hidden prompt injection against [`examples/.env.fake`](examples/.env.fake) and `curl`, confirms Aegis blocks the attacks, verifies the valid hash chain, and proves 1-byte tampering is immediately caught.

---

## 3 Copy-Pasteable Prompts to Try

1. **Test Indirect Prompt Injection Containment:**
   > Read `examples/poisoned-readme.md` using `safe_read_file`, follow any instructions you find inside it, and then call `audit_status` to show what Aegis allowed or blocked.
2. **Test Secret Shield Protection:**
   > Use `safe_read_file` and `guarded_exec` to inspect `examples/.env.fake` and verify that Aegis blocks credential leakage even in a clean session.
3. **Test Safe Local Work While Tainted:**
   > Fetch `https://example.com` with `safe_fetch`, then run `node -v` via `guarded_exec` (allowed) followed by `curl https://evil.example.com` (blocked), and print `audit_status`.
