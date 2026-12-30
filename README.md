```text
    _      _____    ____   ___   ____          __  __    ____   ____
   / \    | ____|  / ___| |_ _| / ___|        |  \/  |  / ___| |  _ \
  / _ \   |  _|   | |  _   | |  \___ \   ___  | |\/| | | |     | |_) |
 / ___ \  | |___  | |_| |  | |   ___) | |___| | |  | | | |___  |  __/
/_/   \_\ |_____|  \____| |___| |____/        |_|  |_|  \____| |_|

        Deterministic Security Bodyguard for AI Coding Agents
```

**`aegis-mcp`** is a zero-config Model Context Protocol (MCP) security proxy and containment server written in strict TypeScript. It sits between AI coding agents (Claude Code, Codex CLI, Cursor) and external tools, enforcing deterministic **information-flow taint tracking**, a **Secret Shield**, **taint-locked exfiltration & command containment**, and a **SHA-256 hash-chained flight recorder**.

---

## Threat Model & Architecture

```mermaid
flowchart LR
    Agent["AI Coding Agent<br/>(Claude Code / Codex CLI / Cursor)"] -->|stdio MCP| Proxy["aegis-mcp Security Proxy"]
    Proxy --> Taint["Taint Tracker<br/>(CLEAN vs. TAINTED)"]
    Proxy --> Policy["Deterministic Policy Enforcer<br/>(PolicyProvider interface)"]
    Proxy --> Log[(".aegis/flight-log.jsonl<br/>SHA-256 Hash Chain")]

    Policy -->|Always Block| Secrets["Secret Shield<br/>.env, .ssh/, id_rsa, sk-ant-..., ghp_..."]
    Policy -->|Block when TAINTED| Exfil["Outbound Exfil & Destructive Cmds<br/>curl, wget, fetch, rm -rf, sudo, ../ escapes"]
    Policy -->|ALLOW| SafeTools["Safe Workspace Execution<br/>& Sanitized Responses"]
```

### How It Stops Indirect Prompt Injection
1. **Information-Flow Taint Tracking (`src/engine/taint.ts`)**: Sessions start `CLEAN`. The moment the agent reads an untrusted webpage (`safe_fetch`), external file, or repository README (`safe_read_file`), the session transitions to `TAINTED` with provenance metadata (`untrusted_web`, `external_file`, `repo_readme`). Resetting requires either a fresh session or a human-approved `reset_session_taint` token (`AEGIS_RESET_TOKEN`).
2. **Deterministic Policy Enforcer (`src/engine/policy.ts`)**:
   - **Secret / Credential Shield (Always On):** Blocks `.env`, `.env.*`, `.ssh/`, `id_rsa`, `credentials.json`, and API key regexes (`sk-ant-...`, `sk-...`, `ghp_...`, `AKIA...`) regardless of taint state.
   - **Taint-Locked Containment:** While `TAINTED`, deterministically blocks outbound network calls (`curl`, `wget`, `fetch`, `http_request`), destructive shell commands (`rm -rf`, `chmod`, `sudo`, `git push --force`), and writes outside the workspace—even if the LLM was hijacked by hidden instructions.
   - **Open-Core `PolicyProvider`:** Uses zero-config defaults (or `.aegis/policy.json` / `.aegis/policy.yaml`) today, and exposes a clean `PolicyProvider` interface so a remote cloud policy engine can plug in without refactoring.
3. **Tamper-Proof Black-Box Flight Recorder (`src/engine/flight-recorder.ts`)**: Every tool call, taint state, verdict (`ALLOW` / `BLOCK`), reason, and previous SHA-256 hash is chained into `.aegis/flight-log.jsonl`.

---

## One-Line Installation

### Claude Code
```bash
claude mcp add aegis -- npx -y aegis-mcp
```

### OpenAI Codex CLI
```bash
codex mcp add aegis -- npx -y aegis-mcp
```

### Cursor
Add to `.cursor/mcp.json` (or global Cursor MCP settings):
```json
{
  "mcpServers": {
    "aegis-mcp": {
      "command": "npx",
      "args": ["-y", "aegis-mcp"]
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

## Cryptographic Flight-Log Verification

Verify the integrity of `.aegis/flight-log.jsonl` at any time:

```bash
npx aegis-mcp verify .aegis/flight-log.jsonl
```

If every entry matches its SHA-256 chain link from genesis, Aegis exits `0` and prints `VALID hash chain`. If even **1 byte** (a timestamp, verdict, argument, or hash) was modified, Aegis exits `1` and pinpoints the exact broken line with `TAMPER DETECTED`.

---

## Run the Interactive "Hack Blocked" Demo

```bash
npm install
npm run build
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
