# DotEngram Integrations — Shared Local Memory Everywhere

Drop-in, Apache-2.0-licensed, zero-dependency integrations so **Claude Code**, **Codex**, **OpenCode**, **Gemini / Antigravity**, **T3 Code**, **Cursor**, and **Windsurf** share one local `.dotengram` memory system (dual-layer personal + project memory) automatically across repositories and git worktrees, with optional opt-in cross-agent session handoff.

---

## One-Command Automatic Setup (`install.sh`)

```bash
curl -fsSL https://dotengram.com/install.sh | sh
```

In interactive terminals, the slim POSIX `install.sh` downloads the SHA-256-verified binary and hands off to compiled Pure-Rust `dotengram connect` (zero Python or shell-embedded JS). Both preview detected tools read-only (`[Enter] install  [c] customize  [q] quit`) before touching any file and cancel with `0` files written on `q` or Ctrl-D; in non-interactive/CI shells AI tool config edits are skipped unless `--yes` or `--connect` is passed. By default, when approved, it connects **shared memory only** (prompt recall hook + MCP where supported) and writes a `*.dotengram.bak` backup before editing any JSON, TOML, or OpenCode plugin file. It does **not** install `Stop` or `SessionStart` hooks or read external session logs unless you opt in via Custom or `--with-handoff`:

| Tool | Config Files Wired | Default Shared Memory | With `--with-handoff` (Opt-In) |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `~/.claude/settings.json`, `~/.claude.json` | `UserPromptSubmit` (`dotengram hook --agent claude-code`) + `mcpServers.dotengram` (`dotengram mcp`) | Also adds `SessionStart`, `Stop` + `dotengram handoff enable` |
| **Codex CLI** | `~/.codex/hooks.json`, `~/.codex/config.toml` | `UserPromptSubmit` (`dotengram hook --agent codex`) + `[mcp_servers.dotengram]` (`dotengram mcp`) | Also adds `SessionStart`, `Stop` + `dotengram handoff enable` |
| **OpenCode v1.x** | `~/.config/opencode/plugins/dotengram.js` | Auto-fire v1 plugin (`dotengram hook --agent opencode`) | Respects `dotengram handoff enable` / `DOTENGRAM_HANDOFF=1` |
| **OpenCode v2.x** | `~/.config/opencode/plugins/dotengram/` | Auto-fire v2 plugin (`dotengram.js` + `package.json`, `dotengram hook --agent opencode`) | Respects `dotengram handoff enable` / `DOTENGRAM_HANDOFF=1` |
| **Gemini CLI** | `~/.gemini/settings.json` | `BeforeAgent` (`dotengram hook --agent gemini`) | Respects `dotengram handoff enable` / `DOTENGRAM_HANDOFF=1` |
| **Gemini / T3 Code** | `~/.gemini/config/hooks.json` | `PreInvocation` (`dotengram hook`) | Respects `dotengram handoff enable` / `DOTENGRAM_HANDOFF=1` |
| **Cursor** | `~/.cursor/mcp.json` | `mcpServers.dotengram` (`dotengram mcp`) | Manual `dotengram_save` / `dotengram_resume` MCP tools |

Useful installer & `dotengram connect` / `dotengram disconnect` flags:
- `--custom` — open interactive customization prompts (language model, individual tools, persistent auto-save on/off, and opt-in handoff).
- `-y, --yes` — non-interactive install accepting defaults (plus any explicit flags).
- `--connect-only` — wire hooks and MCP for detected tools without re-downloading the binary or model.
- `--no-auto-save` — persist auto-save off (`~/.dotengram/auto_save = 0`, same as `dotengram auto-save disable`) so prompts nudge instead of writing silently.
- `--with-handoff` — opt in to automatic cross-agent rolling handoff (wires `Stop`/`SessionStart` hooks and runs `dotengram handoff enable`).
- `--no-hooks` — install the `dotengram` binary without touching any AI tool configuration files.
- `--uninstall-hooks` — cleanly remove all DotEngram hooks (including any opt-in `Stop`/`SessionStart` hooks), MCP entries, plugins, and the handoff toggle while leaving all other tool settings intact.

---

## Dual-Layer Memory, Worktrees & Optional Session Handoff

- **Dual-Layer Personal + Project Memory (Always On):**
  - Personal preferences live in `~/.dotengram/me.dotengram` and follow you across every repository and tool; project rules live in `~/.dotengram/projects/<repo_sha256>/project.dotengram` (or an explicitly mounted `.dotengram` cartridge).
  - `dotengram hook`, `dotengram enrich`, `dotengram enrich --adaptive-k`, and MCP `dotengram_enrich` always query both the active project/mounted cartridge and `~/.dotengram/me.dotengram` (when present and distinct), merging and deduplicating results under the token budget with `[⚠️ conflict]` badges and bundle-level sanitization.
- **Automatic Git Worktree Sharing (Always On):**
  - Linked git worktrees (`.git` gitfile with `commondir` / `.../.git/worktrees/<name>`) resolve to the common repository root when computing the project memory ID, so running Codex and Claude Code in separate git worktrees of the same repo shares project rules automatically (while keeping separate nested repositories isolated).
- **Session Handoff (On-Demand Anytime; Automatic Rolling Handoff Strictly Opt-In):**
  - **On-demand (always available):** Run `dotengram save` / `dotengram resume` (CLI or MCP `dotengram_save` / `dotengram_resume`) whenever you want a compact session snapshot without enabling background hooks or transcript scanning.
  - **Automatic rolling handoff (OFF by default):** Enable explicitly via `install.sh --with-handoff`, `dotengram handoff enable`, or `DOTENGRAM_HANDOFF=1` (disable anytime via `dotengram handoff disable` or `DOTENGRAM_HANDOFF=0`; check status via `dotengram handoff status` or `dotengram doctor`).
  - When opted in, `Stop` hooks (plus bounded local fallback scanning `~/.codex/sessions/` and `~/.claude/projects/` on mid-turn crash) maintain an ephemeral checkpoint (`~/.dotengram/projects/<repo_sha256>/handoff.json`, 24h TTL via `DOTENGRAM_HANDOFF_TTL`, `<= 250` tokens, secret-redacted and `security.rs`-sanitized fail-closed) and inject it once on `SessionStart` or first prompt after switching agents (`● DotEngram · handed off from Codex (2m ago · 142 tok)`). Fresh threads stay clean by default and external session transcripts are never read unless opted in.

---

## Memory activity

The engine sends status separately from model context. A recall confirms retrieval, not whether the model used a rule. The token estimate covers recalled or handed-off text. Clients control placement and may hide notices, especially in headless mode.

- Claude Code, Codex, and Gemini CLI receive a native `systemMessage` (including handoff notices such as `● DotEngram · handed off from Codex (2m ago · 142 tok)`). The legacy PreInvocation protocol uses `metadata.user_markdown`.
- OpenCode v2 displays an inline transcript indicator (`◈ DotEngram · recalled ...` or `◈ DotEngram · handed off from ...`) and a session-scoped toast for save-only turns.
- MCP tools return activity in `_meta["dotengram.com/activity"]` alongside the ordinary tool result. Clients can render this metadata or ignore it. Automatic retrieval does not require an extra tool call.

Use `DOTENGRAM_DISPLAY=compact` (default), `expanded` (show recalled/saved preview lines), or `none` (no notices). `DOTENGRAM_VISIBILITY` takes precedence. Disable automatic saves persistently with `dotengram auto-save disable` (or per-shell with `DOTENGRAM_AUTO_SAVE=0`), or opt in to automatic rolling handoffs with `dotengram handoff enable` (or `DOTENGRAM_HANDOFF=1`). Display settings never change the memory text passed to the model.

For an optional local event stream, set `DOTENGRAM_ACTIVITY_LOG` to a writable file path before starting the client. The parent directory must exist. One JSON line records each `memory.recalled`, `memory.saved`, `memory.updated`, `memory.forgotten`, and (when opted in) `handoff.captured` / `handoff.resumed` event. Logging is independent of display mode and off by default. Records omit prompts and memory bodies but can include sensitive keys. Protect and rotate the file locally. Forgetting a key does not erase historical log entries.

---

## Manual Harness Configuration

If you prefer manual setup instead of `install.sh` / `--connect-only`:

- **Claude Code (`integrations/harnesses/claude-code/`):**
  - Merge `settings.hooks.json` into `~/.claude/settings.json` (or `.claude/settings.json`) to wire `UserPromptSubmit` to `dotengram hook --agent claude-code` (add `SessionStart` and `Stop` + run `dotengram handoff enable` only if you want opt-in automatic rolling handoff).
  - Add `"dotengram": { "command": "dotengram", "args": ["mcp"] }` under `"mcpServers"` in `~/.claude.json` for direct MCP tools (`dotengram_enrich`, `dotengram_remember`, `dotengram_forget`, `dotengram_save`, `dotengram_resume`).
  - Optionally copy `commands/dotengram-save.md` & `commands/dotengram-resume.md` into `.claude/commands/` for `/dotengram-save` & `/dotengram-resume`.
- **OpenAI Codex CLI (`integrations/harnesses/codex/hooks.json`):**
  - Copy `hooks.json` to `~/.codex/hooks.json` (`UserPromptSubmit` → `dotengram hook --agent codex`, ~4 ms, zero Python; add `SessionStart`/`Stop` + `dotengram handoff enable` only if opting in to automatic handoff).
  - Add `[mcp_servers.dotengram]` (`command = "dotengram"`, `args = ["mcp"]`) to `~/.codex/config.toml`.
  - **One-time safe approval:** Open `codex`, run `/hooks` once to approve `~/.codex/hooks.json`, and exit. After that, Codex auto-fires DotEngram in normal safe mode (including inside T3 Code Codex threads).
- **OpenCode (`integrations/harnesses/opencode/`):**
  - **OpenCode v1.x:** Copy `dotengram-v1.js` to `~/.config/opencode/plugins/dotengram.js`.
  - **OpenCode v2.x:** Copy `dotengram.js` and `package.json` to `~/.config/opencode/plugins/dotengram/` and remove any legacy top-level `plugins/dotengram.js` to avoid duplicate hooks. Restart OpenCode. (`dotengram connect` detects your OpenCode major version automatically.)
- **Gemini CLI (`integrations/harnesses/gemini-cli/settings.json`):**
  - Merge `integrations/harnesses/gemini-cli/settings.json` into `~/.gemini/settings.json` (`BeforeAgent` → `dotengram hook --agent gemini`).
- **PreInvocation clients (`integrations/harnesses/gemini-antigravity/hooks.json`):**
  - Use `integrations/harnesses/gemini-antigravity/hooks.json` with clients that load `~/.gemini/config/hooks.json`.
- **Cursor / Windsurf (`integrations/harnesses/cursor-windsurf/mcp.json`):**
  - Drop into `~/.cursor/mcp.json` (or `.cursor/mcp.json`) for local stdio MCP (`dotengram mcp`).
- **Git `post-commit` Hook (`integrations/harnesses/git-hooks/post-commit`, optional manual template — syntax-checked in CI):**
  - Keeps your repository map and `.dotengram/project.dotengram` fresh on every commit.

---

## Programmatic SDKs (In-Repo Source Modules — Not Yet Published on PyPI/npm)

- **Python (`sdk/python/engram.py`, `integrations/python/engram_sdk.py` — runtime-tested in CI):** Zero-dependency Python wrappers for local recall, multi-cartridge sharing, and CLI helpers (`setup`, `remember`, `forget`, `save`, `resume`, `export`, `merge`).
- **Node.js (`integrations/node/engram.mjs` — runtime-tested in CI):** Zero-dependency ES module (`Node >= 18`) with both `EngramCLI` and a local stdio MCP client (`EngramMcpClient`).
