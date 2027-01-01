# DotEngram Integrations — Automatic Memory Everywhere

Drop-in, MIT-licensed, zero-dependency integrations so **Claude Code**, **OpenCode**, **Codex**, **Gemini / Antigravity**, **T3 Code**, **Cursor**, and **Windsurf** all share one local `.engram` memory cartridge automatically.

## Memory activity

The engine sends status separately from model context. A recall confirms retrieval, not whether the model used a rule. The token estimate covers recalled text. Clients control placement and may hide notices, especially in headless mode.

- Claude Code, Codex and Gemini CLI receive a native `systemMessage`. The legacy PreInvocation protocol uses `metadata.user_markdown`.
- OpenCode v2 displays an inline transcript indicator (`◈ DotEngram · recalled ...`) for recalled memories and a session-scoped toast for save-only turns.
- MCP tools return activity in `_meta["dotengram.com/activity"]` alongside the ordinary tool result. Clients can render this metadata or ignore it. Automatic retrieval does not require an extra tool call.

Use `ENGRAM_DISPLAY=compact` (default), `expanded` (show recalled/saved memory text), or `none` (no notices). `ENGRAM_VISIBILITY` takes precedence. These settings never change the memory text passed to the model.

For an optional local event stream, set `ENGRAM_ACTIVITY_LOG` to a writable file path before starting the client. The parent directory must exist. One JSON line records each `memory.recalled`, `memory.saved`, `memory.updated` or `memory.forgotten` event. Logging is independent of display mode and off by default. Records omit prompts and memory bodies but can include sensitive keys. Protect and rotate the file locally. Forgetting a key does not erase historical log entries.

---

## Automatic Hook Integrations (Zero Clicks)

- **OpenCode v2** — Copy the contents of `integrations/harnesses/opencode/`, including `package.json`, to `~/.config/opencode/plugins/dotengram/`. Remove the old standalone `plugins/dotengram.js` to avoid duplicate hooks. Restart OpenCode.
- **Gemini CLI** — Merge `integrations/harnesses/gemini-cli/settings.json` into `~/.gemini/settings.json`. This uses the BeforeAgent event.
- **PreInvocation clients** — Use `integrations/harnesses/gemini-antigravity/hooks.json` with clients that load `~/.gemini/config/hooks.json`.
- **OpenAI Codex CLI (`integrations/harnesses/codex/hooks.json`):**
  - Copy `hooks.json` to `~/.codex/hooks.json`. Runs `engram hook` directly (~4 ms, zero Python).
  - **One-time safe approval:** Open `codex`, run `/hooks` once to approve your `~/.codex/hooks.json`, and exit. After that, Codex auto-fires DotEngram in normal safe mode (including inside T3 Code Codex threads).
- **Claude Code (`integrations/harnesses/claude-code/`):**
  - Copy `settings.hooks.json` hooks into `.claude/settings.json` (`UserPromptSubmit` → `engram hook`, `Stop` → `engram capture-hook`).
  - Copy `commands/engram-save.md` & `commands/engram-resume.md` into `.claude/commands/` for `/engram-save` & `/engram-resume`.
- **Cursor / Windsurf (`integrations/harnesses/cursor-windsurf/mcp.json`):**
  - Drop into `.cursor/mcp.json` for local stdio MCP (optionally add `"--model", ".engram/engram-1.engram.model"` for local neural recall).
- **Git `post-commit` Hook (`integrations/harnesses/git-hooks/post-commit`):**
  - Keeps your repository map and `.engram/project.engram` fresh on every commit.

---

## Programmatic SDKs

- **Python (`integrations/python/engram_sdk.py`, PyPI: `dotengram`):** Zero-dependency Python wrapper for local in-process recall, multi-cartridge sharing, and CLI helpers (`setup`, `remember`, `forget`, `save`, `resume`, `export`, `merge`).
- **Node.js (`integrations/node/engram.mjs`, npm: `dotengram`):** Zero-dependency ES module (`Node >= 18`) with both `EngramCLI` and a local stdio MCP client (`EngramMcpClient`).
