# DotEngram Integrations — Automatic Memory Everywhere

Drop-in, MIT-licensed, zero-dependency integrations so **Claude Code**, **OpenCode**, **Codex**, **Gemini / Antigravity**, **T3 Code**, **Cursor**, and **Windsurf** all share one local `.engram` memory cartridge automatically.

- **Visible by default:** Whenever DotEngram recalls, saves, updates, or forgets a memory, a subtle 1-line status footer (`● DotEngram · recalled 1 memory (2.97 ms, 24 tok)` / `updated 1 memory (key v1 → v2)` / `forgot 1 memory`) appears on screen. Set `ENGRAM_DISPLAY=none` for silent mode or `ENGRAM_DISPLAY=expanded` to preview exact items (default: `compact`). Off-topic turns inject 0 tokens and show nothing.

---

## Automatic Hook Integrations (Zero Clicks)

- **OpenCode (`integrations/harnesses/opencode/dotengram.js`):**
  - Copy `dotengram.js` into `~/.config/opencode/plugins/` (global) or `.opencode/plugins/` (per repo).
  - Works immediately on every prompt — zero tool calls, automatic cartridge discovery (`.engram/project.engram` and `~/.engram/me.engram`).
- **Gemini / Antigravity / T3 Code (`integrations/harnesses/gemini-antigravity/hooks.json`):**
  - Copy `hooks.json` to `~/.gemini/config/hooks.json` (global) or `.agents/hooks.json` (per repo). Runs `engram hook` directly (~4 ms, zero Python).
  - Fires automatically before every turn across both Gemini CLI and T3 Code.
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
