# Drop-In Multi-Agent Harnesses (`.engram` Zero-Daemon Integration)

`.engram` integrates with every major AI coding and enterprise agent using **official hooks and local stdio JSON-RPC 2.0 MCP** — zero background daemon, zero MITM proxy, zero API keys required.

| Agent | Files to Copy | Mode |
| :--- | :--- | :--- |
| **Claude Code** | `claude_code/settings.json` -> `.claude/settings.json`<br>`claude_code/mcp.json` -> `.mcp.json`<br>`claude_code/commands/{save,resume}.md` -> `.claude/commands/` | Automatic `UserPromptSubmit` (`dotengram hook`, `~4–5 ms`) + passive `Stop` (`dotengram capture-hook`) + `/save` & `/resume` slash commands + 5-tool stdio MCP |
| **OpenCode** | `opencode/opencode.json` -> `opencode.json` | Local stdio MCP + passive `Stop` hook + `/save` & `/resume` workflow |
| **Codex CLI** | `codex_cli/AGENTS.md` -> `AGENTS.md`<br>`codex_cli/mcp_config.toml` -> `~/.codex/config.toml` | Lean 15-line `AGENTS.md` shim (`save`/`resume` aware) + local stdio MCP |
| **Cursor / Windsurf** | `cursor_windsurf/mcp.json` -> `.cursor/mcp.json`<br>`cursor_windsurf/.cursorrules` -> `.cursorrules` | Lean 15-line `.cursorrules` shim (`save`/`resume` aware) + local stdio MCP |
| **Any Generic MCP Host** | Spawn `dotengram mcp .dotengram/blocks.jsonl .dotengram/project.engram` over stdio | JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`) |

### Supported MCP Tools (`dotengram mcp`)
1. **`dotengram_remember`**: `{key, text, valid_from?, valid_until?, scope_tags?}` — atomic `v1 -> v2` supersede + prompt-injection & split-rule collusion guard (`src/security.rs`) + Zone-1 `[⚠️ conflict]` check.
2. **`dotengram_enrich`**: `{prompt, as_of?, scope_tags?}` — temporal/scope-filtered retrieval with adaptive multi-hop & built-in case-sensitive SI/legal/math normalization (`src/norm.rs`).
3. **`dotengram_forget`**: `{key?, slot_id?}` — `< 1 ms` in-place `0x00` disk shred by key or slot ID + orphaned dead-vocab scrub + `fsync()`.
4. **`dotengram_save`**: `{slot?, goal?, active?, as_of?, compact?}` — checkpoint memory into an adaptive `HANDOFF.md` save-game card (`<= 120` tok solo / `<= 300` tok medium / `<= 500` tok enterprise) with SHA-256 cartridge digest.
5. **`dotengram_resume`**: `{slot?}` — boot a fresh 0%-context thread cleanly from a saved `HANDOFF.md` slot.
