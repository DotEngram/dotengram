# DotEngram (`.engram`) Zero-Dependency Polyglot SDK & Agent Harness Pack

Drop-in, MIT-licensed, zero-dependency integrations for **`engram 2.4.0-c11`** (`ABI v8`) — [github.com/DotEngram/engram](https://github.com/DotEngram/engram) · [dotengram.com](https://dotengram.com) · [`DotEngram/engram-1`](https://huggingface.co/DotEngram/engram-1) & [`DotEngram/engram-1-multilingual`](https://huggingface.co/DotEngram/engram-1-multilingual) · `dev@dotengram.com`:

- **One-Command Onboarding (`engram setup`):** Run `engram setup` in any repo to idempotently auto-import `CLAUDE.md` / `AGENTS.md` / `.cursorrules` / `.github/copilot-instructions.md`, build the architecture map, compile `.engram/project.engram`, and generate ready-to-drop agent hooks in `< 2 ms`.
- **Python (`integrations/python/engram_sdk.py`, PyPI package `dotengram`):** Direct `ctypes` **ABI v8** wrapper around `libengram.so` / `libengram.dylib` / `engram.dll` (`< 10 µs` warm in-process `mmap` queries, `engram_enrich_with_model()` for `3.6–6.5 ms` `EGB1` + 8-language `EGB2` hybrid retrieval with `0 KiB` RSS leak, 4-thread multi-tenant isolation, 8-cartridge federation, RFC 8032 Ed25519 verification) + `EngramCLI` helpers (`setup`, `remember`, `compile`, `save`, `resume`, `map_repo`, `compact`).
- **Node.js (`integrations/node/engram.mjs`, npm package `dotengram`):** Zero-npm ES module (`Node >= 18`) providing both `EngramCLI` and a live stdio JSON-RPC 2.0 `EngramMcpClient` (`initialize`, `ping`, `listTools`, `enrich`, `remember`, `save`, `resume` — compatible with hardened `engram mcp --model <file.egb1|file.egb2>`).
- **Claude Code (`integrations/harnesses/claude-code/`):**
  - Copy `settings.hooks.json` hooks into `.claude/settings.json` (`UserPromptSubmit` adaptive multi-hop `enrich` + `Stop` `capture-hook`).
  - Copy `commands/engram-save.md` & `commands/engram-resume.md` into `.claude/commands/` for `/engram-save` & `/engram-resume`.
- **Cursor / Windsurf (`integrations/harnesses/cursor-windsurf/mcp.json`):** Drop into `.cursor/mcp.json` for zero-daemon local stdio MCP (optionally add `"--model", ".engram/model.egb1"` for in-process neural MCP!).
- **Git `post-commit` Hook (`integrations/harnesses/git-hooks/post-commit`):** Keeps `.engram/blocks.jsonl` + `.engram/project.engram` architecture maps fresh in `< 5 ms` on every commit.
