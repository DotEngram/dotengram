# DotEngram

**Memory you can plug in.** Save a project rule in one coding agent and use it in another. Stored and searched locally on your machine (`engram-1` + portable `.engram` cartridges, Apache-2.0).

*Early release: expect rough edges.*

## Install (One-Command)

```bash
curl -fsSL https://dotengram.com/install.sh | sh
```

The installer (`install.sh`, SHA-256 verified) previews the binary, model, and detected AI tools before touching any file — press **Enter** for Default, **`c`** for Custom, or **`q`** / **Ctrl-D** to cancel with no files written. Non-interactive/CI shells skip tool config edits unless you pass `--yes` or `--connect`.

```text
# 1. Save a rule in one agent (auto-saved on clear directives, or via `dotengram remember`)
$ You: "Remember that in this repo we use pnpm instead of npm."
● DotEngram · saved 1 memory (14.2 ms) · undo: dotengram undo

# 2. Switch to another agent in the same repo (or git worktree) and ask normally
$ You: "Which package manager should I use here?"
● DotEngram · recalled 1 memory (7.9 ms)
→ Agent: "Use pnpm instead of npm in this repo."

# 3. Inspect, undo, or disconnect cleanly anytime
$ dotengram doctor      # Check active cartridge, model, permissions & wired tools
$ dotengram undo        # Undo the last save or update
$ dotengram disconnect  # Remove hooks/MCP/plugins cleanly (keeps *.dotengram.bak backups)
```

- **Customize or script:** `dotengram connect --custom` · `--yes` · `--connect-only` · `--multilingual` · `--no-auto-save` (`dotengram auto-save disable`) · `--with-handoff` (`dotengram handoff enable`) · `--no-hooks` · `--no-model`
- **Tool setup details:** Claude Code, Codex CLI, and Gemini CLI wire prompt hooks + MCP (Codex requires a one-time `/hooks` approval inside `codex`); OpenCode (v1.x & v2.x) installs an auto-fire plugin; Cursor wires MCP tools (`dotengram mcp`) only.
- **Alternative installs:** Homebrew `brew install DotEngram/tap/dotengram` · From source `git clone https://github.com/DotEngram/dotengram && cd dotengram && sh install.sh --from-source`
- **Existing repo docs or shared cartridges:** Run `dotengram setup` to import existing local `AGENTS.md`/`CLAUDE.md` files, or review a teammate's cartridge safely with `dotengram inspect ./team.engram` before approving it with `dotengram mount ./team.engram`.

---

## How It Works

1. **Compact local recall** — Injects only the rules relevant to your current prompt (`~23–25` tokens instead of loading an entire `CLAUDE.md`), and abstains (`0` tokens) on most off-topic prompts (**13 of 19** unanswerable Meridian queries; **0 of 200** false recalls on real-world chat turns).
2. **One shared memory across your coding tools** — Every connected tool reads and writes the same local `.engram` cartridges:
   - **Claude Code, Codex, Gemini CLI:** automatic prompt-submit recall hooks + MCP tools (`dotengram mcp`); Codex requires a one-time `/hooks` approval.
   - **OpenCode (v1.x & v2.x):** automatic memory plugin (`dotengram hook --agent opencode`).
   - **Cursor:** MCP tools (`dotengram mcp`) for on-demand recall and saving (MCP-only; no per-prompt hook).
3. **Personal + project memory, stacked automatically** — Personal preferences live in `~/.dotengram/me.engram` and follow you across repositories and tools, merged with the active project cartridge on hook recall and MCP `dotengram_enrich` calls.
4. **Shared across git worktrees** — Linked git worktrees of the same repository resolve to the same common project cartridge (with bidirectional gitfile verification so spoofed `.git` files stay isolated), while separate nested repositories stay isolated.
5. **Portable, replaces clear updates, no lock-in** — Approve shared cartridges with `dotengram mount`, retire superseded rules when a replacement is clear (keeping ambiguous or coexisting rules active and flagging contradictions with `[⚠️ conflict]`), undo the last save/update with `dotengram undo`, and export back to Markdown or JSONL anytime (`dotengram export`).
6. **Optional session handoff (on-demand or opt-in)** — Snapshot and resume compact session context anytime on demand with `dotengram save` / `dotengram resume` (CLI or MCP). Automatic rolling handoffs when switching agents or hitting quota (`~250` tokens max, 24h TTL, separate from permanent rules) are **off by default** and require explicit opt-in (`curl -fsSL https://dotengram.com/install.sh | sh -s -- --with-handoff`, `dotengram handoff enable`, or `DOTENGRAM_HANDOFF=1`).

---

## Privacy & Transparency

- **Local by default, no telemetry:** No cloud account, no analytics, no background daemon, no prompt logging, and no network calls during recall or capture.
- **Clean fresh threads by default:** Automatic handoff is **off by default**, `install.sh` does not wire `Stop` or `SessionStart` hooks unless you opt in with `--with-handoff`, and other tools' local session logs (`~/.codex/sessions/`, `~/.claude/projects/`) are not read unless you enable it.
- **Visible activity & simple controls:** DotEngram reports recalls and saves directly to your host UI without asking the model to write a footer. Set `DOTENGRAM_DISPLAY=compact` (default), `expanded` (shows preview lines), or `none` (silent). Disable automatic saves persistently anytime with `dotengram auto-save disable` (or per-shell via `DOTENGRAM_AUTO_SAVE=0`, or during install via Custom / `--no-auto-save`) so prompts nudge instead of writing silently. [Host support and local activity log](integrations/README.md#memory-activity).
- **Filtered, and inspectable before mounting:** Recalled rules (and opt-in handoff fields) pass local fail-closed prompt-injection checks, risky policies do not auto-save (`0/15` on our adversarial red-team suite), `dotengram inspect team.engram` inspects any cartridge without disk writes before you approve it with `dotengram mount`, and `--scope env:prod` enforces deterministic cross-environment isolation.

---

## Local AI Models (Included by Default)

`install.sh` pulls **`engram-1`** (`19.7 MiB`, CPU-only, Apache-2.0) into `~/.dotengram/models/` so slang, typos, and paraphrased prompts recall accurately (`--no-model` skips it for offline lexical mode). Each model pairs a **Memory Retrieval Encoder** (`*.engram.model`, matches saved rules by meaning on CPU) with a `1 KB` **Memory Write Gate** (`*.wi.bin`, decides *Ignore / Ask First / Auto-Save* and blocks prompt-injection writes). Switch between English and **14 languages (15 locales: EN, ZH-CN, ZH-TW, HI, Hinglish, TA, BN, TE, ES, DE, FR, RO, JA, PT, AR)** anytime:

```bash
# Default English (19.7 MiB — downloaded automatically by install.sh)
dotengram model pull engram-1
dotengram model use engram-1

# 14 languages (15 locales — 67.8 MiB)
dotengram model pull engram-1-multilingual
dotengram model use engram-1-multilingual
```

---

## Why Cartridges Beat `CLAUDE.md`

Tested on the published synthetic **Meridian 132** monorepo benchmark (**25,279** active rules + 1,261 superseded versions; **132** unseen queries = **113 answerable** incl. 30 multilingual & 4 multi-hop chains + **19 must-abstain**; verified **2027-01-01** on Pure-Rust `dotengram 1.0.0`):

| Approach | Recall (113 answerable) | Abstain (19) | Combined (132) | Expired Rules Returned | Mean Tokens / Turn |
| :--- | :---: | :---: | :---: | :---: | ---: |
| **Raw `CLAUDE.md` (Full)** | Overflows `1M` context | `0 / 19` | — | All expired exposed | `1,227,092` |
| **First 500 rules** | `1.8%` (`2 / 113`) | `0 / 19` | `2 / 132` | `32 / turn` *(72 total invalid)* | `22,967` |
| **Ranked keyword `grep`** | `53.1%` (`60 / 113`) | `3 / 19` | `63 / 132` | `15` *(36 resp. w/ any invalid)* | `81.6` |
| **DotEngram v1.0 (lexical only)** | `74.3%` (`84 / 113`) | `5 / 19` | `89 / 132` | `0` | `38.4` |
| **DotEngram v1.0 + `engram-1`** | **`81.4%` (`92 / 113`)** | **`13 / 19`** | **`105 / 132`** | **`0`** | **`22.6`** |
| **DotEngram v1.0 + `engram-1-multilingual`** | **`89.4%` (`101 / 113`)** | **`13 / 19`** | **`114 / 132`** | **`0`** | **`24.5`** |
| **DotEngram v1.0 (both models)** | **`90.3%` (`102 / 113`)** | **`13 / 19`** | **`115 / 132`** | **`0`** | **`23.4`** |

Reproduce every row locally with one command using [`benchmarks/meridian_132/`](benchmarks/meridian_132/):
```bash
python3 benchmarks/meridian_132/run.py
```
*(Exact Qwen3.5-4B token counts above; `engram-1` passes `19 / 30` on the Wave 3 multilingual subset and `92 / 132` exact-set, `engram-1-multilingual` passes `29 / 30` multilingual and `100 / 132` exact-set, and combining both reaches `101 / 132` exact-set; all 4 multi-hop chain queries pass `4 / 4`. See [dotengram.com/method](https://dotengram.com/method) and [`benchmarks/meridian_132/README.md`](benchmarks/meridian_132/README.md).)*

---

## Everyday Commands

```bash
dotengram doctor                             # Verify active memory, model, permissions & wired tools
dotengram connect --custom                   # Interactively configure model, tools, auto-save & handoff
dotengram disconnect                         # Cleanly remove DotEngram hooks, MCP entries & plugins
dotengram setup                              # Optional import of existing project instructions
dotengram remember --key auth --text "..."   # Save a rule (updates & checks conflicts)
dotengram undo                               # Undo the last saved or superseded memory (--dry-run previews)
dotengram polish --prompt                    # Opt-in Audit Packet to clean keys/duplicates (preserves language)
dotengram polish --apply patch.json          # Review diff (polarity/token checks) & apply with 1-step undo
dotengram forget --key auth                  # Permanently shred a rule from .engram + .jsonl + undo journal (0 bytes left)
dotengram save                               # Manually snapshot session context for a fresh chat
dotengram resume                             # Manually load a saved session handoff slot
dotengram handoff enable                     # Opt in to automatic cross-agent rolling handoff (off by default)
dotengram auto-save disable                  # Disable automatic prompt saves persistently (nudge-only mode)
dotengram inspect team.engram                # Check any cartridge safely before trusting it
dotengram diff old.engram new.engram         # See exact rule & metadata changes in a PR
dotengram export project.engram --format md  # Export back to plain Markdown anytime
```

---

## Known Limitations

- **Auto-save & auto-supersede are conservative by design:** The 1 KB local Memory Write Gate and supersede matcher aim to avoid silent false saves or wrongly retiring valid rules. Some updates may nudge instead of auto-saving, or leave an older rule active alongside a newer one (`dotengram remember`, `dotengram forget`, and `dotengram undo` give deterministic control).
- **Per-tool host differences:** Cursor connects via MCP only (`dotengram mcp`, no automatic per-prompt hook). Codex CLI requires a one-time `/hooks` approval inside `codex`. Client UIs control how `systemMessage` indicators render and may hide them in headless mode.
- **Live CLI coverage in v1.0.0:** Automated CI runs on Linux, macOS, and Windows covering hook protocols, MCP, and SDKs; live end-to-end tool runs in this release were verified on Codex CLI and OpenCode (live Claude Code CLI was not installed on the test runners and is tested via hook protocol simulation).
- **Language wrappers:** Zero-dependency Python (`sdk/python/engram.py`, `integrations/python/engram_sdk.py`) and Node.js (`integrations/node/engram.mjs`) wrappers are included as source files in this repo and CI-tested, and are not yet published as standalone PyPI/npm packages.
- **Prompt-injection filtering:** Local sanitization blocks known injection patterns and high-risk auto-saves fail-closed, but no static filter catches every adversarial phrasing — inspect third-party cartridges with `dotengram inspect` before running `dotengram mount`.

---

## Deep Dive

- [Architecture, Security, CLI Reference & Full Benchmarks](docs/TECHNICAL.md)
- [Integrations (Claude Code, Codex, OpenCode, Gemini, Cursor, T3 Code, Python, Node)](integrations/README.md)
- [Security Policy](SECURITY.md) · [License (Apache-2.0)](LICENSE)
- Website: [dotengram.com](https://dotengram.com) · Models: [huggingface.co/DotEngram](https://huggingface.co/DotEngram)
