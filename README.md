# DotEngram

**Memory you can plug in.** Save a project rule in one coding agent and use it in another. Stored and searched locally on your machine (`engram-1` + portable `.engram` cartridges, Apache-2.0).

*Early release: expect rough edges.*

## Install (One-Command)

```bash
curl -fsSL https://dotengram.com/install.sh | sh
```

The slim, auditable POSIX installer (`install.sh`, SHA-256 verified) previews what it will install and which AI coding tools were detected before touching any file — press **Enter** for Default (English `engram-1`, shared memory hooks + MCP with `*.dotengram.bak` backups via compiled Rust `dotengram connect`, auto-save on for clear instructions, automatic handoff off), **`c`** for Custom (pick model, individual tools, auto-save, and opt-in handoff), or **`q`** / **Ctrl-D** to cancel with zero files written. In non-interactive/CI shells, it skips AI tool config edits unless you pass `--yes` or `--connect`.

- Customize interactively anytime: `dotengram connect --custom` (or `curl -fsSL https://dotengram.com/install.sh | sh -s -- --custom`)
- Unattended / scripted install: `curl -fsSL https://dotengram.com/install.sh | sh -s -- --yes`
- Wire tools later without re-downloading: `dotengram connect` (or `curl -fsSL https://dotengram.com/install.sh | sh -s -- --connect-only`)
- Opt-in toggles & overrides: `--multilingual`, `--no-auto-save` (or `dotengram auto-save disable`), `--with-handoff` (or `dotengram handoff enable`), `--no-hooks`, `--no-model`
- Disconnect cleanly anytime (leaving your other settings intact): `dotengram disconnect` (or `curl -fsSL https://dotengram.com/install.sh | sh -s -- --uninstall-hooks`)

Run `dotengram doctor` in a project to see the active memory cartridge, personal memory status, retrieval check, auto-save setting (`on` by default), automatic handoff setting (`off (opt-in)` by default), and detected tool configurations. Each host controls its own permissions.

- The first project save creates private project memory under `~/.dotengram/projects/`. Selection follows explicit paths or `DOTENGRAM_CARTRIDGE`, then an approved project mount, then private project memory, then `~/.dotengram/me.engram`.
- To use an existing `.engram` cartridge, inspect it safely first with `dotengram inspect ./team.engram`, then approve it with `dotengram mount ./team.engram` from the project. Mounts are read-only unless you provide the matching source with `--jsonl ./blocks.jsonl`.
- Optionally run `dotengram setup` to import existing local instruction files and mount the generated project cartridge.

*(Using Codex? Run `/hooks` once inside `codex` to approve DotEngram safely. Prefer Homebrew? `brew install DotEngram/tap/dotengram` · Build from source: `git clone https://github.com/DotEngram/dotengram && cd dotengram && sh install.sh --from-source`)*

---

## How It Works

1. **Fast local recall — zero context bloat** — Injects *only* the rules relevant to your current prompt (`~23–25` tokens instead of dumping a massive `CLAUDE.md`), and abstains (`0` tokens) on most off-topic prompts (**13 of 19** unanswerable Meridian queries; **0 of 200** false recalls on real-world chat turns).
2. **One shared memory across your coding tools** — Every connected tool reads and writes the exact same local `.engram` cartridges:
   - **Claude Code, Codex, Gemini CLI:** automatic prompt-submit recall hooks + MCP tools (`dotengram mcp`); Codex requires a one-time `/hooks` approval.
   - **OpenCode (v1.x & v2.x):** zero-click auto-fire memory plugin (`dotengram hook --agent opencode`).
   - **Cursor:** MCP tools (`dotengram mcp`) for on-demand recall and saving (MCP-only, no automatic per-prompt hook).
3. **Personal + project memory, stacked automatically** — Your personal coding preferences live in `~/.dotengram/me.engram` and follow you across repositories and tools, automatically merged with the active project cartridge on every hook recall and MCP `dotengram_enrich` call.
4. **Shared across git worktrees automatically** — Run Claude Code and Codex in parallel git worktrees of the same repository and they automatically share the same project rules, while separate nested repositories stay isolated.
5. **Portable, replaces clear updates, zero lock-in** — Approve shared cartridges with `dotengram mount`, retire superseded rules when a replacement is clear (keeping ambiguous or coexisting rules active and flagging contradictions with `[⚠️ conflict]`), undo the last save/update with `dotengram undo`, and export back to plain Markdown or JSONL anytime (`dotengram export`).
6. **Optional session handoff (on-demand or opt-in)** — Snapshot and resume compact session context anytime on demand with `dotengram save` / `dotengram resume` (CLI or MCP). If you also want automatic rolling handoffs when switching agents or hitting quota (`~250` tokens max, 24h TTL, separate from permanent rules), opt in explicitly with `install.sh --with-handoff`, `dotengram handoff enable`, or `DOTENGRAM_HANDOFF=1` — fresh threads stay untouched and local session logs are never read unless you enable it.

---

## Privacy & Transparency (No Black Boxes)

- **100% local, zero telemetry:** No cloud account, no analytics, no background daemon, no prompt logging, and zero network calls during recall.
- **Clean fresh threads by default:** Automatic cross-agent handoff is **off by default**, `install.sh` does not wire `Stop` or `SessionStart` hooks unless you pass `--with-handoff`, and other tools' local session logs (`~/.codex/sessions/`, `~/.claude/projects/`) are never read unless you explicitly opt in (`dotengram handoff enable` or `DOTENGRAM_HANDOFF=1`).
- **Visible activity & simple controls:** DotEngram reports recalls and saves directly to your host UI without asking the model to write a footer. Set `DOTENGRAM_DISPLAY=compact` (default), `expanded` to preview recalled/saved text, or `none` for silence. Turn off automatic saves persistently anytime with `dotengram auto-save disable` (or per-shell via `DOTENGRAM_AUTO_SAVE=0`, or during install via Custom / `--no-auto-save`) so prompts nudge instead of writing silently. [Host support and local activity log](integrations/README.md#memory-activity).
- **Filtered, and inspectable before mounting:** Every recalled rule (and every opt-in handoff field) passes local fail-closed prompt-injection checks, risky policies do not auto-save (`0/15` on adversarial red-team), `dotengram inspect team.engram` X-rays any cartridge with zero disk writes before you approve it with `dotengram mount`, and `--scope env:prod` gives deterministic `0.0%` cross-environment isolation.

---

## Local AI Models (Included by Default)

`install.sh` automatically pulls **`engram-1`** (`19.7 MiB`, CPU-only, Apache-2.0) into `~/.dotengram/models/` so slang, typos, and messy human prompts recall accurately on your very first turn (`--no-model` skips it for pure offline lexical mode). Each model pairs a **Memory Retrieval Encoder** (`*.engram.model`, matches saved rules by meaning on CPU) with a `1 KB` **Memory Write Gate** (`*.wi.bin`, decides *Ignore / Ask First / Auto-Save* and blocks prompt-injection writes). Switch between English and **14 languages (15 locales: EN, ZH-CN, ZH-TW, HI, Hinglish, TA, BN, TE, ES, DE, FR, RO, JA, PT, AR)** anytime:

```bash
# Default English (19.7 MiB — downloaded automatically by install.sh)
dotengram model pull engram-1
dotengram model use engram-1

# 14 languages (15 locales: EN, ZH-CN, ZH-TW, HI, Hinglish, TA, BN, TE, ES, DE, FR, RO, JA, PT, AR — 67.8 MiB)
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
dotengram doctor                             # Verify active memory, personal layer & wired tools
dotengram connect --custom                   # Interactively configure model, tools, auto-save & handoff
dotengram disconnect                         # Cleanly remove DotEngram hooks, MCP entries & plugins
dotengram setup                              # Optional import of existing project instructions
dotengram remember --key auth --text "..."   # Save a rule (updates & checks conflicts)
dotengram undo                               # Undo the last saved or superseded memory (--dry-run previews)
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

## Deep Dive

- [Architecture, Security, CLI Reference & Full Benchmarks](docs/TECHNICAL.md)
- [Integrations (Claude Code, Codex, OpenCode, Gemini, Cursor, T3 Code, Python, Node)](integrations/README.md)
- [Security Policy](SECURITY.md) · [License (Apache-2.0)](LICENSE)
- Website: [dotengram.com](https://dotengram.com) · Models: [huggingface.co/DotEngram](https://huggingface.co/DotEngram)
