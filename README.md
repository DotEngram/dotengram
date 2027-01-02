# DotEngram

**Local memory your coding agents don't have to remember to use.**

- **Recalls automatically:** rules that match your prompt are added before your agent answers.
- **Saves as you work:** clear project rules are kept, and you can undo mistakes.
- **Handles change:** clear updates replace old rules, and expired ones stay out.

Automatic in Claude Code, Codex, OpenCode, and Gemini CLI. Cursor works through MCP.

*Early release: expect rough edges.*

## Install

```bash
curl -fsSL https://dotengram.com/install.sh | sh
```

You see what will change and confirm it first (press **Enter** for Default, **`c`** for Custom, or **`q`** / **Ctrl-D** to cancel). If you use Codex, run `/hooks` inside it once to approve DotEngram. Or install via Homebrew: `brew install DotEngram/tap/dotengram`.

## Try it

In Claude Code:

> Remember that in this repo we use pnpm instead of npm.

Then in Codex, in the same repo:

> Which package manager should I use here?

Codex gets your pnpm rule along with the question.

## How it works

Every prompt goes through a quick check on your machine. Open either path.

<details open>
<summary><b>✍️ Saving a rule</b></summary>

```mermaid
flowchart TD
    A["You: Remember that we use pnpm, not npm"] --> B{"Safety check"}
    B -- "Looks unsafe" --> X["Nothing is saved"]
    B -- "Passes" --> C{"Local model: is this a lasting rule?"}
    C -- "No, a one-off task" --> X
    C -- "Yes" --> D["Rule is saved — clear updates replace old ones"]
    C -- "Not sure or risky" --> E["Your agent asks you"]
    E -- "You say yes" --> F["Agent saves it via MCP or CLI"]
    E -- "You say no" --> X
```

</details>

<details>
<summary><b>🔎 Recalling a rule</b></summary>

```mermaid
flowchart TD
    A["You: Which package manager should I use?"] --> B{"Safety check"}
    B -- "Looks unsafe" --> X["Nothing is added"]
    B -- "Passes" --> C["Search project and personal memory"]
    C --> D{"Any current, relevant rule?"}
    D -- "No" --> X
    D -- "Yes" --> E{"Are the rules safe to add?"}
    E -- "No" --> X
    E -- "Yes" --> F["Your agent gets the rule with your prompt"]
```

</details>

Cursor has no prompt hook, so its agent saves and recalls through MCP when it chooses to.

## Why not one big `CLAUDE.md`?

A long instruction file loads everything, including rules that are out of date. DotEngram picks the rules that match your prompt.

| On a test set of 25,279 rules | Correct rules found | Expired rules returned | Tokens per question |
|---|---:|---:|---:|
| Full `CLAUDE.md` | Too large to load | All | 1,227,092 |
| First 500 rules | 1.8% | 32 per turn | 22,967 |
| Keyword search | 53.1% | 15 | 81.6 |
| **DotEngram** | **89.4%** | **0** | **28.8** |

Recall is measured on 113 questions that have an answer (including 29/30 across 14 languages). On 19 more that have none, DotEngram correctly returned nothing 13 times. The data is synthetic and made by us, so [check it and run it yourself](benchmarks/meridian_132/).

## Works with

| Tool | How memory reaches it |
|---|---|
| Claude Code | Automatically, on each prompt (+ MCP) |
| Codex CLI | Automatically, after `/hooks` approval (+ MCP) |
| Gemini CLI | Automatically, on each prompt |
| OpenCode | Automatically, through a plugin |
| Cursor | When the agent asks for it (MCP) |

## Stay in control

```bash
dotengram undo        # undo the last save, update, or polish batch
dotengram polish      # opt-in cleanup for keys & duplicates (diff + confirm)
dotengram doctor      # check that everything is connected
dotengram setup       # import your CLAUDE.md or AGENTS.md
dotengram disconnect  # remove DotEngram from your tools
```

## Questions

**Does my code leave my machine?**
DotEngram saves and searches locally, with no account or telemetry. Your coding agent still sends your prompt, including recalled rules, to its model provider.

**Does it save everything I type?**
No. It aims to save clear standing rules and ignore one-off requests. It can get this wrong, so use `dotengram undo` — or turn automatic saves off anytime with `dotengram auto-save disable`.

**Can I use a teammate's memory file?**
Yes. Read it first with `dotengram inspect team.dotengram`, then approve it with `dotengram mount team.dotengram`.

**Which languages work?**
14 languages out of the box (English, Chinese, Hindi/Hinglish, Tamil, Bengali, Telugu, Spanish, German, French, Romanian, Japanese, Portuguese, Arabic, and mixed-language prompts) via the 68 MB local `engram-1-multilingual` model.

## Known limitations

- A changed rule does not always replace the old one. Use `dotengram undo` if an update goes wrong.
- Filtering cannot catch every malicious instruction. Only approve memory files you trust.
- Claude Code has been tested with simulated hooks, not yet in a live session.

## More

[Technical details and all options](docs/TECHNICAL.md) · [Integrations](integrations/README.md) · [Security](SECURITY.md) · [Models](https://huggingface.co/DotEngram) · [Website](https://dotengram.com)

Licensed under [Apache-2.0](LICENSE).
