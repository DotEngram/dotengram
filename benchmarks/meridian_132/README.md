# Meridian 132 Retrieval Benchmark

A self-contained, synthetic multinational-monorepo benchmark for reproducing DotEngram's headline retrieval, abstention, expired-rule zero-leakage, and token-budget numbers on your own machine.

## Dataset Files

| File | Contents |
| :--- | :--- |
| `org.jsonl` | 3 locked organization-tier policy rules (`global.md`) |
| `repo.jsonl.gz` | 26,540 synthetic repository rules (**25,279 active** + **1,261 superseded** historical revisions across 14 cities, 15 departments, scopes, effective dates, multilingual rules, and multi-hop exception chains) |
| `queries.json` | 132 unseen queries: **113 answerable** (including a **30-query multilingual** Wave 3 subset and **4 multi-hop chain** queries `W4.24`–`W4.27`) and **19 unanswerable** queries requiring silence |
| `run.py` | Zero-dependency Python 3 runner that reconstructs the 26,543-line `CLAUDE.md` baseline, scores First-500 and Ranked Keyword Grep, compiles cartridges, and evaluates Pure-Rust `dotengram` across lexical, `engram-1`, `engram-1-multilingual`, and combined arms |

## One-Command Reproduction

After building `dotengram` (`cargo build --release`) and pulling the Apache-2.0 models (`dotengram model pull engram-1` and `dotengram model pull engram-1-multilingual`):

```bash
python3 benchmarks/meridian_132/run.py
```

Options:
- `--dotengram <path>` — path to a specific `dotengram` binary (auto-detects `./dotengram`, `./target/release/dotengram`, `~/.local/bin/dotengram`, or `PATH`).
- `--model-en <path>` / `--model-ml <path>` — explicit model paths (auto-detects `~/.dotengram/models/`).
- `--arms baselines,lexical` — fast (~2 second) run without neural models.
- `--tokenizer <path/to/tokenizer.json>` — optional HuggingFace `tokenizer.json` (e.g. `Qwen3.5-4B`) with the Python `tokenizers` package for exact published token counts; without it, `run.py` uses a deterministic stdlib approximation and labels the output accordingly.
- `--json-out <file>` — save full per-query results and binary/model SHA-256 hashes.

## Scoring Rules

- **Answerable queries (113):** pass only if **all** required gold rules are returned and **zero** expired, future, superseded, or out-of-scope rules appear. Extra eligible rules are allowed for recall and tracked separately under **Exact (132)**. The `First 500 rules` baseline is scored generously on evidence presence alone.
- **Must-abstain queries (19):** pass only when the system returns **nothing** (`0` rules).
- **Multi-hop chains (`W4.24`–`W4.27`):** evaluated with `--hops adaptive --max-hops 6`, matching the published protocol.
- **Isolation:** `run.py` runs `dotengram` with a clean temporary `HOME` and `DOTENGRAM_HANDOFF=0` so personal `~/.dotengram/me.dotengram` rules never contaminate benchmark numbers.
