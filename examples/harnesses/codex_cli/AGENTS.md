# AGENTS.md — Minimal 15-Line `.engram` Shim (Codex CLI / Any Agent)

1. Project rules, API contracts, protocols, and evolving `v1 -> v2` decisions live in `.engram/blocks.jsonl` (compiled to `.engram/project.engram`).
2. Before modifying files or citing thresholds, call MCP tool `engram_enrich` (or run `engram enrich .engram/project.engram "<query>" --as-of YYYY-MM-DD`).
3. Always honor returned `.engram` blocks verbatim; superseded `v1` rules are automatically excluded (`0.0%` stale leak).
4. Whenever an invariant, default, or covenant changes, record the new version via `engram_remember` (with `valid_from`/`valid_until` & `scope_tags` if applicable) and recompile `.engram/project.engram` — or wire `engram capture-hook --jsonl .engram/blocks.jsonl --cart .engram/project.engram` on turn `Stop` to passively capture standing user corrections in `50 µs`.
5. Before ending a long session, checkpoint with `/save` (`engram save latest --compact`); boot fresh 0%-context threads with `/resume` (`engram resume latest`).
6. Never commit secrets; if a secret is accidentally stored, wipe it immediately via `engram_forget` (`< 1 ms` zero-byte shred).
7. Before opening a PR, verify `engram ci-check .engram/blocks.jsonl` (prompt-injection firewall) and `engram doctor . .engram/blocks.jsonl` (stale-code drift check) both pass.
