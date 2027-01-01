# AGENTS.md — Minimal 15-Line `.engram` Shim (Codex CLI / Any Agent)

1. Project rules, API contracts, protocols, and evolving `v1 -> v2` decisions live in `.dotengram/blocks.jsonl` (compiled to `.dotengram/project.engram`).
2. Before modifying files or citing thresholds, call MCP tool `dotengram_enrich` (or run `dotengram enrich .dotengram/project.engram "<query>" --as-of YYYY-MM-DD`).
3. Always honor returned `.engram` blocks verbatim; superseded `v1` rules are automatically excluded (`0.0%` stale leak).
4. Whenever an invariant, default, or covenant changes, record the new version via `dotengram_remember` (with `valid_from`/`valid_until` & `scope_tags` if applicable) and recompile `.dotengram/project.engram` — or wire `dotengram capture-hook --jsonl .dotengram/blocks.jsonl --cart .dotengram/project.engram` on turn `Stop` to passively capture standing user corrections in `50 µs`.
5. Before ending a long session, checkpoint with `/save` (`dotengram save latest --compact`); boot fresh 0%-context threads with `/resume` (`dotengram resume latest`).
6. Never commit secrets; if a secret is accidentally stored, wipe it immediately via `dotengram_forget` (`< 1 ms` zero-byte shred).
7. Before opening a PR, verify `dotengram ci-check .dotengram/blocks.jsonl` (prompt-injection firewall) and `dotengram doctor . .dotengram/blocks.jsonl` (stale-code drift check) both pass.
