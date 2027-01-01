---
description: Boot a fresh 0%-context thread cleanly from a saved Engram save-game handoff card.
---

Run `dotengram resume` to load the compact save-game handoff card (`HANDOFF.md`) without pasting stale chat transcripts:

```bash
dotengram resume "${ARGUMENTS:-latest}"
```

Follow the card's `Goal`, `Active` pointer, and `Critical Invariants`. Deeper rules (`0%` stale) stay in `.dotengram/project.engram` and inject automatically via `dotengram enrich` / MCP `dotengram_enrich`.
