---
description: Save a compact, SHA-256 verified `.dotengram` handoff card for a fresh zero-rot thread
---

Run `dotengram save latest --dir . --goal "$ARGUMENTS" --compact` (or pass a named slot via `dotengram save <slot> --dir . --goal "..." --active "..." --compact`).

Confirm:
1. `.dotengram/handoff.md` was written within the adaptive token budget (`<= 120..500` tokens) with a valid 64-char SHA-256 cartridge digest.
2. Any standing decisions made in this session are persisted via `dotengram remember <key> "<rule>"` before closing the thread.
