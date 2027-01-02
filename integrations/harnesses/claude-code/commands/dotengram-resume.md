---
description: Boot a fresh thread instantly from a saved `.dotengram` handoff card
---

Run `dotengram resume latest --dir .` (or `dotengram resume <slot> --dir .` if a named slot was given in `$ARGUMENTS`).

Read the compact handoff card, verify the listed cartridge path, and query deeper invariants on demand via `dotengram enrich .dotengram/project.dotengram "<question>" --hops adaptive` or MCP `dotengram_enrich`.
