---
description: Boot a fresh thread instantly from a saved `.engram` handoff card
---

Run `engram resume latest --dir .` (or `engram resume <slot> --dir .` if a named slot was given in `$ARGUMENTS`).

Read the compact handoff card, verify the listed cartridge path, and query deeper invariants on demand via `engram enrich .engram/project.engram "<question>" --hops adaptive` or MCP `engram_enrich`.
