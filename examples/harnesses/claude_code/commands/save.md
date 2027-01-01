---
description: Save current thread state and compiled Engram memory into a compact adaptive HANDOFF card for zero-rot thread handoff.
---

Run `dotengram save` to checkpoint this project's memory and generate an adaptive `HANDOFF.md` boot card (`<= 120` tok for tiny solo repos, `<= 300` tok for medium repos, `<= 500` tok with overflow pointer for large repos):

```bash
dotengram save "${ARGUMENTS:-latest}" \
  --goal "<1-sentence current objective>" \
  --active "<exact file/test/command currently in progress>" \
  --compact
```

Confirm the reported `cart_sha256`, `active` count, and `est_tokens`, then report the saved slot name so the next fresh 0%-context thread can boot cleanly with `/resume`.
