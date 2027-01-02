# `dotengram` — Python SDK for DotEngram

**Website:** [https://dotengram.com](https://dotengram.com) · **GitHub:** [https://github.com/DotEngram/dotengram](https://github.com/DotEngram/dotengram) · **Models:** [`DotEngram/engram-1`](https://huggingface.co/DotEngram/engram-1) & [`DotEngram/engram-1-multilingual`](https://huggingface.co/DotEngram/engram-1-multilingual) · **Contact:** `dev@dotengram.com`

Zero-dependency Python SDK for **DotEngram** — drag-and-drop local memory cartridges shared across Claude, ChatGPT/Codex, OpenCode, Gemini, and Cursor (100% local, zero telemetry, zero background daemon).

## Quick Start

```python
from dotengram import EngramCLI, EngramCartridge

cli = EngramCLI("engram")
cli.remember(".dotengram/blocks.jsonl", "api_tls", "Enforce TLS 1.3 on port 8443.")
cli.compile(".dotengram/blocks.jsonl", ".dotengram/project.dotengram")

cart = EngramCartridge.open(".dotengram/project.dotengram")
res = cart.enrich("What TLS version is required?")
print(res["blocks"])
cart.close()
```

Apache-2.0 License — Copyright (c) 2026-2027 DotEngram.
