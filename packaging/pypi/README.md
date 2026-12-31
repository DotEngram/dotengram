# `dotengram` — Zero-Dependency Python SDK for `.engram` (`ABI v8`)

**Website:** [https://dotengram.com](https://dotengram.com) · **GitHub:** [https://github.com/DotEngram/engram](https://github.com/DotEngram/engram) · **Models:** [`DotEngram/engram-1`](https://huggingface.co/DotEngram/engram-1) & [`DotEngram/engram-1-multilingual`](https://huggingface.co/DotEngram/engram-1-multilingual) · **Contact:** `dev@dotengram.com`

Zero-dependency Python `ctypes` (`ABI v8`) + CLI wrapper for the pure-C11 `.engram` memory cartridge engine (`libengram.so` / `libengram.dylib` / `engram.dll`).

## Quick Start

```python
from dotengram import Engram, EngramCLI, EngramCartridge, EngramModel

cli = EngramCLI("engram")
cli.remember(".engram/blocks.jsonl", "api_tls", "Enforce TLS 1.3 on port 8443.")
cli.compile(".engram/blocks.jsonl", ".engram/project.engram")

cart = EngramCartridge.open(".engram/project.engram", library="./libengram.so")
res = cart.enrich("What TLS version is required?")
print(res["blocks"])
cart.close()
```

MIT License — Copyright (c) 2026 DotEngram.
