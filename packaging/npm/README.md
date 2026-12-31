# `dotengram` — Zero-Dependency Node.js ESM SDK & Live MCP Client

**Website:** [https://dotengram.com](https://dotengram.com) · **GitHub:** [https://github.com/DotEngram/engram](https://github.com/DotEngram/engram) · **Contact:** `dev@dotengram.com`

Zero-dependency ES module (`Node >= 18`) wrapping the pure-C11 `engram` CLI and live stdio JSON-RPC 2.0 MCP server (including optional in-process neural `--model <file.egb1|file.egb2>`).

```js
import { EngramCLI, EngramMcpClient } from "dotengram";

const cli = new EngramCLI("engram");
cli.setup(".");

const mcp = new EngramMcpClient(".engram/blocks.jsonl", ".engram/project.engram");
await mcp.initialize();
const res = await mcp.enrich("What TLS version is required?");
console.log(res);
mcp.close();
```

MIT License — Copyright (c) 2026 DotEngram.
