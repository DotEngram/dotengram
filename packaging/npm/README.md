# `dotengram` — Node.js SDK & MCP Client

**Website:** [https://dotengram.com](https://dotengram.com) · **GitHub:** [https://github.com/DotEngram/dotengram](https://github.com/DotEngram/dotengram) · **Contact:** `dev@dotengram.com`

Zero-dependency Node.js (`>= 18`) SDK and local stdio MCP client for **DotEngram** — drag-and-drop local memory cartridges shared across Claude, ChatGPT/Codex, OpenCode, Gemini, and Cursor (100% local, zero telemetry, optional local `.engram.model` recall).

```js
import { EngramCLI, EngramMcpClient } from "dotengram";

const cli = new EngramCLI("engram");
cli.setup(".");

const mcp = new EngramMcpClient(".dotengram/blocks.jsonl", ".dotengram/project.dotengram");
await mcp.initialize();
const res = await mcp.enrich("What TLS version is required?");
console.log(res);
mcp.close();
```

Apache-2.0 License — Copyright (c) 2026-2027 DotEngram.
