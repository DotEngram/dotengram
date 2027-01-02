/**
 * Zero-Dependency Node.js ES Module Wrapper + Live Stdio JSON-RPC 2.0 MCP Client for `.dotengram`.
 *
 * Requires Node.js >= 18. Apache-2.0 License — zero npm packages.
 */

import { execFileSync, spawn } from "node:child_process";
import readline from "node:readline";

function parseLastJson(stdout) {
  const trimmed = String(stdout || "").trim();
  if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
    try {
      return JSON.parse(trimmed);
    } catch {
      // Fall through to line-by-line JSON scan
    }
  }
  const lines = trimmed.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const ln = lines[i].trim();
    if (ln.startsWith("{") && ln.endsWith("}")) {
      return JSON.parse(ln);
    }
  }
  return { raw: String(stdout || "") };
}

export class EngramCLI {
  constructor(binary = "dotengram") {
    this.binary = binary;
  }

  _execJson(args, input = undefined) {
    const out = execFileSync(this.binary, args, {
      encoding: "utf8",
      input,
      stdio: ["pipe", "pipe", "pipe"],
    });
    return parseLastJson(out);
  }

  setup(repoDir = ".", opts = {}) {
    const args = ["setup", "--dir", String(repoDir), "--json"];
    if (opts.dryRun) args.push("--dry-run");
    return this._execJson(args);
  }

  remember(jsonlPath, key, text, opts = {}) {
    const args = ["remember", String(jsonlPath)];
    if (opts.cart) args.push(String(opts.cart));
    args.push("--key", String(key), "--text", String(text));
    if (opts.validFrom) args.push("--valid-from", String(opts.validFrom));
    if (opts.validUntil) args.push("--valid-until", String(opts.validUntil));
    if (opts.scope) args.push("--scope", String(opts.scope));
    return this._execJson(args);
  }

  forgetByKey(jsonlPath, cartPath, key) {
    const args = ["forget", String(jsonlPath)];
    if (cartPath) args.push(String(cartPath));
    args.push("--key", String(key));
    return this._execJson(args);
  }

  compile(jsonlPath, cartPath, opts = {}) {
    const args = ["compile", String(jsonlPath), String(cartPath)];
    if (opts.projDim) args.push("--proj-dim", String(opts.projDim));
    if (opts.quantKvec) args.push("--quant-kvec", String(opts.quantKvec));
    return this._execJson(args);
  }

  enrich(cartPath, prompt, opts = {}) {
    const args = ["enrich", String(cartPath), String(prompt)];
    if (opts.hops) args.push("--hops", String(opts.hops));
    if (opts.maxHops) args.push("--max-hops", String(opts.maxHops));
    if (opts.topK) args.push("--top-k", String(opts.topK));
    if (opts.asOf) args.push("--as-of", String(opts.asOf));
    if (opts.scope) args.push("--scope", String(opts.scope));
    if (opts.writeIntent) args.push("--write-intent");
    return this._execJson(args);
  }

  save(slot = "latest", opts = {}) {
    const args = ["save", String(slot)];
    if (opts.dir) args.push("--dir", String(opts.dir));
    if (opts.jsonl) args.push("--jsonl", String(opts.jsonl));
    if (opts.cart) args.push("--cart", String(opts.cart));
    if (opts.goal) args.push("--goal", String(opts.goal));
    if (opts.active) args.push("--active", String(opts.active));
    if (opts.compact) args.push("--compact");
    return this._execJson(args);
  }

  resume(slot = "latest", opts = {}) {
    const args = ["resume", String(slot)];
    if (opts.dir) args.push("--dir", String(opts.dir));
    return execFileSync(this.binary, args, { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] });
  }

  map(repoDir, outJsonl, opts = {}) {
    const args = ["map", String(repoDir), String(outJsonl)];
    if (opts.changedFiles?.length) args.push("--changed-files", opts.changedFiles.join(","));
    if (opts.compileCart) args.push("--compile", String(opts.compileCart));
    return this._execJson(args);
  }

  compact(jsonlPath, cartPath) {
    return this._execJson(["compact", String(jsonlPath), String(cartPath)]);
  }
}

export class EngramMcpClient {
  constructor(jsonlPath, cartPath, { binary = "dotengram", cwd = undefined, model = undefined } = {}) {
    const mcpArgs = ["mcp", String(jsonlPath), String(cartPath)];
    if (model) mcpArgs.push("--model", String(model));
    this._proc = spawn(binary, mcpArgs, {
      cwd,
      stdio: ["pipe", "pipe", "pipe"],
    });
    this._nextId = 1;
    this._pending = new Map();
    this._rl = readline.createInterface({ input: this._proc.stdout });
    this._rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed.startsWith("{")) return;
      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch {
        return;
      }
      if (msg.id != null && this._pending.has(msg.id)) {
        const { resolve, reject } = this._pending.get(msg.id);
        this._pending.delete(msg.id);
        if (msg.error) reject(new Error(`MCP error ${msg.error.code}: ${msg.error.message}`));
        else resolve(msg.result);
      }
    });
    this._proc.on("exit", (code) => {
      for (const { reject } of this._pending.values()) {
        reject(new Error(`dotengram mcp exited prematurely (code=${code})`));
      }
      this._pending.clear();
    });
  }

  request(method, params = {}) {
    const id = this._nextId++;
    const payload = JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n";
    return new Promise((resolve, reject) => {
      this._pending.set(id, { resolve, reject });
      this._proc.stdin.write(payload);
    });
  }

  initialize() {
    return this.request("initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "dotengram-node-sdk", version: "1.0.0" },
    });
  }

  ping() {
    return this.request("ping", {});
  }

  listTools() {
    return this.request("tools/list", {});
  }

  callTool(name, args = {}) {
    return this.request("tools/call", { name, arguments: args });
  }

  enrich(prompt, opts = {}) {
    const args = { prompt: String(prompt) };
    if (opts.asOf) args.as_of = String(opts.asOf);
    if (opts.scopeTags) args.scope_tags = String(opts.scopeTags);
    return this.callTool("dotengram_enrich", args);
  }

  remember(key, text, opts = {}) {
    const args = { key: String(key), text: String(text) };
    if (opts.validFrom) args.valid_from = String(opts.validFrom);
    if (opts.validUntil) args.valid_until = String(opts.validUntil);
    if (opts.scopeTags) args.scope_tags = String(opts.scopeTags);
    return this.callTool("dotengram_remember", args);
  }

  save(opts = {}) {
    return this.callTool("dotengram_save", {
      slot: opts.slot || "latest",
      goal: opts.goal || "",
      active: opts.active || "",
      compact: Boolean(opts.compact),
    });
  }

  resume(slot = "latest") {
    return this.callTool("dotengram_resume", { slot: String(slot) });
  }

  close() {
    this._rl.close();
    this._proc.stdin.end();
    this._proc.kill();
  }
}
