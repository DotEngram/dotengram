/**
 * DotEngram zero-click auto-fire memory plugin for OpenCode (v2.x).
 *
 * Install this file together with package.json under plugins/dotengram/.
 *
 * - Auto-recalls relevant memories before every turn (~4 ms; 0 tokens off-topic)
 * - Renders an inline transcript indicator (`◈ DotEngram · recalled ...`)
 *   without sending display text to the model
 * - 3-band write-intent:
 *     * >= 0.80 clear directive: auto-saves directly via `dotengram hook`
 *       (speech-hardened & injection-filtered; opt-out via `dotengram auto-save disable` or DOTENGRAM_AUTO_SAVE=0)
 *     * 0.45-0.79 borderline: injects a brief Memory Nudge so the agent can clean up & save
 * - Status indicator via `DOTENGRAM_DISPLAY=none|compact|expanded` (default: `compact`)
 * - 100% local: zero network calls, zero telemetry, zero prompt logging
 * - Fails open cleanly so it can never block a turn
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const installed = join(homedir(), ".local", "bin", "dotengram");
const DOTENGRAM_BIN = process.env.DOTENGRAM_BIN || (existsSync(installed) ? installed : "dotengram");

function unwrapOuterQuotes(s) {
  if (s.length >= 4 && s.startsWith('"') && s.endsWith('"') && !s.slice(1, -1).includes('"')) {
    return s.slice(1, -1).trim();
  }
  return s;
}

function extractPromptText(p) {
  if (typeof p === "string") return p.trim();
  if (Array.isArray(p)) return p.map(extractPromptText).filter(Boolean).join("\n").trim();
  if (p && typeof p === "object") {
    if (p.synthetic) return "";
    if (p.type && p.type !== "text") return "";
    if (typeof p.text === "string" && p.text.trim()) return p.text.trim();
    if (Array.isArray(p.parts)) return extractPromptText(p.parts);
    if (Array.isArray(p.content)) return extractPromptText(p.content);
  }
  return "";
}

function extractLastUserText(messages) {
  if (!Array.isArray(messages)) return "";
  for (let i = messages.length - 1; i >= 0; i--) {
    const m = messages[i];
    if (!m || m.role !== "user") continue;
    const text = unwrapOuterQuotes(extractPromptText(m));
    if (text) return text;
  }
  return "";
}

// Rust owns retrieval, capture, opt-in handoff, and activity reporting for every host.
function runHook(prompt, cwd, sessionID) {
  const proc = spawnSync(DOTENGRAM_BIN, ["hook", "--agent", "opencode"], {
    input: JSON.stringify({
      hook_event_name: "UserPromptSubmit",
      agent: "opencode",
      session_id: sessionID || "",
      prompt,
      cwd,
    }),
    encoding: "utf8",
    timeout: 3000,
  });
  if (proc.status !== 0 || !proc.stdout) return {};
  return JSON.parse(proc.stdout);
}

function parseResult(result) {
  // Strip the legacy footer when a previous CLI is still on PATH.
  const text = result.hookSpecificOutput?.additionalContext?.split("\n[Visibility:")[0]?.trim() || "";
  const rawNotice = (result.systemMessage || "").trim();
  const description = rawNotice ? rawNotice.replace(/^●\s*/, "") : "";
  return { text, rawNotice, description };
}

// Shared by the server and TUI entries (used for save-only turns or fallback hosts).
const activity = {
  id: "dotengram",
  methods: {},
  events: {
    notice: {
      schema: {
        type: "object",
        properties: { sessionID: { type: "string" }, message: { type: "string" } },
        required: ["sessionID", "message"],
        additionalProperties: false,
      },
    },
  },
};

export default {
  id: "dotengram",
  async setup(ctx) {
    if (ctx.ui && ctx.client?.rpc) {
      return ctx.client.rpc(activity).events.on("notice", ({ data }) => {
        if (ctx.ui.router.current().sessionID === data.sessionID) {
          ctx.ui.toast.show({ message: data.message, variant: "info" });
        }
      });
    }
    if (!ctx?.session?.hook) return;
    let channel;
    try {
      channel = await ctx.rpc?.register(activity, {});
    } catch { /* Older hosts can still recall without a UI. */ }

    const pendingBySession = new Map();
    const handledMessages = new Set();
    const fallbackCache = new Map();

    const rememberHandled = (key) => {
      if (!key) return;
      if (handledMessages.size >= 128) handledMessages.delete(handledMessages.values().next().value);
      handledMessages.add(key);
    };

    await ctx.session.hook("prompt", ({ sessionID, messageID, prompt }) => {
      const text = unwrapOuterQuotes(extractPromptText(prompt));
      if (text.length < 3 || text.startsWith("Generate a title")) return;
      if (pendingBySession.size >= 64) pendingBySession.delete(pendingBySession.keys().next().value);
      pendingBySession.set(sessionID, {
        messageID,
        prompt: text,
        cwd: ctx.location?.directory || process.cwd(),
      });
    });

    await ctx.session.hook("experimental.step", async (step) => {
      try {
        if (!step?.first) return;
        const req = pendingBySession.get(step.sessionID);
        if (!req) return;
        pendingBySession.delete(step.sessionID);
        rememberHandled(JSON.stringify([step.sessionID, req.messageID, req.prompt]));

        const { text, rawNotice, description } = parseResult(runHook(req.prompt, req.cwd, step.sessionID));
        if (text) {
          step.messages.push(description ? { text, description } : { text });
        } else if (rawNotice) {
          await channel?.events.emit("notice", { sessionID: step.sessionID, message: rawNotice });
        }
      } catch {
        // A missing engine or unsupported UI must not interrupt the agent.
      }
    });

    await ctx.session.hook("context", async (turn) => {
      try {
        if (turn?.agent === "title" || !Array.isArray(turn.system)) return;
        const prompt = extractLastUserText(turn.messages);
        if (prompt.length < 3 || prompt.startsWith("Generate a title")) return;
        const last = turn.messages.findLast((m) => m.role === "user");
        const id = last?.id || last?.info?.id;
        if (handledMessages.has(JSON.stringify([turn.sessionID, id, prompt]))) return;

        const cwd = ctx.location?.directory || process.cwd();
        const key = id && JSON.stringify([cwd, turn.sessionID, id, prompt]);
        let parsed = key && fallbackCache.get(key);
        const fresh = !parsed;
        if (fresh) {
          parsed = parseResult(runHook(prompt, cwd, turn.sessionID));
          if (fallbackCache.size >= 64) fallbackCache.delete(fallbackCache.keys().next().value);
          if (key) fallbackCache.set(key, parsed);
        }
        if (parsed.text && !turn.system.some((s) => (s?.text ?? s) === parsed.text)) {
          turn.system.push(typeof turn.system[0] === "string" ? parsed.text : { type: "text", text: parsed.text });
        }
        if (fresh && parsed.rawNotice) {
          await channel?.events.emit("notice", { sessionID: turn.sessionID, message: parsed.rawNotice });
        }
      } catch {
        // A missing engine or unsupported UI must not interrupt the agent.
      }
    });
  },
};
