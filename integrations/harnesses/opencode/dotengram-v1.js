/**
 * DotEngram memory plugin for OpenCode v1.x (~/.config/opencode/plugins/dotengram.js).
 * Rust (`dotengram hook --agent opencode`) owns retrieval, capture, handoff, and sanitization.
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const installed = join(homedir(), ".local", "bin", "dotengram");
const DOTENGRAM_BIN = process.env.DOTENGRAM_BIN || (existsSync(installed) ? installed : "dotengram");

function unwrapOuterQuotes(s) {
  return s.length >= 4 && s.startsWith('"') && s.endsWith('"') && !s.slice(1, -1).includes('"')
    ? s.slice(1, -1).trim()
    : s;
}

function extractPromptText(p) {
  if (typeof p === "string") return p.trim();
  if (Array.isArray(p)) return p.map(extractPromptText).filter(Boolean).join("\n").trim();
  if (!p || typeof p !== "object" || p.synthetic || (p.type && p.type !== "text")) return "";
  if (typeof p.text === "string" && p.text.trim()) return p.text.trim();
  if (Array.isArray(p.parts)) return extractPromptText(p.parts);
  if (Array.isArray(p.content)) return extractPromptText(p.content);
  return "";
}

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
  return proc.status === 0 && proc.stdout ? JSON.parse(proc.stdout) : {};
}

export default async function dotengramPlugin(ctx) {
  const defaultCwd = ctx?.directory || ctx?.worktree || process.cwd();
  const pending = new Map();

  return {
    "chat.message": async (input, output) => {
      try {
        const sid = input?.sessionID || output?.message?.sessionID || "";
        const prompt = unwrapOuterQuotes(extractPromptText(output?.parts));
        if (prompt.length < 3 || prompt.startsWith("Generate a title")) {
          pending.delete(sid);
          return;
        }
        const res = runHook(prompt, defaultCwd, sid);
        const text = res.hookSpecificOutput?.additionalContext?.split("\n[Visibility:")[0]?.trim() || "";
        const notice = (res.systemMessage || "").trim();
        if (pending.size >= 64) pending.delete(pending.keys().next().value);
        if (text) pending.set(sid, text);
        else pending.delete(sid);
        if (notice && ctx?.client?.tui?.showToast) {
          Promise.resolve(ctx.client.tui.showToast({ body: { message: notice, variant: "info" } })).catch(() => {});
        }
      } catch { /* Fail open so memory lookup never interrupts the agent. */ }
    },

    "experimental.chat.system.transform": async (input, output) => {
      try {
        if (!Array.isArray(output?.system)) return;
        if (output.system.some((s) => typeof s === "string" && /title generator|generate a (?:brief |short )?title/i.test(s))) return;
        const text = pending.get(input?.sessionID || "");
        if (text && !output.system.includes(text)) output.system.push(text);
      } catch { /* Fail open. */ }
    },
  };
}
