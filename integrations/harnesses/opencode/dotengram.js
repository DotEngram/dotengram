/**
 * DotEngram zero-click auto-fire memory plugin for OpenCode (v2.x).
 *
 * Drop this file into `~/.config/opencode/plugins/dotengram.js` (global)
 * or `.opencode/plugins/dotengram.js` (per project).
 *
 * - Runs automatically before every prompt (zero tool calls, ~3 ms local)
 * - Auto-discovers `.engram/project.engram` (or `~/.engram/me.engram`)
 * - Shows a muted 1-line recall footer by default (`ENGRAM_VISIBLE=0` for silent mode)
 * - Fails open cleanly so it can never block a turn
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const ENGRAM_BIN = process.env.ENGRAM_BIN || "engram";
const promptCache = new Map();

function findCartridge(cwd) {
  if (process.env.ENGRAM_CARTRIDGE && existsSync(process.env.ENGRAM_CARTRIDGE)) {
    return process.env.ENGRAM_CARTRIDGE;
  }
  const candidates = [
    join(cwd || process.cwd(), ".engram", "project.engram"),
    join(homedir(), ".engram", "me.engram"),
  ];
  return candidates.find((p) => existsSync(p)) || null;
}

function findModel(cwd) {
  if (process.env.ENGRAM_MODEL && existsSync(process.env.ENGRAM_MODEL)) {
    return process.env.ENGRAM_MODEL;
  }
  const candidates = [
    join(cwd || process.cwd(), ".engram", "engram-1.engram.model"),
    join(homedir(), ".engram", "models", "engram-1.engram.model"),
    join(homedir(), ".engram", "engram-1.engram.model"),
  ];
  return candidates.find((p) => existsSync(p)) || null;
}

function extractLastUserText(messages) {
  if (!Array.isArray(messages)) return "";
  for (let i = messages.length - 1; i >= 0; i--) {
    const m = messages[i];
    if (!m || m.role !== "user") continue;
    if (typeof m.content === "string" && m.content.trim()) {
      return m.content.trim();
    }
    const items = Array.isArray(m.content)
      ? m.content
      : Array.isArray(m.parts)
        ? m.parts
        : [];
    const texts = items
      .filter((p) => p && typeof p.text === "string" && p.text.trim())
      .map((p) => p.text.trim());
    if (texts.length > 0) return texts.join("\n");
  }
  return "";
}

function enrichPrompt(prompt, cwd) {
  const clean = (prompt || "").trim();
  if (clean.length < 3) return null;

  const cart = findCartridge(cwd);
  if (!cart) return null;

  const cacheKey = `${cart}\0${clean}`;
  if (promptCache.has(cacheKey)) {
    return promptCache.get(cacheKey);
  }

  const args = ["enrich", cart, clean, "--adaptive-k", "--write-intent"];
  const model = findModel(cwd);
  if (model) args.push("--model", model);

  const proc = spawnSync(ENGRAM_BIN, args, {
    encoding: "utf8",
    timeout: 3000,
    env: { ...process.env, OMP_NUM_THREADS: "2" },
  });

  if (proc.status !== 0 || !proc.stdout || !proc.stdout.trim()) {
    return null;
  }

  let res;
  try {
    res = JSON.parse(proc.stdout);
  } catch {
    return null;
  }

  const blocks = Array.isArray(res.blocks) ? res.blocks : [];
  const badges = Array.isArray(res.conflict_badges) ? res.conflict_badges : [];
  const nudge = (res.write_intent_nudge || "").trim();
  const wallMs = Number(res.wall_ms || 0);
  const toks = Number(res.total_tokens || 0);

  if (blocks.length === 0 && !nudge) {
    promptCache.set(cacheKey, null);
    return null;
  }

  const visible = (process.env.ENGRAM_VISIBLE ?? "1") !== "0";
  const noun = blocks.length === 1 ? "memory" : "memories";
  const badgeLine = `● DotEngram · recalled ${blocks.length} ${noun} (${wallMs.toFixed(2)} ms, ${toks} tok)`;

  const lines = ["[DotEngram Memory — auto-retrieved locally]"];
  blocks.forEach((b, i) => {
    const badge = i < badges.length && badges[i] ? `${badges[i]} ` : "";
    lines.push(`- ${badge}${b}`);
  });
  if (nudge) {
    lines.push(`[Memory Nudge] ${nudge}`);
  }
  if (visible && blocks.length > 0) {
    lines.push(
      `[Visibility: If you used any memory above, end your final reply with a blank line followed by this exact muted status line: \`*${badgeLine}*\`]`,
    );
  }

  const formatted = lines.join("\n");
  if (promptCache.size > 64) promptCache.clear();
  promptCache.set(cacheKey, formatted);
  return formatted;
}

export default {
  id: "dotengram",
  async setup(ctx) {
    if (!ctx?.session?.hook) return;
    await ctx.session.hook("context", async (turn) => {
      try {
        const prompt = extractLastUserText(turn?.messages);
        if (!prompt) return;

        const mem = enrichPrompt(prompt, process.cwd());
        if (!mem) return;

        if (Array.isArray(turn.system) && turn.system.length > 0) {
          const first = turn.system[0];
          if (typeof first === "string") {
            if (!first.includes("[DotEngram Memory")) {
              turn.system[0] = `${first}\n\n${mem}`;
            }
          } else if (first && typeof first.text === "string") {
            if (!first.text.includes("[DotEngram Memory")) {
              turn.system[0] = { ...first, text: `${first.text}\n\n${mem}` };
            }
          }
        }
      } catch {
        // fail open
      }
    });
  },
};
