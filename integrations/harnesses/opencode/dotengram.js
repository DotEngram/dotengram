/**
 * DotEngram zero-click auto-fire memory plugin for OpenCode (v2.x).
 *
 * Drop this file into `~/.config/opencode/plugins/dotengram.js` (global)
 * or `.opencode/plugins/dotengram.js` (per project).
 *
 * - Auto-recalls relevant memories before every turn (~3 ms; 0 tokens off-topic)
 * - 3-band write-intent:
 *     * >= 0.80 clear directive: auto-saves directly via `engram capture-hook`
 *       (speech-hardened & injection-filtered; opt-out via ENGRAM_AUTO_SAVE=0)
 *     * 0.45-0.79 borderline: injects a brief Memory Nudge so the agent can clean up & save
 * - Status indicator via `ENGRAM_DISPLAY=none|compact|expanded` (default: `compact`)
 * - 100% local: zero network calls, zero telemetry, zero prompt logging
 * - Fails open cleanly so it can never block a turn
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";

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
    join(cwd || process.cwd(), ".engram", "engram-1-multilingual.engram.model"),
    join(cwd || process.cwd(), ".engram", "engram-1.engram.model"),
    join(homedir(), ".engram", "models", "engram-1-multilingual.engram.model"),
    join(homedir(), ".engram", "models", "engram-1.engram.model"),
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

function tryAutoCapture(cart, prompt, env, neuralConfirmed = false) {
  const jsonl = join(dirname(cart), basename(cart) === "me.engram" ? "me.jsonl" : "blocks.jsonl");
  const args = ["capture-hook", "--jsonl", jsonl, "--cart", cart];
  if (neuralConfirmed) args.push("--neural-confirmed");
  const proc = spawnSync(
    ENGRAM_BIN,
    args,
    {
      input: JSON.stringify({ user_message: prompt }),
      encoding: "utf8",
      timeout: 3000,
      env,
    },
  );
  if (proc.status !== 0 || !proc.stdout || !proc.stdout.trim()) return null;
  try {
    return JSON.parse(proc.stdout);
  } catch {
    return null;
  }
}

function getDisplayMode() {
  const v = (process.env.ENGRAM_DISPLAY || "compact").trim().toLowerCase();
  if (v === "none" || v === "off" || v === "silent" || v === "0") return "none";
  if (v === "expanded" || v === "verbose" || v === "full") return "expanded";
  return "compact";
}

function previewText(str, maxChars = 76) {
  const oneLine = String(str || "").replace(/\s+/g, " ").replace(/`/g, "").trim();
  if (oneLine.length <= maxChars) return oneLine;
  return `${oneLine.slice(0, maxChars).trimEnd()}…`;
}

function enrichPrompt(prompt, cwd) {
  const clean = (prompt || "").trim();
  if (clean.length < 3 || clean.startsWith("Generate a title")) return null;

  const cart = findCartridge(cwd);
  if (!cart) return null;

  const cacheKey = `${cart}\0${clean}`;
  if (promptCache.has(cacheKey)) {
    return promptCache.get(cacheKey);
  }

  const model = findModel(cwd);
  const env = { ...process.env, OMP_NUM_THREADS: "2" };
  if (model && !env.ENGRAM_MODEL) env.ENGRAM_MODEL = model;

  const args = ["enrich", cart, clean, "--adaptive-k", "--write-intent"];
  if (model) args.push("--model", model);

  const proc = spawnSync(ENGRAM_BIN, args, {
    encoding: "utf8",
    timeout: 3000,
    env,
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
  const wiScore = Number(res.write_intent_score || 0);
  const wiNudge = Boolean(res.write_intent_nudge);
  const wiUsedHead = Boolean(res.write_intent_used_head);
  let wallMs = Number(res.wall_ms || 0);
  const toks = Number(res.total_tokens || 0);

  const autoSave = (process.env.ENGRAM_AUTO_SAVE ?? "1") !== "0";
  let savedKey = "";
  let savedVer = 0;
  let savedSup = 0;
  let nudgeText = "";
  if (wiScore >= 0.8 && autoSave && clean.length <= 600) {
    const cap = tryAutoCapture(cart, clean, env, wiUsedHead);
    if (cap && cap.captured && !cap.blocked_sec) {
      savedKey = String(cap.key || "memory");
      savedVer = Number(cap.version || 1);
      savedSup = Number(cap.superseded || 0);
      wallMs += Number(cap.wall_ms || 0);
    }
  }
  if (!savedKey && (wiNudge || wiScore >= 0.45)) {
    nudgeText = `The user may have stated a persistent decision or preference (confidence ${wiScore.toFixed(2)}). If it should be remembered across threads, clean up any typos/context and save it via engram_remember.`;
  }

  if (blocks.length === 0 && !savedKey && !nudgeText) {
    promptCache.set(cacheKey, null);
    return null;
  }

  const displayMode = getDisplayMode();
  const parts = [];
  if (blocks.length > 0) {
    const noun = blocks.length === 1 ? "memory" : "memories";
    parts.push(`recalled ${blocks.length} ${noun}`);
  }
  const isUpdate = Boolean(savedKey && savedSup > 0 && savedVer > 1);
  if (savedKey) {
    parts.push(
      isUpdate
        ? `updated 1 memory (${savedKey} v${savedVer - 1} → v${savedVer})`
        : `saved 1 memory (${savedKey})`,
    );
  }
  const detail = blocks.length > 0 ? `${wallMs.toFixed(2)} ms, ${toks} tok` : `${wallMs.toFixed(2)} ms`;
  const badgeLine = parts.length > 0 ? `● DotEngram · ${parts.join(", ")} (${detail})` : "";

  const lines = [];
  if (blocks.length > 0) {
    lines.push("[DotEngram Memory — auto-retrieved locally]");
    blocks.forEach((b, i) => {
      const badge = i < badges.length && badges[i] ? `${badges[i]} ` : "";
      lines.push(`- ${badge}${b}`);
    });
  }
  if (savedKey) {
    lines.push(
      isUpdate
        ? `[DotEngram Auto-Updated] Superseded memory under key \`${savedKey}\` (v${savedVer - 1} → v${savedVer}).`
        : `[DotEngram Auto-Saved] Stored clear directive under key \`${savedKey}\`.`,
    );
  }
  if (nudgeText) {
    lines.push(`[DotEngram Memory Nudge] ${nudgeText}`);
  }
  if (displayMode !== "none" && badgeLine) {
    if (displayMode === "expanded") {
      const exp = [`*${badgeLine}*`];
      blocks.forEach((b) => exp.push(`*  · ${previewText(b)}*`));
      if (savedKey) {
        exp.push(`*  · ${isUpdate ? "updated" : "saved"} \`${savedKey}\`: ${previewText(clean)}*`);
      }
      lines.push(
        `[Visibility: If you used, saved, or updated any memory above, end your final reply with a blank line followed by this exact muted status block:\n${exp.join("\n")}]`,
      );
    } else {
      lines.push(
        `[Visibility: If you used, saved, or updated any memory above, end your final reply with a blank line followed by this exact muted status line: \`*${badgeLine}*\`]`,
      );
    }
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
        if (turn?.agent === "title") return;
        const prompt = extractLastUserText(turn?.messages);
        if (!prompt) return;

        const mem = enrichPrompt(prompt, process.cwd());
        if (!mem) return;

        if (Array.isArray(turn.system) && turn.system.length > 0) {
          const first = turn.system[0];
          if (typeof first === "string") {
            if (!first.includes("[DotEngram")) {
              turn.system[0] = `${first}\n\n${mem}`;
            }
          } else if (first && typeof first.text === "string") {
            if (!first.text.includes("[DotEngram")) {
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
