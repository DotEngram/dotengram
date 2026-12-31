#!/usr/bin/env sh
# DotEngram (.engram) Zero-Dependency POSIX Installer
# Homepage: https://dotengram.com
# Source:   https://github.com/DotEngram/engram
#
# Privacy & transparency guarantee:
#   - 100% local execution. Zero telemetry, zero analytics, zero prompt logging.
#   - Binary downloads are verified against SHA-256 checksums before installation.
#   - Never scans or modifies AI tool configs silently: interactive installs ask
#     explicitly first; non-interactive shells skip wiring unless --connect is passed.
#   - Every modified JSON config is backed up (*.dotengram.bak) and safely merged.
#   - Fully reversible anytime via: sh install.sh --uninstall-hooks
set -eu

REPO="DotEngram/engram"
PREFIX="${PREFIX:-$HOME/.local}"
CC_BIN="${CC:-cc}"
VERSION="${ENGRAM_VERSION:-latest}"
FROM_SOURCE=0
DRY_RUN=0
CONNECT_MODE="ask"   # ask | yes | no
UNINSTALL_HOOKS=0
MODEL_CHOICE="engram-1"  # engram-1 | engram-1-multilingual | none
MODEL_MODE="ask"         # ask | flag
if [ "${ENGRAM_NO_MODEL:-0}" = "1" ]; then
  MODEL_CHOICE="none"
  MODEL_MODE="flag"
fi

while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix)
      shift
      if [ "$#" -eq 0 ]; then
        echo "install.sh: --prefix requires a directory argument" >&2
        exit 2
      fi
      PREFIX="$1"
      ;;
    --prefix=*)
      PREFIX="${1#--prefix=}"
      ;;
    --version)
      shift
      if [ "$#" -eq 0 ]; then
        echo "install.sh: --version requires a tag (e.g. v1.0.0 or latest)" >&2
        exit 2
      fi
      VERSION="$1"
      ;;
    --version=*)
      VERSION="${1#--version=}"
      ;;
    --from-source)
      FROM_SOURCE=1
      ;;
    --dry-run)
      DRY_RUN=1
      ;;
    --connect|--yes|-y)
      CONNECT_MODE="yes"
      ;;
    --no-hooks|--no-connect)
      CONNECT_MODE="no"
      ;;
    --no-model)
      MODEL_CHOICE="none"
      MODEL_MODE="flag"
      ;;
    --english)
      MODEL_CHOICE="engram-1"
      MODEL_MODE="flag"
      ;;
    --multilingual)
      MODEL_CHOICE="engram-1-multilingual"
      MODEL_MODE="flag"
      ;;
    --uninstall-hooks)
      UNINSTALL_HOOKS=1
      ;;
    -h|--help)
      cat <<EOF
Usage: sh install.sh [OPTIONS]

Installs the DotEngram ('engram') CLI from https://github.com/${REPO}.

Options:
  --prefix <dir>      Install directory prefix (default: \$HOME/.local)
  --version <tag>     Release tag to download (default: latest)
  --from-source       Compile directly from local src/engram.c via \${CC:-cc}
  --english           Download English local model (20 MB, default)
  --multilingual      Download 14-language local model (68 MB)
  --no-model          Skip downloading the local AI model
  --connect, --yes    Auto-scan installed coding CLIs and connect local hooks
  --no-hooks          Install binary only (do not scan or touch AI tool configs)
  --uninstall-hooks   Cleanly remove DotEngram hooks/plugins from AI tool configs
  --dry-run           Print detected platform and plan without writing any files
  -h, --help          Show this help message

Environment: PREFIX, CC, ENGRAM_VERSION, ENGRAM_NO_MODEL, HF_TOKEN
EOF
      exit 0
      ;;
    *)
      echo "install.sh: unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

install_hook_scripts() {
  HOOK_DIR="${HOME}/.engram/hooks"
  HOOK_PY="${HOOK_DIR}/engram-hook.py"
  mkdir -p "${HOOK_DIR}"

  if [ -f "${SCRIPT_DIR}/integrations/hooks/engram-hook.py" ]; then
    cp "${SCRIPT_DIR}/integrations/hooks/engram-hook.py" "${HOOK_PY}"
  else
    cat <<'PYHOOK' > "${HOOK_PY}"
#!/usr/bin/env python3
"""Universal DotEngram auto-fire hook for Claude Code, Codex, Gemini/Antigravity, and T3 Code.
100% local: zero network calls, zero telemetry, zero prompt logging.
- Auto-recalls relevant memories on every prompt (~3 ms; 0 tokens on off-topic turns).
- 3-band write-intent:
    * score >= 0.80 (clear directive): auto-saves directly via `engram capture-hook`
      (speech-hardened, prompt-injection-filtered, opt-out via ENGRAM_AUTO_SAVE=0).
    * 0.45 <= score < 0.80 (contextual/borderline): injects a brief Memory Nudge so
      the agent can clean up typos/context and save via `engram_remember`.
    * score < 0.45: zero writes, zero nudge.
- Shows a sleek 1-line status footer when ENGRAM_VISIBLE != "0" (default ON).
- Always fails open (`{}`) so it can never block a turn.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def extract_clean_prompt(raw_text: str) -> str:
    txt = (raw_text or "").strip()
    m = re.search(r"<user_request>\s*(.*?)\s*</user_request>", txt, re.DOTALL | re.IGNORECASE)
    if m:
        txt = m.group(1).strip()
    txt = re.sub(r"\[Attached image .*?\]", "", txt, flags=re.DOTALL).strip()
    return txt


def find_engram_bin() -> str:
    env_bin = os.environ.get("ENGRAM_BIN")
    if env_bin and os.path.exists(env_bin):
        return env_bin
    found = shutil.which("engram")
    if found:
        return found
    local_bin = Path.home() / ".local" / "bin" / "engram"
    return str(local_bin) if local_bin.exists() else ""


def find_cartridge(cwd: str) -> str:
    env_cart = os.environ.get("ENGRAM_CARTRIDGE")
    if env_cart and os.path.exists(env_cart):
        return env_cart
    cur = Path(cwd).resolve()
    for parent in [cur] + list(cur.parents):
        cand = parent / ".engram" / "project.engram"
        if cand.exists():
            return str(cand)
        if (parent / ".git").exists():
            break
    me_cart = Path.home() / ".engram" / "me.engram"
    return str(me_cart) if me_cart.exists() else ""


def find_model() -> str:
    env_m = os.environ.get("ENGRAM_MODEL")
    if env_m and os.path.exists(env_m):
        return env_m
    models_dir = Path.home() / ".engram" / "models"
    for name in ("engram-1-multilingual.engram.model", "engram-1.engram.model"):
        p = models_dir / name
        if p.exists():
            return str(p)
    return ""


def try_auto_capture(engram_bin: str, cart: str, prompt: str, env: dict, neural_confirmed: bool = False) -> dict:
    """Direct auto-save for clear standalone directives (speech-hardened & injection-filtered)."""
    cart_p = Path(cart)
    jsonl_p = cart_p.with_name("me.jsonl" if cart_p.name == "me.engram" else "blocks.jsonl")
    if not jsonl_p.parent.is_dir():
        return {}
    cmd = [engram_bin, "capture-hook", "--jsonl", str(jsonl_p), "--cart", str(cart_p)]
    if neural_confirmed:
        cmd.append("--neural-confirmed")
    try:
        proc = subprocess.run(
            cmd,
            input=json.dumps({"user_message": prompt}, ensure_ascii=False),
            capture_output=True,
            text=True,
            timeout=3.0,
            env=env,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return json.loads(proc.stdout)
    except Exception:
        pass
    return {}


def main() -> None:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        print("{}")
        return

    event = payload.get("hookEventName") or payload.get("hook_event_name") or ""
    if event == "PreInvocation":
        if int(payload.get("invocationNum", 0)) != 0:
            print("{}")
            return
        raw_prompt = payload.get("lastUserInput") or ""
    else:
        raw_prompt = (
            payload.get("prompt")
            or payload.get("userPrompt")
            or payload.get("lastUserInput")
            or ""
        )

    prompt = extract_clean_prompt(raw_prompt)
    cwd = payload.get("cwd") or os.getcwd()
    engram_bin = find_engram_bin()
    cart = find_cartridge(cwd)
    if not prompt or len(prompt) < 3 or not engram_bin or not cart:
        print("{}")
        return

    env = os.environ.copy()
    env.setdefault("OMP_NUM_THREADS", "2")
    model = find_model()
    if model:
        env.setdefault("ENGRAM_MODEL", model)

    cmd = [engram_bin, "enrich", cart, prompt, "--adaptive-k", "--write-intent"]
    if model:
        cmd += ["--model", model]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3.0, env=env)
        if proc.returncode != 0 or not proc.stdout.strip():
            print("{}")
            return
        res = json.loads(proc.stdout)
    except Exception:
        print("{}")
        return

    blocks = res.get("blocks") or []
    badges = res.get("conflict_badges") or []
    wi_score = float(res.get("write_intent_score") or 0.0)
    wi_nudge = bool(res.get("write_intent_nudge"))
    wi_used_head = bool(res.get("write_intent_used_head"))
    wall_ms = float(res.get("wall_ms") or 0.0)
    toks = int(res.get("total_tokens") or 0)

    # 3-band write-intent: >=0.80 direct auto-save on clear directives; 0.45-0.79 agent nudge
    auto_save_enabled = os.environ.get("ENGRAM_AUTO_SAVE", "1") != "0"
    saved_key = ""
    nudge_text = ""
    if wi_score >= 0.80 and auto_save_enabled and len(prompt) <= 600:
        cap = try_auto_capture(engram_bin, cart, prompt, env, neural_confirmed=wi_used_head)
        if cap.get("captured") and not cap.get("blocked_sec"):
            saved_key = str(cap.get("key") or "memory")
            wall_ms += float(cap.get("wall_ms") or 0.0)
    if not saved_key and (wi_nudge or wi_score >= 0.45):
        nudge_text = (
            f"The user may have stated a persistent decision or preference (confidence {wi_score:.2f}). "
            "If it should be remembered across threads, clean up any typos/context and save it via engram_remember."
        )

    if not blocks and not saved_key and not nudge_text:
        print("{}")
        return

    visible = os.environ.get("ENGRAM_VISIBLE", "1") != "0"
    status_parts = []
    if blocks:
        noun = "memory" if len(blocks) == 1 else "memories"
        status_parts.append(f"recalled {len(blocks)} {noun}")
    if saved_key:
        status_parts.append(f"saved 1 memory ({saved_key})")
    detail = f"{wall_ms:.2f} ms, {toks} tok" if blocks else f"{wall_ms:.2f} ms"
    badge_line = f"● DotEngram · {', '.join(status_parts)} ({detail})" if status_parts else ""

    lines = []
    if blocks:
        lines.append("[DotEngram Memory — auto-retrieved locally]")
        for i, b in enumerate(blocks):
            badge = badges[i] if i < len(badges) and badges[i] else ""
            lines.append(f"- {badge + ' ' if badge else ''}{b}")
    if saved_key:
        lines.append(f"[DotEngram Auto-Saved] Stored clear directive under key `{saved_key}`.")
    if nudge_text:
        lines.append(f"[DotEngram Memory Nudge] {nudge_text}")
    if visible and badge_line:
        lines.append(
            f"[Visibility: If you used or saved any memory above, end your final reply with a blank line followed by this exact muted status line: `*{badge_line}*`]"
        )
    ctx = "\n".join(lines)

    if event == "PreInvocation":
        sys_msg_obj = {"systemMessage": ctx}
        if visible and badge_line:
            preview = (
                blocks[0][:90].replace("\n", " ") + ("…" if len(blocks[0]) > 90 else "")
                if blocks
                else f"saved `{saved_key}`"
            )
            sys_msg_obj["metadata"] = {"user_markdown": f"> **{badge_line}** — _{preview}_"}
        out = {"injectSteps": [{"systemMessage": sys_msg_obj}]}
    else:
        out = {
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": ctx,
            }
        }
        if visible and badge_line:
            out["systemMessage"] = badge_line
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
PYHOOK
  fi
  chmod 755 "${HOOK_PY}"
}

write_opencode_plugin() {
  OC_PLUG_DIR="${HOME}/.config/opencode/plugins"
  OC_PLUG_FILE="${OC_PLUG_DIR}/dotengram.js"
  mkdir -p "${OC_PLUG_DIR}"

  if [ -f "${SCRIPT_DIR}/integrations/harnesses/opencode/dotengram.js" ]; then
    cp "${SCRIPT_DIR}/integrations/harnesses/opencode/dotengram.js" "${OC_PLUG_FILE}"
  else
    cat <<'JSHOOK' > "${OC_PLUG_FILE}"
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
 * - Shows a muted 1-line status footer by default (`ENGRAM_VISIBLE=0` for silent mode)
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
  let nudgeText = "";
  if (wiScore >= 0.8 && autoSave && clean.length <= 600) {
    const cap = tryAutoCapture(cart, clean, env, wiUsedHead);
    if (cap && cap.captured && !cap.blocked_sec) {
      savedKey = String(cap.key || "memory");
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

  const visible = (process.env.ENGRAM_VISIBLE ?? "1") !== "0";
  const parts = [];
  if (blocks.length > 0) {
    const noun = blocks.length === 1 ? "memory" : "memories";
    parts.push(`recalled ${blocks.length} ${noun}`);
  }
  if (savedKey) {
    parts.push(`saved 1 memory (${savedKey})`);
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
    lines.push(`[DotEngram Auto-Saved] Stored clear directive under key \`${savedKey}\`.`);
  }
  if (nudgeText) {
    lines.push(`[DotEngram Memory Nudge] ${nudgeText}`);
  }
  if (visible && badgeLine) {
    lines.push(
      `[Visibility: If you used or saved any memory above, end your final reply with a blank line followed by this exact muted status line: \`*${badgeLine}*\`]`,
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
JSHOOK
  fi
}

manage_cli_hooks() {
  ACTION="$1"   # connect | uninstall
  if ! command -v python3 >/dev/null 2>&1; then
    echo "Note: python3 not found; skipping automatic JSON config merge." >&2
    echo "You can connect your AI tools manually using integrations/README.md." >&2
    return 0
  fi

  if [ "${ACTION}" = "connect" ]; then
    install_hook_scripts
  fi

  ENGRAM_PREFIX="${PREFIX}" python3 - "${ACTION}" <<'PYMERGE'
import json
import os
import shutil
import sys
from pathlib import Path

action = sys.argv[1]
home = Path.home()
prefix = os.environ.get("ENGRAM_PREFIX", str(home / ".local"))
engram_bin = str(Path(prefix) / "bin" / "engram")
hook_py = str(home / ".engram" / "hooks" / "engram-hook.py")
hook_cmd = f"python3 {hook_py}"
opencode_plugin = home / ".config" / "opencode" / "plugins" / "dotengram.js"


def is_dotengram_entry(obj) -> bool:
    if isinstance(obj, dict):
        cmd = str(obj.get("command", ""))
        if "engram-hook.py" in cmd:
            return True
        inner = obj.get("hooks")
        if isinstance(inner, list) and any(is_dotengram_entry(h) for h in inner):
            return True
    return False


def load_json_safe(path: Path):
    if not path.exists():
        return {}, False
    raw = path.read_text(encoding="utf-8")
    if not raw.strip():
        return {}, True
    return json.loads(raw), True


def save_json_with_backup(path: Path, data: dict, existed: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if existed:
        bak = path.with_name(path.name + ".dotengram.bak")
        if not bak.exists():
            shutil.copy2(path, bak)
    tmp = path.with_name(path.name + ".dotengram.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def merge_nested_user_prompt_hook(path: Path, include_matcher: bool) -> str:
    try:
        data, existed = load_json_safe(path)
    except Exception as exc:
        return f"skipped ({path}: invalid JSON: {exc})"
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        return f"skipped ({path}: unexpected hooks structure)"
    ups = hooks.setdefault("UserPromptSubmit", [])
    if not isinstance(ups, list):
        return f"skipped ({path}: unexpected UserPromptSubmit structure)"

    if action == "connect":
        if any(is_dotengram_entry(item) for item in ups):
            return f"already connected ({path})"
        entry = {
            "hooks": [
                {"type": "command", "command": hook_cmd, "timeout": 5}
            ]
        }
        if include_matcher:
            entry = {"matcher": "", **entry}
        ups.append(entry)
        save_json_with_backup(path, data, existed)
        return f"connected ({path})"
    else:
        if not existed:
            return ""
        new_ups = [item for item in ups if not is_dotengram_entry(item)]
        if len(new_ups) == len(ups):
            return ""
        if new_ups:
            hooks["UserPromptSubmit"] = new_ups
        else:
            hooks.pop("UserPromptSubmit", None)
        if not hooks:
            data.pop("hooks", None)
        save_json_with_backup(path, data, existed)
        return f"disconnected ({path})"


def merge_gemini_pre_invocation(path: Path) -> str:
    try:
        data, existed = load_json_safe(path)
    except Exception as exc:
        return f"skipped ({path}: invalid JSON: {exc})"
    pre = data.setdefault("PreInvocation", [])
    if not isinstance(pre, list):
        return f"skipped ({path}: unexpected PreInvocation structure)"

    if action == "connect":
        if any(is_dotengram_entry(item) for item in pre):
            return f"already connected ({path})"
        pre.append({"command": hook_cmd, "timeout": 5})
        save_json_with_backup(path, data, existed)
        return f"connected ({path})"
    else:
        if not existed:
            return ""
        new_pre = [item for item in pre if not is_dotengram_entry(item)]
        if len(new_pre) == len(pre):
            return ""
        if new_pre:
            data["PreInvocation"] = new_pre
        else:
            data.pop("PreInvocation", None)
        save_json_with_backup(path, data, existed)
        return f"disconnected ({path})"


def merge_cursor_mcp(path: Path) -> str:
    try:
        data, existed = load_json_safe(path)
    except Exception as exc:
        return f"skipped ({path}: invalid JSON: {exc})"
    servers = data.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        return f"skipped ({path}: unexpected mcpServers structure)"

    if action == "connect":
        if "engram" in servers:
            return f"already connected ({path})"
        servers["engram"] = {
            "command": engram_bin if os.path.exists(engram_bin) else "engram",
            "args": ["mcp", ".engram/blocks.jsonl", ".engram/project.engram"],
        }
        save_json_with_backup(path, data, existed)
        return f"connected ({path})"
    else:
        if not existed or "engram" not in servers:
            return ""
        servers.pop("engram", None)
        if not servers:
            data.pop("mcpServers", None)
        save_json_with_backup(path, data, existed)
        return f"disconnected ({path})"


results = []
codex_wired = False

# 1. Claude Code
claude_dir = home / ".claude"
if claude_dir.is_dir() or (action == "connect" and shutil.which("claude")):
    r = merge_nested_user_prompt_hook(claude_dir / "settings.json", include_matcher=True)
    if r:
        results.append(("Claude Code", r))

# 2. Gemini CLI / Antigravity / T3 Code
gemini_dir = home / ".gemini"
t3_dir = home / ".t3"
if gemini_dir.is_dir() or t3_dir.is_dir() or (action == "connect" and shutil.which("gemini")):
    r = merge_gemini_pre_invocation(gemini_dir / "config" / "hooks.json")
    if r:
        results.append(("Gemini / T3 Code", r))

# 3. OpenAI Codex CLI
codex_dir = home / ".codex"
if codex_dir.is_dir() or (action == "connect" and shutil.which("codex")):
    r = merge_nested_user_prompt_hook(codex_dir / "hooks.json", include_matcher=False)
    if r:
        results.append(("Codex CLI", r))
        if action == "connect" and "connected" in r:
            codex_wired = True

# 4. Cursor
cursor_dir = home / ".cursor"
if cursor_dir.is_dir():
    r = merge_cursor_mcp(cursor_dir / "mcp.json")
    if r:
        results.append(("Cursor MCP", r))

# 5. OpenCode (uninstall handled here; connect writes plugin via shell helper)
if action == "uninstall":
    if opencode_plugin.exists():
        opencode_plugin.unlink()
        results.append(("OpenCode", f"removed ({opencode_plugin})"))
    hook_path = Path(hook_py)
    if hook_path.exists():
        hook_path.unlink()
        results.append(("Hook script", f"removed ({hook_path})"))

if action == "connect":
    if results:
        for label, status in results:
            print(f"  ✓ {label:18s} {status}")
    if codex_wired:
        print("  → Codex note: open 'codex' and run '/hooks' once to approve DotEngram safely.")
else:
    if results:
        for label, status in results:
            print(f"  ✓ {label:18s} {status}")
    else:
        print("  No DotEngram hooks were installed.")
PYMERGE

  if [ "${ACTION}" = "connect" ]; then
    if [ -d "${HOME}/.config/opencode" ] || command -v opencode >/dev/null 2>&1; then
      write_opencode_plugin
      echo "  ✓ OpenCode           connected (${HOME}/.config/opencode/plugins/dotengram.js)"
    fi
  fi
}

if [ "${UNINSTALL_HOOKS}" -eq 1 ]; then
  echo "Removing DotEngram hooks and plugins (your other tool settings stay intact)..."
  manage_cli_hooks uninstall
  echo "Done. Existing backups (*.dotengram.bak) were left untouched if present."
  exit 0
fi

detect_os() {
  u="$(uname -s 2>/dev/null || echo unknown)"
  case "$u" in
    Linux*)  echo "linux" ;;
    Darwin*) echo "darwin" ;;
    *)       echo "unsupported" ;;
  esac
}

detect_arch() {
  m="$(uname -m 2>/dev/null || echo unknown)"
  case "$m" in
    x86_64|amd64)  echo "x86_64" ;;
    arm64|aarch64) echo "arm64" ;;
    *)             echo "unsupported" ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo ""
  fi
}

download_file() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 10 --max-time 60 -o "$out" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" --timeout=15 "$url"
  else
    return 1
  fi
}

OS_NAME="$(detect_os)"
ARCH_NAME="$(detect_arch)"
ASSET_NAME="engram-${OS_NAME}-${ARCH_NAME}"

if [ "${VERSION}" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi
BIN_URL="${BASE_URL}/${ASSET_NAME}"
SHA_URL="${BASE_URL}/${ASSET_NAME}.sha256"

SRC_C="${SCRIPT_DIR}/src/engram.c"

if [ "${DRY_RUN}" -eq 1 ]; then
  echo "DotEngram install.sh --dry-run (writes 0 files)"
  echo "  repo:         https://github.com/${REPO}"
  echo "  platform:     ${OS_NAME}/${ARCH_NAME}"
  echo "  prefix:       ${PREFIX}"
  echo "  target_bin:   ${PREFIX}/bin/engram"
  echo "  release_url:  ${BIN_URL}"
  echo "  sha256_url:   ${SHA_URL}"
  echo "  local_model:  ${MODEL_CHOICE} (saved to \$HOME/.engram/models; skip with --no-model)"
  echo "  hook_wiring:  ${CONNECT_MODE} (interactive prompt unless --connect or --no-hooks)"
  if [ "${FROM_SOURCE}" -eq 1 ] || [ -f "${SRC_C}" ]; then
    echo "  source_path:  ${SRC_C}"
  fi
  echo "  mode:         $([ "${FROM_SOURCE}" -eq 1 ] && echo "from-source" || echo "release-binary-with-source-fallback")"
  exit 0
fi

mkdir -p "${PREFIX}/bin"
TMP_BIN="${PREFIX}/bin/.engram.install.$$"
TMP_SHA="${PREFIX}/bin/.engram.sha256.$$"
trap 'rm -f "${TMP_BIN}" "${TMP_SHA}"' EXIT

INSTALLED_VIA=""

if [ "${FROM_SOURCE}" -eq 0 ] && [ "${OS_NAME}" != "unsupported" ] && [ "${ARCH_NAME}" != "unsupported" ]; then
  echo "Fetching ${ASSET_NAME} from https://github.com/${REPO}..."
  if download_file "${BIN_URL}" "${TMP_BIN}" 2>/dev/null && download_file "${SHA_URL}" "${TMP_SHA}" 2>/dev/null; then
    EXPECTED_SHA="$(awk '{print $1}' "${TMP_SHA}" | head -n 1)"
    ACTUAL_SHA="$(sha256_file "${TMP_BIN}")"
    if [ -n "${EXPECTED_SHA}" ] && [ -n "${ACTUAL_SHA}" ] && [ "${EXPECTED_SHA}" = "${ACTUAL_SHA}" ]; then
      echo "SHA-256 verified (${ACTUAL_SHA})"
      INSTALLED_VIA="release"
    else
      echo "install.sh: SHA-256 mismatch or checksum tool missing; rejecting downloaded binary" >&2
      rm -f "${TMP_BIN}" "${TMP_SHA}"
      if [ ! -f "${SRC_C}" ]; then
        exit 1
      fi
    fi
  else
    rm -f "${TMP_BIN}" "${TMP_SHA}"
    if [ -f "${SRC_C}" ]; then
      echo "Prebuilt release not reachable; compiling cleanly from local source..."
    else
      echo "install.sh: failed to download ${BIN_URL} and no local src/engram.c found" >&2
      exit 1
    fi
  fi
fi

if [ -z "${INSTALLED_VIA}" ]; then
  if [ ! -f "${SRC_C}" ]; then
    echo "install.sh: cannot find ${SRC_C} for --from-source build" >&2
    exit 1
  fi
  echo "Building engram from source with ${CC_BIN}..."
  if "${CC_BIN}" -std=c11 -O3 -march=native -fopenmp -Wall -Wextra -Werror "${SRC_C}" -lm -pthread -o "${TMP_BIN}" 2>/dev/null; then
    echo "Built optimized native binary"
  else
    "${CC_BIN}" -std=c11 -O3 -DNO_AVX2 -Wpedantic -Wall -Wextra -Werror "${SRC_C}" -lm -pthread -o "${TMP_BIN}"
    echo "Built portable binary"
  fi
  INSTALLED_VIA="source"
fi

chmod 755 "${TMP_BIN}"
"${TMP_BIN}" security-selftest >/dev/null
mv -f "${TMP_BIN}" "${PREFIX}/bin/engram"
rm -f "${TMP_SHA}"
trap - EXIT

echo ""
echo "✓ Installed engram (${INSTALLED_VIA}) → ${PREFIX}/bin/engram"
"${PREFIX}/bin/engram" --version

# Interactive local AI model choice (defaults to English 20 MB; flags override)
if [ "${MODEL_MODE}" = "ask" ] && [ -z "${CI:-}" ] && [ -z "${NONINTERACTIVE:-}" ] && [ -t 1 ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then
  echo "" > /dev/tty
  echo "Choose your local AI model (runs 100% on-device):" > /dev/tty
  echo "  [1] English — 20 MB (default)" > /dev/tty
  echo "  [2] Multilingual (14 languages) — 68 MB" > /dev/tty
  printf "Select [1/2] (Enter for English): " > /dev/tty
  MODEL_ANS=""
  if IFS= read -r MODEL_ANS < /dev/tty; then
    case "${MODEL_ANS}" in
      2|[Mm]|[Mm][Uu][Ll][Tt][Ii]*) MODEL_CHOICE="engram-1-multilingual" ;;
      [Nn]|[Nn][Oo]|[Ss][Kk][Ii][Pp]) MODEL_CHOICE="none" ;;
      *) MODEL_CHOICE="engram-1" ;;
    esac
  fi
fi

# Local AI model download (SHA-256 verified, Apache-2.0, CPU-only)
if [ "${MODEL_CHOICE}" != "none" ]; then
  MODEL_DIR="${HOME}/.engram/models"
  MODEL_FILE="${MODEL_DIR}/${MODEL_CHOICE}.engram.model"
  if [ "${MODEL_CHOICE}" = "engram-1-multilingual" ]; then
    MODEL_SHA="bff7d6679c57d02257e760c82dff3e8113b966f0b11c746d763e552ae67d8eeb"
    MODEL_SIZE="68 MB"
  else
    MODEL_SHA="5eab88b7d4c114fc716df5021b73214af18b91e62de4ded99d31c6ac4ad08ba6"
    MODEL_SIZE="20 MB"
  fi
  mkdir -p "${MODEL_DIR}"
  EXISTING_SHA=""
  if [ -f "${MODEL_FILE}" ]; then
    EXISTING_SHA="$(sha256_file "${MODEL_FILE}")"
  fi
  if [ -n "${EXISTING_SHA}" ] && [ "${EXISTING_SHA}" = "${MODEL_SHA}" ]; then
    echo "✓ Local model ${MODEL_CHOICE} already verified → ${MODEL_FILE}"
  else
    echo ""
    echo "Downloading local AI model ${MODEL_CHOICE} (${MODEL_SIZE})..."
    if "${PREFIX}/bin/engram" model pull "${MODEL_CHOICE}" --dest "${MODEL_DIR}" >/dev/null 2>&1; then
      echo "✓ Verified local model ${MODEL_CHOICE} → ${MODEL_FILE}"
    else
      echo "  Note: Could not download ${MODEL_CHOICE} right now (no internet or private preview)."
      echo "        Pull it anytime with: engram model pull ${MODEL_CHOICE}"
    fi
  fi
else
  echo "Skipped local AI model download (pull anytime with: engram model pull engram-1)."
fi

# Optional, transparent AI tool auto-connection (never silent in non-interactive shells)
SHOULD_CONNECT=0
if [ "${CONNECT_MODE}" = "yes" ]; then
  SHOULD_CONNECT=1
elif [ "${CONNECT_MODE}" = "ask" ]; then
  if [ -z "${CI:-}" ] && [ -z "${NONINTERACTIVE:-}" ] && [ -t 1 ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then
    echo "" > /dev/tty
    echo "Connect your AI coding tools automatically?" > /dev/tty
    echo "DotEngram can scan for installed coding CLIs / harnesses" > /dev/tty
    echo "(Claude Code, OpenCode, Codex, Gemini / T3 Code, Cursor)" > /dev/tty
    echo "and wire automatic local memory hooks into their config files." > /dev/tty
    echo "  • 100% local — zero telemetry, zero network calls, zero prompt logging" > /dev/tty
    echo "  • Existing configs are backed up (*.dotengram.bak) and safely merged" > /dev/tty
    echo "  • Reversible anytime: sh install.sh --uninstall-hooks" > /dev/tty
    printf "Scan and connect detected coding tools now? [Y/n] " > /dev/tty
    ANSWER=""
    if IFS= read -r ANSWER < /dev/tty; then
      case "${ANSWER}" in
        ""|[Yy]|[Yy][Ee][Ss]) SHOULD_CONNECT=1 ;;
        *) SHOULD_CONNECT=0 ;;
      esac
    fi
  else
    echo ""
    echo "Non-interactive shell detected — skipping AI tool hook wiring."
    echo "Re-run with '--connect' to auto-wire detected CLIs, or see integrations/README.md."
  fi
fi

if [ "${SHOULD_CONNECT}" -eq 1 ]; then
  echo ""
  echo "Connecting detected AI coding tools..."
  manage_cli_hooks connect
  echo "  (Reversible anytime: sh install.sh --uninstall-hooks | Silent mode: ENGRAM_VISIBLE=0)"
elif [ "${CONNECT_MODE}" = "no" ]; then
  echo "Skipped AI tool hook wiring (--no-hooks)."
fi

echo ""
echo "Next step: cd your-project && engram setup"
