#!/usr/bin/env sh
# DotEngram (.engram) Zero-Dependency POSIX Installer
# Homepage: https://dotengram.com
# Source:   https://github.com/DotEngram/engram
#
# Privacy & transparency guarantee:
#   - 100% local execution. Zero telemetry, zero analytics, zero prompt logging.
#   - Binary downloads are verified against SHA-256 checksums before installation.
#   - Connects detected AI tools by default. Pass --no-hooks to skip.
#   - Every modified JSON config is backed up (*.dotengram.bak) and safely merged.
#   - Fully reversible anytime via: sh install.sh --uninstall-hooks
set -eu

REPO="DotEngram/engram"
PREFIX="${PREFIX:-$HOME/.local}"
CC_BIN="${CC:-cc}"
VERSION="${ENGRAM_VERSION:-latest}"
FROM_SOURCE=0
DRY_RUN=0
CONNECT_MODE="yes"
UNINSTALL_HOOKS=0
MODEL_CHOICE="engram-1"  # engram-1 | engram-1-multilingual | none
if [ "${ENGRAM_NO_MODEL:-0}" = "1" ]; then
  MODEL_CHOICE="none"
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
      ;;
    --english)
      MODEL_CHOICE="engram-1"
      ;;
    --multilingual)
      MODEL_CHOICE="engram-1-multilingual"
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
  --from-source       Compile directly from local Cargo.toml via \${CARGO:-cargo}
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

write_opencode_plugin() {
  OC_PLUG_DIR="${HOME}/.config/opencode/plugins/dotengram"
  OC_PLUG_FILE="${OC_PLUG_DIR}/dotengram.js"
  mkdir -p "${OC_PLUG_DIR}"
  if [ -f "${OC_PLUG_DIR}.js" ]; then
    mv "${OC_PLUG_DIR}.js" "${OC_PLUG_DIR}.js.dotengram.$$.bak"
  fi
  printf '%s\n' '{"name":"opencode-dotengram","version":"1.0.0","type":"module","exports":{".":"./dotengram.js","./tui":"./dotengram.js"}}' > "${OC_PLUG_DIR}/package.json"
  cat <<'JSHOOK' > "$OC_PLUG_FILE"
/**
 * DotEngram zero-click auto-fire memory plugin for OpenCode (v2.x).
 *
 * Install this file together with package.json under plugins/dotengram/.
 *
 * - Auto-recalls relevant memories before every turn (~4 ms; 0 tokens off-topic)
 * - Renders an inline transcript indicator (`◈ DotEngram · recalled ...`)
 *   without sending display text to the model
 * - 3-band write-intent:
 *     * >= 0.80 clear directive: auto-saves directly via `engram hook`
 *       (speech-hardened & injection-filtered; opt-out via ENGRAM_AUTO_SAVE=0)
 *     * 0.45-0.79 borderline: injects a brief Memory Nudge so the agent can clean up & save
 * - Status indicator via `ENGRAM_DISPLAY=none|compact|expanded` (default: `compact`)
 * - 100% local: zero network calls, zero telemetry, zero prompt logging
 * - Fails open cleanly so it can never block a turn
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const installed = join(homedir(), ".local", "bin", "engram");
const ENGRAM_BIN = process.env.ENGRAM_BIN || (existsSync(installed) ? installed : "engram");

function extractPromptText(p) {
  if (typeof p === "string") return p.trim();
  if (Array.isArray(p)) return p.map(extractPromptText).filter(Boolean).join("\n").trim();
  if (p && typeof p === "object") {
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
    const text = extractPromptText(m);
    if (text) return text;
  }
  return "";
}

// Rust owns retrieval, capture, and activity reporting for every host.
function runHook(prompt, cwd) {
  const proc = spawnSync(ENGRAM_BIN, ["hook"], {
    input: JSON.stringify({ hook_event_name: "UserPromptSubmit", prompt, cwd }),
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
      const text = extractPromptText(prompt);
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

        const { text, rawNotice, description } = parseResult(runHook(req.prompt, req.cwd));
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
          parsed = parseResult(runHook(prompt, cwd));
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
JSHOOK
}

manage_cli_hooks() {
  ACTION="$1"   # connect | uninstall
  if ! command -v python3 >/dev/null 2>&1; then
    echo "Note: python3 not found; skipping automatic JSON config merge." >&2
    echo "Wire hooks manually by pointing UserPromptSubmit / PreInvocation at: ${PREFIX}/bin/engram hook" >&2
    return 0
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
hook_cmd = f"{engram_bin} hook"
opencode_plugin = home / ".config" / "opencode" / "plugins" / "dotengram.js"


def is_dotengram_entry(obj) -> bool:
    if isinstance(obj, dict):
        cmd = str(obj.get("command", ""))
        if "engram-hook.py" in cmd or cmd.endswith("engram hook") or " engram hook" in cmd or "/engram hook" in cmd:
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


def merge_nested_user_prompt_hook(path: Path, include_matcher: bool, event="UserPromptSubmit") -> str:
    try:
        data, existed = load_json_safe(path)
    except Exception as exc:
        return f"skipped ({path}: invalid JSON: {exc})"
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        return f"skipped ({path}: unexpected hooks structure)"
    ups = hooks.setdefault(event, [])
    if not isinstance(ups, list):
        return f"skipped ({path}: unexpected hook structure)"

    if action == "connect":
        if any(is_dotengram_entry(item) for item in ups):
            return f"already connected ({path})"
        entry = {
            "hooks": [
                {"type": "command", "command": hook_cmd, "timeout": 5000 if event == "BeforeAgent" else 5}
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
            hooks[event] = new_ups
        else:
            hooks.pop(event, None)
        if not hooks:
            data.pop("hooks", None)
        save_json_with_backup(path, data, existed)
        return f"disconnected ({path})"


def merge_gemini_pre_invocation(path: Path) -> str:
    try:
        data, existed = load_json_safe(path)
    except Exception as exc:
        return f"skipped ({path}: invalid JSON: {exc})"
    if not isinstance(data, dict):
        return f"skipped ({path}: expected JSON object)"

    def has_any_dotengram(obj) -> bool:
        if isinstance(obj, dict):
            if "dotengram-memory" in obj and isinstance(obj["dotengram-memory"], dict):
                pre_list = obj["dotengram-memory"].get("PreInvocation", [])
                if isinstance(pre_list, list) and any(is_dotengram_entry(x) for x in pre_list):
                    return True
            for v in obj.values():
                if isinstance(v, list) and any(is_dotengram_entry(x) for x in v):
                    return True
                if isinstance(v, dict):
                    pre_l = v.get("PreInvocation", [])
                    if isinstance(pre_l, list) and any(is_dotengram_entry(x) for x in pre_l):
                        return True
        return False

    if action == "connect":
        if has_any_dotengram(data):
            return f"already connected ({path})"
        data["dotengram-memory"] = {
            "PreInvocation": [
                {"type": "command", "command": hook_cmd, "timeout": 5}
            ]
        }
        save_json_with_backup(path, data, existed)
        return f"connected ({path})"
    else:
        if not existed:
            return ""
        changed = False
        if "dotengram-memory" in data:
            data.pop("dotengram-memory", None)
            changed = True
        if isinstance(data.get("PreInvocation"), list):
            new_pre = [item for item in data["PreInvocation"] if not is_dotengram_entry(item)]
            if len(new_pre) != len(data["PreInvocation"]):
                changed = True
                if new_pre:
                    data["PreInvocation"] = new_pre
                else:
                    data.pop("PreInvocation", None)
        if not changed:
            return ""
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
            "args": ["mcp"],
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
    if gemini_dir.is_dir() or (action == "connect" and shutil.which("gemini")):
        r = merge_nested_user_prompt_hook(gemini_dir / "settings.json", False, "BeforeAgent")
        if r:
            results.append(("Gemini CLI", r))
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
    package = opencode_plugin.with_suffix("")
    if (package / "dotengram.js").is_file() and not package.is_symlink():
        (package / "dotengram.js").unlink()
        (package / "package.json").unlink(missing_ok=True)
        if not any(package.iterdir()):
            package.rmdir()
        results.append(("OpenCode", f"removed ({package})"))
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
      echo "  ✓ OpenCode           connected (${HOME}/.config/opencode/plugins/dotengram/)"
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

SRC_MANIFEST="${SCRIPT_DIR}/Cargo.toml"
CARGO_BIN="${CARGO:-cargo}"

if [ "${DRY_RUN}" -eq 1 ]; then
  echo "DotEngram install.sh --dry-run (writes 0 files)"
  echo "  repo:         https://github.com/${REPO}"
  echo "  platform:     ${OS_NAME}/${ARCH_NAME}"
  echo "  prefix:       ${PREFIX}"
  echo "  target_bin:   ${PREFIX}/bin/engram"
  echo "  release_url:  ${BIN_URL}"
  echo "  sha256_url:   ${SHA_URL}"
  echo "  local_model:  ${MODEL_CHOICE} (saved to \$HOME/.engram/models; skip with --no-model)"
  echo "  hook_wiring:  ${CONNECT_MODE} (use --no-hooks to skip)"
  if [ "${FROM_SOURCE}" -eq 1 ] || [ -f "${SRC_MANIFEST}" ]; then
    echo "  source_path:  ${SRC_MANIFEST}"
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
      if [ ! -f "${SRC_MANIFEST}" ]; then
        exit 1
      fi
    fi
  else
    rm -f "${TMP_BIN}" "${TMP_SHA}"
    if [ -f "${SRC_MANIFEST}" ]; then
      echo "Prebuilt release not reachable; compiling cleanly from local Rust source..."
    else
      echo "install.sh: failed to download ${BIN_URL} and no local Cargo.toml found" >&2
      exit 1
    fi
  fi
fi

if [ -z "${INSTALLED_VIA}" ]; then
  if [ ! -f "${SRC_MANIFEST}" ]; then
    echo "install.sh: cannot find ${SRC_MANIFEST} for --from-source build" >&2
    exit 1
  fi
  echo "Building engram from source with ${CARGO_BIN}..."
  "${CARGO_BIN}" build --release --manifest-path "${SRC_MANIFEST}"
  cp "${SCRIPT_DIR}/target/release/engram" "${TMP_BIN}"
  echo "Built optimized Rust release binary"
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

# Local AI model download (SHA-256 verified, Apache-2.0, CPU-only)
if [ "${MODEL_CHOICE}" != "none" ]; then
  MODEL_DIR="${HOME}/.engram/models"
  MODEL_FILE="${MODEL_DIR}/${MODEL_CHOICE}.engram.model"
  if [ "${MODEL_CHOICE}" = "engram-1-multilingual" ]; then
    MODEL_SHA="bff7d6679c57d02257e760c82dff3e8113b966f0b11c746d763e552ae67d8eeb"
    MODEL_SIZE="68 MB"
  else
    MODEL_SHA="b112a10914f6e87ba59ca6a78c5a23619fd7aeb8fe27d324a6cb2b1502452cc0"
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
    PULL_ERR=""
    if PULL_ERR="$("${PREFIX}/bin/engram" model pull "${MODEL_CHOICE}" --dest "${MODEL_DIR}" 2>&1)"; then
      echo "✓ Verified local model ${MODEL_CHOICE} → ${MODEL_FILE}"
    else
      echo "  Note: Could not download ${MODEL_CHOICE} right now (no internet or private preview)."
      if [ -n "${PULL_ERR}" ]; then
        echo "        Details: $(printf '%s' "${PULL_ERR}" | head -n 1)"
      fi
      echo "        Pull it anytime with: engram model pull ${MODEL_CHOICE}"
    fi
  fi
else
  echo "Skipped local AI model download (pull anytime with: engram model pull engram-1)."
fi

"${PREFIX}/bin/engram" init-personal
echo "✓ Personal memory ready"

if [ "${CONNECT_MODE}" = "yes" ]; then
  echo ""
  echo "Connecting detected AI coding tools..."
  manage_cli_hooks connect
  echo "  (Reversible anytime: sh install.sh --uninstall-hooks | Display: ENGRAM_DISPLAY=none|compact|expanded)"
elif [ "${CONNECT_MODE}" = "no" ]; then
  echo "Skipped AI tool hook wiring (--no-hooks)."
fi

echo ""
case ":${PATH}:" in
  *":${PREFIX}/bin:"*) ;;
  *)
    echo "Note: ${PREFIX}/bin is not on your PATH yet. Add it with:"
    echo "  export PATH=\"${PREFIX}/bin:\$PATH\""
    echo ""
    ;;
esac
echo "Check your project with engram doctor."
