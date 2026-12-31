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
