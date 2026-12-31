#!/usr/bin/env python3
"""Universal DotEngram auto-fire hook for Claude Code, Codex (OpenAI), Gemini/Antigravity, and T3 Code.
Reads hook JSON from stdin, locates `.engram/project.engram` in the workspace, runs `engram enrich`,
and injects only relevant memories automatically (or `{}` on off-topic turns = 0 extra tokens).
Always fails open (`{}`) so it can never block a turn.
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

    cmd = [engram_bin, "enrich", cart, prompt, "--adaptive-k", "--write-intent"]
    model = find_model()
    if model:
        cmd += ["--model", model]

    try:
        env = os.environ.copy()
        env.setdefault("OMP_NUM_THREADS", "2")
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
    nudge = (res.get("write_intent_nudge") or "").strip()
    wall_ms = res.get("wall_ms", 0.0)
    toks = res.get("total_tokens", 0)
    if not blocks and not nudge:
        print("{}")
        return

    visible = os.environ.get("ENGRAM_VISIBLE", "1") != "0"
    noun = "memory" if len(blocks) == 1 else "memories"
    badge_line = f"● DotEngram · recalled {len(blocks)} {noun} ({wall_ms:.2f} ms, {toks} tok)"

    lines = ["[DotEngram Memory]"]
    for i, b in enumerate(blocks):
        badge = badges[i] if i < len(badges) and badges[i] else ""
        lines.append(f"- {badge + ' ' if badge else ''}{b}")
    if nudge:
        lines.append(f"[Memory Nudge] {nudge}")
    if visible and blocks:
        lines.append(
            f"[Visibility: If you used any memory above, end your final reply with a blank line followed by this exact muted status line: `*{badge_line}*`]"
        )
    ctx = "\n".join(lines)

    if event == "PreInvocation":
        sys_msg_obj = {"systemMessage": ctx}
        if visible:
            preview = blocks[0][:90].replace("\n", " ") + ("…" if len(blocks[0]) > 90 else "") if blocks else "memory nudge"
            sys_msg_obj["metadata"] = {
                "user_markdown": f"> **{badge_line}** — _{preview}_"
            }
        out = {"injectSteps": [{"systemMessage": sys_msg_obj}]}
    else:
        out = {
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": ctx,
            }
        }
        if visible:
            out["systemMessage"] = badge_line
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
