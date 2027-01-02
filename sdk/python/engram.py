"""Zero-Dependency Python SDK for `.dotengram` (SQLite for LLM Memory).

Wraps the single-file pure-Rust `dotengram` CLI binary with zero third-party dependencies.

3-line usage:
    from dotengram import Engram
    mem = Engram("./.dotengram/project.dotengram")
    prompt = mem.enrich("Why is my retry header stripped on redirect?")
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional


class Engram:
    """Zero-dependency Python wrapper around the pure-Rust `dotengram` CLI."""

    def __init__(
        self,
        cartridge_path: str | Path,
        *,
        jsonl_path: Optional[str | Path] = None,
        model_path: Optional[str | Path] = None,
        binary: Optional[str | Path] = None,
    ) -> None:
        self.cartridge = Path(cartridge_path)
        self.jsonl = Path(jsonl_path) if jsonl_path else self.cartridge.with_name("blocks.jsonl")
        self.model = Path(model_path) if model_path else None
        self.binary = str(binary) if binary else (shutil.which("dotengram") or "./dotengram")

    def close(self) -> None:
        """No-op for context-manager compatibility."""

    def __enter__(self) -> "Engram":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _run_json(self, args: List[str], *, check: bool = True) -> Dict[str, Any]:
        p = subprocess.run([self.binary, *args], capture_output=True, text=True)
        if check and p.returncode != 0:
            raise RuntimeError(
                f"engram {' '.join(args)} failed (rc={p.returncode}): {p.stderr.strip() or p.stdout.strip()}"
            )
        out = p.stdout.strip()
        if not out:
            return {}
        for ln in reversed(out.splitlines()):
            ln = ln.strip()
            if ln.startswith("{") and ln.endswith("}"):
                return json.loads(ln)
        return {"raw": out}

    def verify_file(
        self,
        pubkey_path: str | Path,
        *,
        cartridge_path: Optional[str | Path] = None,
        sig_path: Optional[str | Path] = None,
    ) -> bool:
        """Verify an Ed25519-signed `.dotengram` cartridge (`True` = VALID, `False` = INVALID/TAMPERED)."""
        target = Path(cartridge_path) if cartridge_path else self.cartridge
        args = ["verify", str(target), str(pubkey_path)]
        if sig_path:
            args.append(str(sig_path))
        res = self._run_json(args, check=False)
        return bool(res.get("valid", False))

    def retrieve(
        self,
        prompt: str,
        *,
        dir_scope: str = "-",
        branch: str = "-",
        as_of: Optional[str] = None,
        scope: Optional[str] = None,
        org_cartridge: Optional[str | Path] = None,
        org_pubkey: Optional[str | Path] = None,
    ) -> Dict[str, Any]:
        """Retrieve relevant memory blocks via the pure-Rust `dotengram` engine."""
        extra: List[str] = []
        if self.model:
            extra += ["--model", str(self.model)]
        if as_of:
            extra += ["--as-of", as_of]
        if scope:
            extra += ["--scope", scope]
        if org_cartridge:
            args = ["enrich", "--org", str(org_cartridge)]
            if org_pubkey:
                args += ["--org-pubkey", str(org_pubkey)]
            args += ["--repo", str(self.cartridge), prompt, dir_scope, branch, *extra]
            return self._run_json(args, check=False)
        return self._run_json(["enrich", str(self.cartridge), prompt, dir_scope, branch, *extra])

    def enrich(
        self,
        user_prompt: str,
        *,
        dir_scope: str = "-",
        branch: str = "-",
        as_of: Optional[str] = None,
        scope: Optional[str] = None,
        org_cartridge: Optional[str | Path] = None,
        org_pubkey: Optional[str | Path] = None,
        header: str = "Verified project memory (.dotengram):",
    ) -> str:
        """Return `user_prompt` cleanly augmented with retrieved `.dotengram` blocks (or unchanged on abstain/block)."""
        res = self.retrieve(
            user_prompt,
            dir_scope=dir_scope,
            branch=branch,
            as_of=as_of,
            scope=scope,
            org_cartridge=org_cartridge,
            org_pubkey=org_pubkey,
        )
        if res.get("blocked_sec") or res.get("blocked_rbac_sig"):
            return user_prompt
        blocks = res.get("blocks") or ([res["top1_text"]] if res.get("top1_text") else [])
        blocks = [b for b in blocks if b]
        if not blocks:
            return user_prompt
        ctx = "\n".join(f"- {b}" for b in blocks)
        return f"{header}\n{ctx}\n\nUser request:\n{user_prompt}"

    def remember(
        self,
        key: str,
        text: str,
        *,
        source_file: str = "-",
        dir_scope: str = "-",
        branch: str = "-",
        valid_from: Optional[str] = None,
        valid_until: Optional[str] = None,
        scope: Optional[str] = None,
        recompile: bool = True,
    ) -> Dict[str, Any]:
        """Add or atomically supersede (`v1 -> v2`, 0% stale leak) a memory block with prompt-injection guard."""
        args = ["remember", str(self.jsonl), key, text, source_file, dir_scope, branch]
        if valid_from:
            args += ["--valid-from", valid_from]
        if valid_until:
            args += ["--valid-until", valid_until]
        if scope:
            args += ["--scope", scope]
        res = self._run_json(args, check=False)
        if recompile and res.get("ok"):
            self.compile()
        return res

    def import_path(
        self,
        input_path: str | Path,
        *,
        scope: Optional[str] = None,
        valid_from: Optional[str] = None,
        valid_until: Optional[str] = None,
        recompile: bool = True,
    ) -> Dict[str, Any]:
        """Import multi-format prose/docs (.md/.tex/.csv/.ipynb/.html/.pdf/.docx/.txt) via `dotengram import`."""
        args = ["import", str(input_path), str(self.jsonl)]
        if scope:
            args += ["--scope", scope]
        if valid_from:
            args += ["--valid-from", valid_from]
        if valid_until:
            args += ["--valid-until", valid_until]
        res = self._run_json(args)
        if recompile and res.get("ok"):
            self.compile()
        return res

    def compile(self, *, genswap_dir: Optional[str | Path] = None, genswap_prefix: str = "project") -> Dict[str, Any]:
        """Compile human-readable `.dotengram/blocks.jsonl` into a binary `.dotengram` cartridge in milliseconds."""
        args = ["compile", str(self.jsonl), str(self.cartridge)]
        if self.model:
            args += ["--model", str(self.model)]
        if genswap_dir:
            args += ["--genswap", str(genswap_dir), genswap_prefix]
        return self._run_json(args)

    def forget(self, slot_id: int) -> Dict[str, Any]:
        """Shred a memory slot to `0x00` bytes on disk + `fsync()` in `< 1 ms` (GDPR / leaked-secret wipe)."""
        return self._run_json(["forget", str(self.cartridge), str(int(slot_id))])

    def ci_check(self) -> Dict[str, Any]:
        """Scan `.dotengram/blocks.jsonl` for prompt injections, homoglyphs, ANSI escapes, and split-rule collusion."""
        return self._run_json(["ci-check", str(self.jsonl)], check=False)

    def doctor(self, repo_dir: str | Path = ".") -> Dict[str, Any]:
        """Verify active `.dotengram` rules and cartridge health."""
        return self._run_json(["doctor", str(repo_dir), "--json"], check=False)
