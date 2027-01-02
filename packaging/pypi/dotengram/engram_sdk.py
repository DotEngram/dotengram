"""Zero-Dependency Python SDK for `.dotengram` (Pure-Rust `dotengram` CLI).

Clean stdlib-only Python wrappers for `setup`, `remember`, `forget`, `compile`,
`enrich`, `save`, `resume`, `map`, `doctor`, and `compact`.

Apache-2.0 License — zero third-party dependencies.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence


class EngramCLI:
    """Zero-dependency subprocess helpers for the pure-Rust `dotengram` binary."""

    def __init__(self, binary: Optional[str | Path] = None) -> None:
        self.binary = str(binary) if binary else (shutil.which("dotengram") or "./dotengram")

    def _run_json(self, args: Sequence[str], *, check: bool = True) -> Dict[str, Any]:
        p = subprocess.run([self.binary, *args], capture_output=True, text=True, check=check)
        out = p.stdout.strip()
        if out.startswith("{") and out.endswith("}"):
            try:
                return json.loads(out)
            except Exception:
                pass
        for ln in reversed(out.splitlines()):
            ln = ln.strip()
            if ln.startswith("{") and ln.endswith("}"):
                return json.loads(ln)
        return {"raw": p.stdout}

    def setup(self, repo_dir: str | Path = ".", *, dry_run: bool = False) -> Dict[str, Any]:
        args = ["setup", "--dir", str(repo_dir), "--json"]
        if dry_run:
            args.append("--dry-run")
        return self._run_json(args)

    def remember(
        self,
        jsonl_path: str | Path,
        key: str,
        text: str,
        *,
        cart_path: Optional[str | Path] = None,
        valid_from: Optional[str] = None,
        valid_until: Optional[str] = None,
        scope: Optional[str] = None,
    ) -> Dict[str, Any]:
        args = ["remember", str(jsonl_path)]
        if cart_path:
            args.append(str(cart_path))
        args += ["--key", key, "--text", text]
        if valid_from:
            args += ["--valid-from", valid_from]
        if valid_until:
            args += ["--valid-until", valid_until]
        if scope:
            args += ["--scope", scope]
        return self._run_json(args)

    def forget_by_key(
        self,
        jsonl_path: str | Path,
        cart_path: Optional[str | Path],
        key: str,
    ) -> Dict[str, Any]:
        args = ["forget", str(jsonl_path)]
        if cart_path:
            args.append(str(cart_path))
        args += ["--key", key]
        return self._run_json(args)

    def compile(
        self,
        jsonl_path: str | Path,
        cart_path: str | Path,
        *,
        model_path: Optional[str | Path] = None,
        kvec_q8: bool = False,
        proj_dim: int = 0,
        quant_kvec: Optional[str] = None,
    ) -> Dict[str, Any]:
        args = ["compile", str(jsonl_path), str(cart_path)]
        if model_path:
            args += ["--model", str(model_path)]
        if kvec_q8:
            args.append("--kvec-q8")
        if proj_dim > 0:
            args += ["--proj-dim", str(proj_dim)]
        if quant_kvec:
            args += ["--quant-kvec", quant_kvec]
        return self._run_json(args)

    def enrich(
        self,
        cart_path: str | Path,
        prompt: str,
        *,
        model_path: Optional[str | Path] = None,
        as_of: Optional[str] = None,
        scope_tags: Optional[str] = None,
        dir_scope: str = "-",
        branch: str = "-",
        org_cart: Optional[str | Path] = None,
        org_pubkey: Optional[str | Path] = None,
    ) -> Dict[str, Any]:
        args: List[str] = ["enrich"]
        if org_cart:
            args += ["--org", str(org_cart)]
            if org_pubkey:
                args += ["--org-pubkey", str(org_pubkey)]
            args += ["--repo", str(cart_path), prompt, dir_scope, branch]
        else:
            args += [str(cart_path), prompt, dir_scope, branch]
        if model_path:
            args += ["--model", str(model_path)]
        if as_of:
            args += ["--as-of", as_of]
        if scope_tags:
            args += ["--scope", scope_tags]
        res = self._run_json(args, check=False)
        res.setdefault("count", len(res.get("blocks") or []))
        return res

    def save(
        self,
        slot: str = "latest",
        *,
        repo_dir: str | Path = ".",
        jsonl_path: Optional[str | Path] = None,
        cart_path: Optional[str | Path] = None,
        goal: Optional[str] = None,
        active: Optional[str] = None,
        compact: bool = False,
    ) -> Dict[str, Any]:
        args = ["save", slot, "--dir", str(repo_dir)]
        if jsonl_path:
            args += ["--jsonl", str(jsonl_path)]
        if cart_path:
            args += ["--cart", str(cart_path)]
        if goal:
            args += ["--goal", goal]
        if active:
            args += ["--active", active]
        if compact:
            args.append("--compact")
        return self._run_json(args)

    def resume(self, slot: str = "latest", *, repo_dir: str | Path = ".") -> str:
        p = subprocess.run(
            [self.binary, "resume", slot, "--dir", str(repo_dir)],
            capture_output=True,
            text=True,
            check=True,
        )
        return p.stdout

    def map_repo(
        self,
        repo_dir: str | Path,
        out_jsonl: str | Path,
        *,
        changed_files: Optional[Sequence[str]] = None,
        compile_cart: Optional[str | Path] = None,
    ) -> Dict[str, Any]:
        args = ["map", str(repo_dir), str(out_jsonl)]
        if changed_files:
            args += ["--changed-files", ",".join(changed_files)]
        if compile_cart:
            args += ["--compile", str(compile_cart)]
        return self._run_json(args)

    def compact(
        self,
        jsonl_path: str | Path,
        cart_path: str | Path,
        *,
        purge_expired_before: Optional[str] = None,
    ) -> Dict[str, Any]:
        args = ["compact", str(jsonl_path), str(cart_path)]
        if purge_expired_before:
            args += ["--purge-expired-before", purge_expired_before]
        return self._run_json(args)


class EngramCartridge:
    """High-level handle for querying a compiled `.dotengram` cartridge via the pure-Rust CLI."""

    def __init__(
        self,
        path: Path,
        *,
        binary: Optional[str | Path] = None,
        model_path: Optional[str | Path] = None,
    ) -> None:
        self.path = path
        self.model_path = Path(model_path) if model_path else None
        self._cli = EngramCLI(binary)

    @classmethod
    def open(
        cls,
        cart_path: str | Path,
        *,
        binary: Optional[str | Path] = None,
        model_path: Optional[str | Path] = None,
    ) -> "EngramCartridge":
        p = Path(cart_path)
        if not p.is_file():
            raise FileNotFoundError(f"Cartridge not found: {p}")
        return cls(p, binary=binary, model_path=model_path)

    def enrich(
        self,
        prompt: str,
        *,
        as_of: Optional[str] = None,
        scope_tags: Optional[str] = None,
        dir_scope: str = "-",
        branch: str = "-",
        org: Optional["EngramCartridge"] = None,
        org_pubkey: Optional[str | Path] = None,
        model_path: Optional[str | Path] = None,
    ) -> Dict[str, Any]:
        return self._cli.enrich(
            self.path,
            prompt,
            model_path=model_path or self.model_path,
            as_of=as_of,
            scope_tags=scope_tags,
            dir_scope=dir_scope,
            branch=branch,
            org_cart=org.path if org else None,
            org_pubkey=org_pubkey,
        )

    def close(self) -> None:
        """No-op for context-manager compatibility."""

    def __enter__(self) -> "EngramCartridge":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()
