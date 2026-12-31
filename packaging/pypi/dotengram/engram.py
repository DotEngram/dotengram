"""Zero-Dependency Python SDK for `.engram` (SQLite for LLM Memory).

Uses the pure-C11 `libengram.so` / `libengram.dylib` / `engram.dll` shared library
via `ctypes` (~5 us in-process retrieval, zero subprocess overhead!) when available,
with automatic fallback to the single-file `engram` CLI binary.

3-line usage:
    from engram import Engram
    mem = Engram("./.engram/project.engram")
    prompt = mem.enrich("Why is my retry header stripped on redirect?")
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class _EngramResult(ctypes.Structure):
    _fields_ = [
        ("count", ctypes.c_int32),
        ("blocked_sec", ctypes.c_int32),
        ("blocked_rbac_sig", ctypes.c_int32),
        ("rbac_blocked_overrides", ctypes.c_int32),
        ("wall_us", ctypes.c_double),
        ("slot_ids", ctypes.c_int32 * 3),
        ("scores", ctypes.c_float * 3),
        ("tiers", ctypes.c_uint8 * 3),
        ("blocks", ctypes.c_void_p * 3),
        ("block_lens", ctypes.c_uint32 * 3),
        ("_internal_alloc", ctypes.c_void_p),
        ("write_intent_score", ctypes.c_float),
        ("write_intent_nudge", ctypes.c_int32),
        ("write_intent_nudge_text", ctypes.c_char_p),
    ]


def _default_lib_names() -> List[str]:
    if sys.platform == "darwin":
        return ["libengram.dylib", "libengram.so"]
    if os.name == "nt":
        return ["engram.dll", "libengram.dll"]
    return ["libengram.so", "libengram.dylib"]


def _load_c_abi(library_path: Optional[str | Path], binary: str) -> Optional[ctypes.CDLL]:
    candidates: List[Path] = []
    if library_path:
        candidates.append(Path(library_path))
    names = _default_lib_names()
    bin_dir = Path(binary).resolve().parent if os.path.sep in binary or binary.startswith(".") else None
    sdk_repo_root = Path(__file__).resolve().parents[2] if len(Path(__file__).resolve().parents) >= 3 else Path.cwd()
    for base in [bin_dir, Path.cwd(), sdk_repo_root]:
        if base is not None:
            for nm in names:
                candidates.append(base / nm)
    seen = set()
    for cand in candidates:
        sc = str(cand)
        if sc in seen or not cand.is_file():
            continue
        seen.add(sc)
        try:
            lib = ctypes.CDLL(sc)
            lib.engram_open.argtypes = [ctypes.c_char_p]
            lib.engram_open.restype = ctypes.c_void_p
            lib.engram_enrich_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.POINTER(_EngramResult),
            ]
            lib.engram_enrich_ex.restype = ctypes.c_int
            lib.engram_verify_file.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
            lib.engram_verify_file.restype = ctypes.c_int
            lib.engram_free_result.argtypes = [ctypes.POINTER(_EngramResult)]
            lib.engram_free_result.restype = None
            lib.engram_close.argtypes = [ctypes.c_void_p]
            lib.engram_close.restype = None
            return lib
        except OSError:
            continue
    return None


class Engram:
    """Zero-dependency Python wrapper around `libengram` C ABI (~5 us) and `engram` CLI."""

    def __init__(
        self,
        cartridge_path: str | Path,
        *,
        jsonl_path: Optional[str | Path] = None,
        weights_path: Optional[str | Path] = None,
        tokenizer_path: Optional[str | Path] = None,
        binary: Optional[str | Path] = None,
        library: Optional[str | Path] = None,
        use_c_abi: bool = True,
    ) -> None:
        self.cartridge = Path(cartridge_path)
        self.jsonl = Path(jsonl_path) if jsonl_path else self.cartridge.with_name("blocks.jsonl")
        self.weights = Path(weights_path) if weights_path else None
        self.tokenizer = Path(tokenizer_path) if tokenizer_path else None
        resolved = str(binary) if binary else (shutil.which("engram") or "./engram")
        self.binary = resolved
        self._lib: Optional[ctypes.CDLL] = _load_c_abi(library, resolved) if use_c_abi else None
        self._handle: Optional[int] = None
        self._handle_sig: Optional[Tuple[str, int, int]] = None
        self._org_handles: Dict[str, Tuple[int, Tuple[int, int]]] = {}

    @property
    def using_c_abi(self) -> bool:
        return self._lib is not None and not (self.weights and self.tokenizer)

    def _file_sig(self, p: Path) -> Optional[Tuple[int, int]]:
        try:
            st = p.stat()
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def _ensure_handle(self) -> Optional[int]:
        if self._lib is None:
            return None
        sig = self._file_sig(self.cartridge)
        if sig is None:
            self._close_main_handle()
            return None
        key = (str(self.cartridge), sig[0], sig[1])
        if self._handle and self._handle_sig == key:
            return self._handle
        self._close_main_handle()
        h = self._lib.engram_open(str(self.cartridge).encode("utf-8"))
        if not h:
            return None
        self._handle = int(h)
        self._handle_sig = key
        return self._handle

    def _ensure_org_handle(self, org_path: Path) -> Optional[int]:
        if self._lib is None:
            return None
        sig = self._file_sig(org_path)
        if sig is None:
            return None
        key = str(org_path)
        cur = self._org_handles.get(key)
        if cur is not None and cur[1] == sig:
            return cur[0]
        if cur is not None and cur[0]:
            self._lib.engram_close(ctypes.c_void_p(cur[0]))
            del self._org_handles[key]
        h = self._lib.engram_open(key.encode("utf-8"))
        if not h:
            return None
        self._org_handles[key] = (int(h), sig)
        return int(h)

    def _close_main_handle(self) -> None:
        if self._lib is not None and self._handle:
            self._lib.engram_close(ctypes.c_void_p(self._handle))
        self._handle = None
        self._handle_sig = None

    def close(self) -> None:
        """Close all open zero-copy `mmap` C ABI handles (idempotent)."""
        self._close_main_handle()
        if self._lib is not None:
            for h, _ in self._org_handles.values():
                if h:
                    self._lib.engram_close(ctypes.c_void_p(h))
        self._org_handles.clear()

    def __enter__(self) -> "Engram":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _run_json(self, args: List[str], *, check: bool = True) -> Dict[str, Any]:
        p = subprocess.run([self.binary, *args], capture_output=True, text=True)
        if check and p.returncode != 0:
            raise RuntimeError(f"engram {' '.join(args)} failed (rc={p.returncode}): {p.stderr.strip() or p.stdout.strip()}")
        line = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else "{}"
        return json.loads(line)

    def verify_file(
        self,
        pubkey_path: str | Path,
        *,
        cartridge_path: Optional[str | Path] = None,
        sig_path: Optional[str | Path] = None,
    ) -> bool:
        """Verify an Ed25519-signed `.engram` cartridge (`True` = VALID, `False` = INVALID/TAMPERED)."""
        target = Path(cartridge_path) if cartridge_path else self.cartridge
        if self._lib is not None:
            sig_b = str(sig_path).encode("utf-8") if sig_path else None
            rc = int(self._lib.engram_verify_file(str(target).encode("utf-8"), str(pubkey_path).encode("utf-8"), sig_b))
            return rc == 1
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
        """Retrieve Top-3 verbatim memory blocks via C ABI (`~5 us`) or CLI cascade."""
        if self._lib is not None and not (self.weights and self.tokenizer):
            h_repo = self._ensure_handle()
            if h_repo:
                h_org = self._ensure_org_handle(Path(org_cartridge)) if org_cartridge else None
                res = _EngramResult()
                rc = int(
                    self._lib.engram_enrich_ex(
                        ctypes.c_void_p(h_repo),
                        ctypes.c_void_p(h_org) if h_org else None,
                        str(org_pubkey).encode("utf-8") if org_pubkey else None,
                        prompt.encode("utf-8"),
                        as_of.encode("utf-8") if as_of else None,
                        scope.encode("utf-8") if scope else None,
                        dir_scope.encode("utf-8") if dir_scope and dir_scope != "-" else None,
                        branch.encode("utf-8") if branch and branch != "-" else None,
                        ctypes.byref(res),
                    )
                )
                try:
                    blocks: List[str] = []
                    tiers: List[str] = []
                    for i in range(max(0, min(int(res.count), 3))):
                        ptr = res.blocks[i]
                        ln = int(res.block_lens[i])
                        if ptr and ln > 0:
                            blocks.append(ctypes.string_at(ptr, ln).decode("utf-8", errors="replace"))
                            tiers.append("org" if int(res.tiers[i]) == 1 else "repo")
                    out: Dict[str, Any] = {
                        "cmd": "enrich",
                        "mode": "c_abi_rbac" if h_org else "c_abi",
                        "rc": rc,
                        "blocked_sec": bool(res.blocked_sec),
                        "blocked_rbac_sig": bool(res.blocked_rbac_sig),
                        "rbac_blocked_repo_overrides": int(res.rbac_blocked_overrides),
                        "top_score": float(res.scores[0]) if res.count > 0 else 0.0,
                        "wall_us": float(res.wall_us),
                        "wall_ms": float(res.wall_us) / 1000.0,
                        "top3": [int(res.slot_ids[0]), int(res.slot_ids[1]), int(res.slot_ids[2])],
                        "tiers": tiers,
                        "blocks": blocks,
                    }
                    return out
                finally:
                    self._lib.engram_free_result(ctypes.byref(res))

        extra: List[str] = []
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
        if self.weights and self.tokenizer:
            return self._run_json([
                "query", str(self.weights), str(self.tokenizer), str(self.cartridge),
                prompt, dir_scope, branch, *extra,
            ])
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
        header: str = "Verified project memory (.engram):",
    ) -> str:
        """Return `user_prompt` cleanly augmented with retrieved `.engram` blocks (or unchanged on abstain/block)."""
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
        """Import multi-format prose/docs (.md/.tex/.csv/.ipynb/.html/.txt) via pure-C11 `engram import`."""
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
        """Compile human-readable `.engram/blocks.jsonl` into a binary `.engram` cartridge in milliseconds."""
        self._close_main_handle()
        args = ["compile", str(self.jsonl), str(self.cartridge)]
        if genswap_dir:
            args += ["--genswap", str(genswap_dir), genswap_prefix]
        return self._run_json(args)

    def forget(self, slot_id: int) -> Dict[str, Any]:
        """Shred a memory slot to `0x00` bytes on disk + `fsync()` in `< 1 ms` (GDPR / leaked-secret wipe)."""
        self._close_main_handle()
        return self._run_json(["forget", str(self.cartridge), str(int(slot_id))])

    def ci_check(self) -> Dict[str, Any]:
        """Scan `.engram/blocks.jsonl` for prompt injections, homoglyphs, ANSI escapes, and split-rule collusion."""
        return self._run_json(["ci-check", str(self.jsonl)], check=False)

    def doctor(self, repo_dir: str | Path = ".") -> Dict[str, Any]:
        """Verify active `.engram` rules against live source files for stale code drift."""
        return self._run_json(["doctor", str(repo_dir), str(self.jsonl)], check=False)
