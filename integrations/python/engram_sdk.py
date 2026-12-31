"""Zero-Dependency Python SDK (`ctypes` C ABI v8 + CLI helpers) for `.engram`.

Links directly against `libengram.so` / `libengram.dylib` / `engram.dll` (ABI v8)
for sub-10 microsecond in-process zero-copy `mmap` retrieval, federation,
Ed25519 signature verification, in-process `EGB1`/`EGB2` neural embeddings
(`engram_model_open`/`embed`/`close`), and full hybrid cascade
(`engram_enrich_with_model`) — plus clean subprocess helpers for `save`,
`resume`, `remember`, `map`, `compile`, `doctor`, and `compact`.

MIT License — zero third-party dependencies.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


class _EngramResult(ctypes.Structure):
    """Exact ABI v5 layout matching `include/engram.h` (`sizeof == 120`)."""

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


class _EngramHybridOpts(ctypes.Structure):
    """Exact ABI v8 layout matching `EngramHybridOpts` in `include/engram.h`."""

    _fields_ = [
        ("org_handle", ctypes.c_void_p),
        ("org_pubkey_path", ctypes.c_char_p),
        ("as_of", ctypes.c_char_p),
        ("scope_tags", ctypes.c_char_p),
        ("dir_scope", ctypes.c_char_p),
        ("branch", ctypes.c_char_p),
        ("neural_always", ctypes.c_int32),
        ("bypass_score", ctypes.c_float),
        ("bypass_margin", ctypes.c_float),
    ]


def _default_lib_names() -> List[str]:
    if sys.platform == "darwin":
        return ["libengram.dylib", "libengram.so"]
    if os.name == "nt":
        return ["engram.dll", "libengram.dll"]
    return ["libengram.so", "libengram.dylib"]


def _cstr(val: Optional[str | Path]) -> Optional[bytes]:
    if val is None:
        return None
    s = str(val)
    return s.encode("utf-8") if s else None


def load_engram_library(library_path: Optional[str | Path] = None) -> ctypes.CDLL:
    """Locate and bind `libengram.so` / `libengram.dylib` / `engram.dll`."""
    candidates: List[Path] = []
    if library_path:
        candidates.append(Path(library_path))
    env_lib = os.environ.get("ENGRAM_LIB_PATH", "").strip()
    if env_lib:
        candidates.append(Path(env_lib))
    repo_root = Path(__file__).resolve().parents[2]
    for base in (Path.cwd(), repo_root, Path("/usr/local/lib"), Path.home() / ".local/lib"):
        for nm in _default_lib_names():
            candidates.append(base / nm)

    seen = set()
    for cand in candidates:
        if not cand.is_file():
            continue
        sc = str(cand.resolve())
        if sc in seen:
            continue
        seen.add(sc)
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

        lib.engram_enrich_federated.argtypes = [
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(_EngramResult),
            ctypes.POINTER(ctypes.c_int32),
        ]
        lib.engram_enrich_federated.restype = ctypes.c_int

        lib.engram_verify_file.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
        lib.engram_verify_file.restype = ctypes.c_int

        lib.engram_free_result.argtypes = [ctypes.POINTER(_EngramResult)]
        lib.engram_free_result.restype = None

        lib.engram_close.argtypes = [ctypes.c_void_p]
        lib.engram_close.restype = None

        # ABI v6/v7/v8 neural model & hybrid retrieval bindings (gracefully optional for older libs)
        if hasattr(lib, "engram_egb1_verify_file"):
            lib.engram_egb1_verify_file.argtypes = [
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(ctypes.c_uint32),
            ]
            lib.engram_egb1_verify_file.restype = ctypes.c_int
        if hasattr(lib, "engram_model_open"):
            lib.engram_model_open.argtypes = [ctypes.c_char_p]
            lib.engram_model_open.restype = ctypes.c_void_p
            lib.engram_model_embed.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_float),
                ctypes.c_uint32,
            ]
            lib.engram_model_embed.restype = ctypes.c_int
            lib.engram_model_close.argtypes = [ctypes.c_void_p]
            lib.engram_model_close.restype = None
        if hasattr(lib, "engram_enrich_with_model"):
            lib.engram_enrich_with_model.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.POINTER(_EngramHybridOpts),
                ctypes.POINTER(_EngramResult),
                ctypes.POINTER(ctypes.c_int32),
            ]
            lib.engram_enrich_with_model.restype = ctypes.c_int
        return lib

    raise FileNotFoundError("Could not locate libengram shared library (set ENGRAM_LIB_PATH or pass library=...)")


def _decode_result(res: _EngramResult, cart_indices: Optional[Sequence[int]] = None) -> Dict[str, Any]:
    blocks: List[str] = []
    slot_ids: List[int] = []
    scores: List[float] = []
    tiers: List[str] = []
    n = max(0, min(int(res.count), 3))
    for i in range(n):
        ptr = res.blocks[i]
        blen = int(res.block_lens[i])
        if ptr and blen > 0:
            raw = ctypes.string_at(ptr, blen)
            blocks.append(raw.decode("utf-8", errors="replace"))
        else:
            blocks.append("")
        slot_ids.append(int(res.slot_ids[i]))
        scores.append(float(res.scores[i]))
        tiers.append("org" if int(res.tiers[i]) == 1 else "repo")

    out: Dict[str, Any] = {
        "count": n,
        "blocked_sec": bool(res.blocked_sec),
        "blocked_rbac_sig": bool(res.blocked_rbac_sig),
        "rbac_blocked_overrides": int(res.rbac_blocked_overrides),
        "wall_us": float(res.wall_us),
        "slot_ids": slot_ids,
        "scores": scores,
        "tiers": tiers,
        "blocks": blocks,
        "write_intent_score": float(res.write_intent_score),
        "write_intent_nudge": bool(res.write_intent_nudge),
    }
    if cart_indices is not None:
        out["cart_indices"] = [int(cart_indices[i]) for i in range(n)]
    return out


class EngramCartridge:
    """In-process zero-copy `mmap` handle to a compiled `.engram` cartridge (`< 10 us` warm)."""

    def __init__(self, handle: int, lib: ctypes.CDLL, path: Path) -> None:
        self._handle: Optional[int] = handle
        self._lib = lib
        self.path = path

    @classmethod
    def open(cls, cart_path: str | Path, *, library: Optional[str | Path] = None) -> "EngramCartridge":
        p = Path(cart_path)
        lib = load_engram_library(library)
        h = lib.engram_open(str(p).encode("utf-8"))
        if not h:
            raise OSError(f"engram_open failed for {p}")
        return cls(h, lib, p)

    def close(self) -> None:
        if self._handle:
            self._lib.engram_close(self._handle)
            self._handle = None

    def __enter__(self) -> "EngramCartridge":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def enrich(
        self,
        prompt: str,
        *,
        org: Optional["EngramCartridge"] = None,
        org_pubkey: Optional[str | Path] = None,
        as_of: Optional[str] = None,
        scope_tags: Optional[str] = None,
        dir_scope: Optional[str] = None,
        branch: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not self._handle:
            raise RuntimeError("EngramCartridge is closed")
        res = _EngramResult()
        rc = self._lib.engram_enrich_ex(
            self._handle,
            org._handle if org and org._handle else None,
            _cstr(org_pubkey),
            prompt.encode("utf-8"),
            _cstr(as_of),
            _cstr(scope_tags),
            _cstr(dir_scope),
            _cstr(branch),
            ctypes.byref(res),
        )
        try:
            if rc != 0:
                raise RuntimeError(f"engram_enrich_ex failed with code {rc}")
            return _decode_result(res)
        finally:
            self._lib.engram_free_result(ctypes.byref(res))

    @staticmethod
    def enrich_federated(
        cartridges: Sequence["EngramCartridge"],
        prompt: str,
        *,
        org: Optional["EngramCartridge"] = None,
        org_pubkey: Optional[str | Path] = None,
        as_of: Optional[str] = None,
        scope_tags: Optional[str] = None,
        dir_scope: Optional[str] = None,
        branch: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not cartridges or len(cartridges) > 8:
            raise ValueError("cartridges must contain 1..8 open EngramCartridge instances")
        lib = cartridges[0]._lib
        arr_t = ctypes.c_void_p * len(cartridges)
        handles = arr_t(*(c._handle for c in cartridges))
        c_idx = (ctypes.c_int32 * 3)(-1, -1, -1)
        res = _EngramResult()
        rc = lib.engram_enrich_federated(
            handles,
            len(cartridges),
            org._handle if org and org._handle else None,
            _cstr(org_pubkey),
            prompt.encode("utf-8"),
            _cstr(as_of),
            _cstr(scope_tags),
            _cstr(dir_scope),
            _cstr(branch),
            ctypes.byref(res),
            c_idx,
        )
        try:
            if rc != 0:
                raise RuntimeError(f"engram_enrich_federated failed with code {rc}")
            return _decode_result(res, list(c_idx))
        finally:
            lib.engram_free_result(ctypes.byref(res))

    @staticmethod
    def verify_file(
        cart_path: str | Path,
        pubkey_path: str | Path,
        sig_path: Optional[str | Path] = None,
        *,
        library: Optional[str | Path] = None,
    ) -> bool:
        lib = load_engram_library(library)
        rc = lib.engram_verify_file(
            str(cart_path).encode("utf-8"),
            str(pubkey_path).encode("utf-8"),
            _cstr(sig_path),
        )
        return rc == 1

    def enrich_with_model(
        self,
        model: Optional["EngramModel"],
        prompt: str,
        *,
        org: Optional["EngramCartridge"] = None,
        org_pubkey: Optional[str | Path] = None,
        as_of: Optional[str] = None,
        scope_tags: Optional[str] = None,
        dir_scope: Optional[str] = None,
        branch: Optional[str] = None,
        neural_always: bool = False,
        bypass_score: float = 0.0,
        bypass_margin: float = 0.0,
    ) -> Dict[str, Any]:
        """ABI v8 in-process hybrid retrieval (~6 us lexical fast-path + ~3.6 ms EGB1/EGB2 cascade)."""
        if not self._handle:
            raise RuntimeError("EngramCartridge is closed")
        opts = _EngramHybridOpts(
            org_handle=org._handle if org and org._handle else None,
            org_pubkey_path=_cstr(org_pubkey),
            as_of=_cstr(as_of),
            scope_tags=_cstr(scope_tags),
            dir_scope=_cstr(dir_scope),
            branch=_cstr(branch),
            neural_always=1 if neural_always else 0,
            bypass_score=float(bypass_score),
            bypass_margin=float(bypass_margin),
        )
        res = _EngramResult()
        used_neural = ctypes.c_int32(0)
        rc = self._lib.engram_enrich_with_model(
            self._handle,
            model._handle if model and model._handle else None,
            prompt.encode("utf-8"),
            ctypes.byref(opts),
            ctypes.byref(res),
            ctypes.byref(used_neural),
        )
        try:
            if rc != 0:
                raise RuntimeError(f"engram_enrich_with_model failed with code {rc}")
            out = _decode_result(res)
            out["used_neural"] = bool(used_neural.value)
            return out
        finally:
            self._lib.engram_free_result(ctypes.byref(res))


class EngramModel:
    """In-process zero-copy `mmap` handle to an `EGB1` (WordPiece) or `EGB2` (SentencePiece 8-Lang) model."""

    def __init__(self, handle: int, lib: ctypes.CDLL, path: Path) -> None:
        self._handle: Optional[int] = handle
        self._lib = lib
        self.path = path

    @classmethod
    def open(cls, model_path: str | Path, *, library: Optional[str | Path] = None) -> "EngramModel":
        p = Path(model_path)
        lib = load_engram_library(library)
        h = lib.engram_model_open(str(p).encode("utf-8"))
        if not h:
            raise OSError(f"engram_model_open failed for {p}")
        return cls(h, lib, p)

    def embed(self, text: str, max_dim: int = 1024) -> List[float]:
        if not self._handle:
            raise RuntimeError("EngramModel is closed")
        buf = (ctypes.c_float * max_dim)()
        dim = int(self._lib.engram_model_embed(self._handle, text.encode("utf-8"), buf, max_dim))
        if dim <= 0:
            raise RuntimeError(f"engram_model_embed failed with code {dim}")
        return [float(buf[i]) for i in range(dim)]

    @staticmethod
    def verify_file(model_path: str | Path, *, library: Optional[str | Path] = None) -> Dict[str, Any]:
        lib = load_engram_library(library)
        d, l, eb, lb = ctypes.c_uint32(), ctypes.c_uint32(), ctypes.c_uint32(), ctypes.c_uint32()
        rc = int(
            lib.engram_egb1_verify_file(
                str(model_path).encode("utf-8"),
                ctypes.byref(d),
                ctypes.byref(l),
                ctypes.byref(eb),
                ctypes.byref(lb),
            )
        )
        fmt = {1: "EGB1", 2: "EGB2"}.get(rc, "invalid")
        return {
            "rc": rc,
            "valid": rc in (1, 2),
            "format": fmt,
            "dim": int(d.value),
            "layers": int(l.value),
            "embed_bits": int(eb.value),
            "linear_bits": int(lb.value),
        }

    def close(self) -> None:
        if self._handle:
            self._lib.engram_model_close(self._handle)
            self._handle = None

    def __enter__(self) -> "EngramModel":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class EngramCLI:
    """Zero-dependency subprocess helpers for `remember`, `compile`, `save`, `resume`, `map`, `compact`."""

    def __init__(self, binary: Optional[str | Path] = None) -> None:
        self.binary = str(binary) if binary else (shutil.which("engram") or "./engram")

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
