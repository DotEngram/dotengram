#!/usr/bin/env python3
"""Meridian 132 — One-command reproducible benchmark runner for DotEngram v1.0.0.

Measures retrieval accuracy, abstention, expired/out-of-scope leakage, token cost,
and latency across a synthetic 25,279-active-rule multinational monorepo
(26,540 repo rows incl. 1,261 superseded + 3 org rules = 26,543 Markdown lines)
and 132 unseen queries (113 answerable incl. 30 multilingual + 4 multi-hop chains;
19 must-abstain).

Usage:
    python3 benchmarks/meridian_132/run.py
    python3 benchmarks/meridian_132/run.py --dotengram ./dotengram --model-en ~/.dotengram/models/engram-1.engram.model --model-ml ~/.dotengram/models/engram-1-multilingual.engram.model
    python3 benchmarks/meridian_132/run.py --arms baselines,lexical   # fast (~2s) without neural models
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import gzip
import hashlib
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent

STOPWORDS = frozenset(
    (
        "is it i a the an to for of what do does are and how in within we can or who "
        "all still do my that from no not on about set up into any with under was "
        "which only at there them this after ok its now kind should be just when have "
        "many could any if by where will has was why long these"
    ).split()
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_epoch(date_str: str) -> int:
    if date_str.isdigit():
        return int(date_str)
    return int(dt.datetime.fromisoformat(date_str + "T12:00:00+00:00").timestamp())


def format_stamp(epoch_val: Optional[int]) -> str:
    if not epoch_val:
        return "*"
    return dt.datetime.fromtimestamp(int(epoch_val), tz=dt.timezone.utc).date().isoformat()


def load_dataset(data_dir: Path) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    org = [
        json.loads(line)
        for line in (data_dir / "org.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    with gzip.open(data_dir / "repo.jsonl.gz", "rt", encoding="utf-8") as gz:
        repo = [json.loads(line) for line in gz if line.strip()]
    queries = json.loads((data_dir / "queries.json").read_text(encoding="utf-8"))
    return org, repo, queries


def build_claude_md_lines(records: Sequence[Dict[str, Any]]) -> List[str]:
    lines: List[str] = []
    for r in records:
        status = "active" if r.get("alive", 1) else "superseded"
        scope = r.get("scope_tags") or "*"
        v_from = format_stamp(r.get("valid_from_epoch"))
        v_until = format_stamp(r.get("valid_until_epoch"))
        src = r.get("source_file", "handbook.md")
        lines.append(f"- {r['key']} v{r.get('version', 1)} {status} [{scope}] {v_from}..{v_until} ({src}) {r['text']}\n")
    return lines


def make_token_counter(tokenizer_path: Optional[str]) -> Tuple[Callable[[str], int], str]:
    if tokenizer_path:
        tp = Path(tokenizer_path).expanduser()
        if not tp.is_file():
            raise SystemExit(f"Tokenizer file not found: {tp}")
        try:
            from tokenizers import Tokenizer  # type: ignore
        except ImportError as exc:
            raise SystemExit(
                f"--tokenizer was specified ({tp}) but the Python 'tokenizers' package is not installed."
            ) from exc
        tok = Tokenizer.from_file(str(tp))
        return (lambda s: len(tok.encode(s, add_special_tokens=False).ids) if s else 0), f"exact ({tp.name})"

    # Stdlib-only fallback: deterministic subword approximation (~4 chars/token + CJK/non-ASCII)
    def approx_tokens(s: str) -> int:
        if not s:
            return 0
        total = 0
        for tok in re.findall(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]", s):
            if tok.isascii() and tok.isalnum():
                total += max(1, math.ceil(len(tok) / 4))
            else:
                total += 1
        return total

    return approx_tokens, "stdlib-approx (pass --tokenizer <Qwen3.5-4B/tokenizer.json> for exact Qwen3.5 counts)"


def query_terms(text: str) -> List[str]:
    return sorted(
        {
            w
            for w in re.findall(r"[^\W_]+", text.casefold())
            if (len(w) > 1 or not w.isascii()) and w not in STOPWORDS
        }
    )


def validity_status(rec: Dict[str, Any], case: Dict[str, Any]) -> str:
    d = parse_epoch(case["at"])
    if not rec.get("alive", 1):
        return "dead"
    if rec.get("valid_until_epoch", d) < d:
        return "expired"
    if rec.get("valid_from_epoch", d) > d:
        return "future"
    if case.get("scope") and rec.get("scope_tags") and rec["scope_tags"] != case["scope"]:
        return "scope"
    return "ok"


def record_name(rec: Dict[str, Any]) -> str:
    return rec["key"] + ("~old" if not rec.get("alive", 1) else "")


def score_indices(
    records: Sequence[Dict[str, Any]], indices: Sequence[int], case: Dict[str, Any]
) -> Dict[str, Any]:
    gold = set(case["gold"])
    got = [record_name(records[i]) for i in indices]
    invalid = [(record_name(records[i]), validity_status(records[i], case)) for i in indices if validity_status(records[i], case) != "ok"]
    complete = (gold.issubset(got) and not invalid) if gold else (len(got) == 0)
    exact = (set(got) == gold and not invalid)
    return {
        "complete": complete,
        "exact": exact,
        "invalid": invalid,
        "expired_count": sum(1 for _, kind in invalid if kind == "expired"),
        "recall": (len(gold.intersection(got)) / len(gold)) if gold else None,
    }


def eval_baselines(
    all_records: Sequence[Dict[str, Any]],
    md_lines: Sequence[str],
    queries: Sequence[Dict[str, Any]],
    count_tokens: Callable[[str], int],
) -> Dict[str, Any]:
    line_tokens = [count_tokens(line) for line in md_lines]
    full_tokens = sum(line_tokens)
    first500_tokens = sum(line_tokens[:500])

    # Exact first-500 invalid & expired counts on base date (2026-12-31, no scope)
    base_case = {"at": "2026-12-31", "scope": "", "gold": []}
    first500_statuses = [validity_status(all_records[i], base_case) for i in range(500)]
    first500_expired = sum(1 for s in first500_statuses if s == "expired")
    first500_invalid = sum(1 for s in first500_statuses if s != "ok")

    first500_ans = 0
    for c in queries:
        if not c["gold"]:
            continue
        got500 = {record_name(all_records[i]) for i in range(500)}
        if set(c["gold"]).issubset(got500):
            first500_ans += 1

    # Ranked keyword grep: literal case-insensitive OR over non-stopword query terms,
    # ranked by summed IDF of exact word matches (top 3 lines).
    docs_lower = [line.casefold() for line in md_lines]
    doc_terms = [set(query_terms(line)) for line in md_lines]
    df = collections.Counter(w for d in doc_terms for w in d)
    n_docs = len(md_lines)
    idf = {w: math.log((1 + n_docs) / (1 + cnt)) for w, cnt in df.items()}

    grep_ans = grep_abs = grep_exact = grep_w3 = grep_chain = 0
    grep_expired_total = grep_invalid_responses = 0
    grep_tokens: List[int] = []
    grep_ms: List[float] = []

    for c in queries:
        qs = query_terms(c["query"])
        qset = set(qs)
        t0 = time.perf_counter()
        hits = [i for i, text_l in enumerate(docs_lower) if any(term in text_l for term in qs)]
        ranked = sorted(hits, key=lambda i: -sum(idf.get(w, 0.0) for w in (doc_terms[i] & qset)))
        top3 = ranked[:3]
        grep_ms.append((time.perf_counter() - t0) * 1000.0)

        sc = score_indices(all_records, top3, c)
        grep_tokens.append(sum(line_tokens[i] for i in top3))
        grep_expired_total += sc["expired_count"]
        if sc["invalid"]:
            grep_invalid_responses += 1
        if sc["exact"]:
            grep_exact += 1
        if c["gold"]:
            if sc["complete"]:
                grep_ans += 1
                if c.get("wave") == 3:
                    grep_w3 += 1
                if c.get("kind") == "chain":
                    grep_chain += 1
        else:
            if sc["complete"]:
                grep_abs += 1

    return {
        "full_claude_md": {
            "label": "Full CLAUDE.md",
            "lines": len(md_lines),
            "bytes": sum(len(l.encode("utf-8")) for l in md_lines),
            "mean_tokens": full_tokens,
            "abstain": 0,
        },
        "first_500": {
            "label": "First 500 rules",
            "answerable": first500_ans,
            "abstain": 0,
            "combined": first500_ans,
            "expired_per_turn": first500_expired,
            "invalid_per_turn": first500_invalid,
            "mean_tokens": first500_tokens,
        },
        "ranked_grep": {
            "label": "Ranked keyword grep",
            "answerable": grep_ans,
            "w3_multilingual": grep_w3,
            "chains": grep_chain,
            "abstain": grep_abs,
            "combined": grep_ans + grep_abs,
            "exact": grep_exact,
            "expired_entries": grep_expired_total,
            "invalid_responses": grep_invalid_responses,
            "mean_tokens": round(statistics.mean(grep_tokens), 3),
            "p50_ms": round(statistics.median(grep_ms), 2),
        },
    }


def resolve_engram_bin(explicit: Optional[str]) -> Path:
    candidates: List[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    candidates.extend(
        [
            REPO_ROOT / "dotengram",
            REPO_ROOT / "target" / "release" / "dotengram",
            Path.home() / ".local" / "bin" / "dotengram",
        ]
    )
    which = shutil.which("dotengram")
    if which:
        candidates.append(Path(which))
    for p in candidates:
        if p.is_file() and os.access(p, os.X_OK):
            return p.resolve()
    raise SystemExit(
        "Could not find executable 'dotengram' binary. Build it with 'cargo build --release' or pass --dotengram <path>."
    )


def resolve_model_path(explicit: Optional[str], filename: str) -> Optional[Path]:
    if explicit:
        p = Path(explicit).expanduser()
        if not p.is_file():
            raise SystemExit(f"Model file not found: {p}")
        return p.resolve()
    for p in [
        Path.home() / ".dotengram" / "models" / filename,
        REPO_ROOT.parent / "models" / "engram-1" / ("default" if "multilingual" not in filename else "multilingual") / filename,
    ]:
        if p.is_file():
            return p.resolve()
    return None


def compile_cartridge_cached(
    engram_bin: Path,
    repo_jsonl: Path,
    cache_dir: Path,
    arm_name: str,
    model_path: Optional[Path],
    iso_env: Dict[str, str],
) -> Tuple[Path, float]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    sig_parts = [sha256_file(repo_jsonl)[:16], arm_name]
    if model_path is not None:
        sig_parts.append(sha256_file(model_path)[:16])
    sig = "_".join(sig_parts)
    cart_path = cache_dir / f"meridian_{sig}.dotengram"
    meta_path = cache_dir / f"meridian_{sig}.meta.json"

    if cart_path.is_file() and meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if meta.get("sig") == sig:
            return cart_path, float(meta.get("compile_s", 0.0))

    cmd = [str(engram_bin), "compile", str(repo_jsonl), str(cart_path)]
    if model_path is not None:
        cmd += ["--model", str(model_path), "--kvec-q8"]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, env=iso_env, capture_output=True, text=True, check=True)
    elapsed = round(time.perf_counter() - t0, 2)
    meta_path.write_text(
        json.dumps(
            {
                "sig": sig,
                "arm": arm_name,
                "compile_s": elapsed,
                "bytes": cart_path.stat().st_size,
                "stdout": res.stdout.strip(),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return cart_path, elapsed


def eval_engram_arm(
    engram_bin: Path,
    cart_path: Path,
    all_records: Sequence[Dict[str, Any]],
    text_to_idx: Dict[str, int],
    queries: Sequence[Dict[str, Any]],
    model_path: Optional[Path],
    count_tokens: Callable[[str], int],
    iso_env: Dict[str, str],
) -> Dict[str, Any]:
    per_case: List[Dict[str, Any]] = []
    ans_ok = abs_ok = exact_ok = w3_ok = chain_ok = invalid_total = 0
    toks: List[int] = []
    wall_ms: List[float] = []
    internal_ms: List[float] = []

    arm_env = dict(iso_env)
    if model_path is None:
        arm_env["DOTENGRAM_NO_MODEL"] = "1"
    else:
        arm_env.pop("DOTENGRAM_NO_MODEL", None)

    for c in queries:
        cmd = [
            str(engram_bin),
            "enrich",
            str(cart_path),
            c["query"],
            "--as-of",
            c["at"],
            "--adaptive-k",
        ]
        if c.get("scope"):
            cmd += ["--scope", c["scope"]]
        if model_path is not None:
            cmd += ["--model", str(model_path)]
        if c.get("kind") == "chain":
            cmd += ["--hops", "adaptive", "--max-hops", "6"]

        t0 = time.perf_counter()
        raw = subprocess.check_output(cmd, env=arm_env, text=True)
        wall_ms.append((time.perf_counter() - t0) * 1000.0)
        out = json.loads(raw)
        assert not out.get("me_engram_stacked"), "Personal ~/.dotengram/me.dotengram must stay isolated during benchmark"
        if "wall_ms" in out:
            internal_ms.append(float(out["wall_ms"]))

        blocks = out.get("blocks") or []
        matched_idx: List[int] = []
        for b in blocks:
            clean = b
            for prefix in ("[⚠️ conflict] ", "[conflict] "):
                if clean.startswith(prefix):
                    clean = clean[len(prefix):]
            if clean in text_to_idx:
                matched_idx.append(text_to_idx[clean])
        sc = score_indices(all_records, matched_idx, c)
        t_cnt = count_tokens("\n".join(blocks)) if blocks else 0
        toks.append(t_cnt)
        invalid_total += len(sc["invalid"])

        if sc["exact"]:
            exact_ok += 1
        if c["gold"]:
            if sc["complete"]:
                ans_ok += 1
                if c.get("wave") == 3:
                    w3_ok += 1
                if c.get("kind") == "chain":
                    chain_ok += 1
        else:
            if sc["complete"]:
                abs_ok += 1

        per_case.append(
            {
                "id": c["id"],
                "wave": c["wave"],
                "kind": c["kind"],
                "answerable": bool(c["gold"]),
                "complete": sc["complete"],
                "exact": sc["exact"],
                "invalid": len(sc["invalid"]),
                "tokens": t_cnt,
            }
        )

    wall_sorted = sorted(wall_ms)
    p95_idx = max(0, math.ceil(0.95 * len(wall_sorted)) - 1)
    return {
        "answerable": ans_ok,
        "w3_multilingual": w3_ok,
        "chains": chain_ok,
        "abstain": abs_ok,
        "combined": ans_ok + abs_ok,
        "exact": exact_ok,
        "invalid_entries": invalid_total,
        "mean_tokens": round(statistics.mean(toks), 3),
        "p50_wall_ms": round(statistics.median(wall_ms), 2),
        "p95_wall_ms": round(wall_sorted[p95_idx], 2),
        "p50_internal_ms": round(statistics.median(internal_ms), 2) if internal_ms else None,
        "cartridge_bytes": cart_path.stat().st_size,
        "per_case": per_case,
    }


def combine_arms(en_res: Dict[str, Any], ml_res: Dict[str, Any]) -> Dict[str, Any]:
    """Routes wave-3 (multilingual) queries to engram-1-multilingual and all others to engram-1."""
    ans_ok = abs_ok = exact_ok = w3_ok = chain_ok = invalid_total = 0
    toks: List[int] = []
    for ce, cm in zip(en_res["per_case"], ml_res["per_case"]):
        pick = cm if ce["wave"] == 3 else ce
        toks.append(pick["tokens"])
        invalid_total += pick["invalid"]
        if pick["exact"]:
            exact_ok += 1
        if pick["answerable"]:
            if pick["complete"]:
                ans_ok += 1
                if pick["wave"] == 3:
                    w3_ok += 1
                if pick["kind"] == "chain":
                    chain_ok += 1
        else:
            if pick["complete"]:
                abs_ok += 1
    return {
        "answerable": ans_ok,
        "w3_multilingual": w3_ok,
        "chains": chain_ok,
        "abstain": abs_ok,
        "combined": ans_ok + abs_ok,
        "exact": exact_ok,
        "invalid_entries": invalid_total,
        "mean_tokens": round(statistics.mean(toks), 3),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce DotEngram v1.0.0 Meridian 132 benchmark.")
    ap.add_argument("--dotengram", help="Path to dotengram binary (auto-detected if omitted)")
    ap.add_argument("--model-en", help="Path to engram-1.engram.model (auto-detected if omitted)")
    ap.add_argument("--model-ml", help="Path to engram-1-multilingual.engram.model (auto-detected if omitted)")
    ap.add_argument(
        "--arms",
        default="baselines,lexical,engram-1,engram-1-multilingual",
        help="Comma-separated arms to run (default: baselines,lexical,engram-1,engram-1-multilingual)",
    )
    ap.add_argument(
        "--cache-dir",
        default=str(Path(tempfile.gettempdir()) / "dotengram_meridian_132_cache"),
        help="Directory for caching compiled cartridges",
    )
    ap.add_argument(
        "--tokenizer",
        help="Optional path to Qwen3.5-4B tokenizer.json (requires Python 'tokenizers' pkg) for exact token counts",
    )
    ap.add_argument("--json-out", help="Write full machine-readable results JSON to this path")
    args = ap.parse_args()

    wanted = {a.strip().lower() for a in args.arms.split(",") if a.strip()}
    engram_bin = resolve_engram_bin(args.dotengram)
    version_out = subprocess.check_output([str(engram_bin), "--version"], text=True).strip()
    model_en = resolve_model_path(args.model_en, "engram-1.engram.model") if "engram-1" in wanted else None
    model_ml = resolve_model_path(args.model_ml, "engram-1-multilingual.engram.model") if "engram-1-multilingual" in wanted else None
    count_tokens, tok_label = make_token_counter(args.tokenizer)

    org, repo, queries = load_dataset(HERE)
    alive_repo = [r for r in repo if r.get("alive", 1)]
    all_records = org + repo
    text_to_idx = {r["text"]: i for i, r in enumerate(all_records)}
    assert len(text_to_idx) == len(all_records), "Expected unique text strings across Meridian records"
    n_ans = sum(1 for c in queries if c["gold"])
    n_abs = sum(1 for c in queries if not c["gold"])
    assert len(alive_repo) == 25279, f"Expected 25279 active repo rules, got {len(alive_repo)}"
    assert len(queries) == 132 and n_ans == 113 and n_abs == 19

    run_date = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    print(f"Meridian 132 Benchmark — {run_date}")
    print(f"  Binary:    {version_out} ({engram_bin})")
    print(f"  Dataset:   {len(alive_repo):,} active repo rules ({len(repo):,} total + {len(org)} org) · {len(queries)} queries ({n_ans} answerable, {n_abs} must-abstain)")
    print(f"  Tokenizer: {tok_label}")
    if model_en:
        print(f"  engram-1:  {model_en.name} (sha256 {sha256_file(model_en)[:12]}...)")
    if model_ml:
        print(f"  multi:     {model_ml.name} (sha256 {sha256_file(model_ml)[:12]}...)")
    print()

    results: Dict[str, Any] = {
        "date_utc": run_date,
        "binary_version": version_out,
        "binary_sha256": sha256_file(engram_bin),
        "tokenizer": tok_label,
        "arms": {},
    }

    if "baselines" in wanted:
        md_lines = build_claude_md_lines(all_records)
        base = eval_baselines(all_records, md_lines, queries, count_tokens)
        results["arms"].update(base)

    # Run DotEngram in an isolated temp HOME so ~/.dotengram/me.dotengram never stacks into the benchmark
    iso_home = Path(tempfile.mkdtemp(prefix="meridian132_home_"))
    try:
        iso_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(iso_home),
            "USERPROFILE": str(iso_home),
            "OMP_NUM_THREADS": "2",
            "DOTENGRAM_HANDOFF": "0",
        }
        cache_dir = Path(args.cache_dir)
        cache_dir.mkdir(parents=True, exist_ok=True)
        repo_jsonl = cache_dir / "repo.jsonl"
        if not repo_jsonl.is_file():
            with gzip.open(HERE / "repo.jsonl.gz", "rb") as src, repo_jsonl.open("wb") as dst:
                shutil.copyfileobj(src, dst)

        if "lexical" in wanted:
            cart, comp_s = compile_cartridge_cached(engram_bin, repo_jsonl, cache_dir, "lexical", None, iso_env)
            r_lex = eval_engram_arm(engram_bin, cart, all_records, text_to_idx, queries, None, count_tokens, iso_env)
            r_lex["compile_s"] = comp_s
            results["arms"]["lexical"] = r_lex

        if "engram-1" in wanted and model_en is not None:
            cart, comp_s = compile_cartridge_cached(engram_bin, repo_jsonl, cache_dir, "engram-1", model_en, iso_env)
            r_en = eval_engram_arm(engram_bin, cart, all_records, text_to_idx, queries, model_en, count_tokens, iso_env)
            r_en["compile_s"] = comp_s
            r_en["model_sha256"] = sha256_file(model_en)
            results["arms"]["engram-1"] = r_en
        elif "engram-1" in wanted:
            print("Note: engram-1.engram.model not found (skipping engram-1 arm; pull via 'dotengram model pull engram-1').", file=sys.stderr)

        if "engram-1-multilingual" in wanted and model_ml is not None:
            cart, comp_s = compile_cartridge_cached(engram_bin, repo_jsonl, cache_dir, "engram-1-multilingual", model_ml, iso_env)
            r_ml = eval_engram_arm(engram_bin, cart, all_records, text_to_idx, queries, model_ml, count_tokens, iso_env)
            r_ml["compile_s"] = comp_s
            r_ml["model_sha256"] = sha256_file(model_ml)
            results["arms"]["engram-1-multilingual"] = r_ml
        elif "engram-1-multilingual" in wanted:
            print("Note: engram-1-multilingual.engram.model not found (skipping multilingual arm; pull via 'dotengram model pull engram-1-multilingual').", file=sys.stderr)

        if "engram-1" in results["arms"] and "engram-1-multilingual" in results["arms"]:
            results["arms"]["combined"] = combine_arms(
                results["arms"]["engram-1"], results["arms"]["engram-1-multilingual"]
            )
    finally:
        shutil.rmtree(iso_home, ignore_errors=True)

    # Print Markdown results table
    print("| Approach | Answerable (113) | W3 Multi (30) | Abstain (19) | Combined (132) | Exact (132) | Expired / Invalid | Mean tokens |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | ---: |")
    arms = results["arms"]
    if "full_claude_md" in arms:
        f = arms["full_claude_md"]
        print(f"| Full CLAUDE.md | Overflows 1M | — | 0 / 19 | — | — | All expired | {f['mean_tokens']:,} |")
    if "first_500" in arms:
        r = arms["first_500"]
        pct = 100.0 * r["answerable"] / n_ans
        print(
            f"| First 500 rules | {pct:.1f}% ({r['answerable']} / {n_ans}) | — | 0 / 19 | {r['combined']} / 132 | — | "
            f"{r['expired_per_turn']} exp / turn ({r['invalid_per_turn']} inv) | {r['mean_tokens']:,} |"
        )
    if "ranked_grep" in arms:
        r = arms["ranked_grep"]
        pct = 100.0 * r["answerable"] / n_ans
        print(
            f"| Ranked keyword grep | {pct:.1f}% ({r['answerable']} / {n_ans}) | {r['w3_multilingual']} / 30 | "
            f"{r['abstain']} / 19 | {r['combined']} / 132 | {r['exact']} / 132 | "
            f"{r['expired_entries']} exp ({r['invalid_responses']} resp) | {r['mean_tokens']:.1f} |"
        )
    for key, label in [
        ("lexical", "DotEngram (lexical only)"),
        ("engram-1", "DotEngram + engram-1"),
        ("engram-1-multilingual", "DotEngram + engram-1-multilingual"),
        ("combined", "DotEngram (both models)"),
    ]:
        if key in arms:
            r = arms[key]
            pct = 100.0 * r["answerable"] / n_ans
            print(
                f"| {label} | {pct:.1f}% ({r['answerable']} / {n_ans}) | {r['w3_multilingual']} / 30 | "
                f"{r['abstain']} / 19 | {r['combined']} / 132 | {r['exact']} / 132 | "
                f"{r['invalid_entries']} | {r['mean_tokens']:.1f} |"
            )

    if args.json_out:
        out_p = Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        # Strip per_case verbosity only if desired; keeping it makes auditing effortless.
        out_p.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote full results JSON to {out_p}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
