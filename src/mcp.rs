use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use crate::audit::audit_auto_log;
use crate::cartridge::{
    compile_jsonl_preserving_model, forget_slot_inplace, load_jsonl_blocks, save_jsonl_blocks,
    Cartridge, JsonlBlock, MAX_BLOCK_BYTES,
};
use crate::egb::BertModel;
use crate::model_mgr::{
    find_default_model_path, get_display_mode, ENGRAM_VERSION_STR,
};
use crate::norm::MAX_PROMPT_BYTES;
use crate::ops::{resume_slot_internal, save_slot_internal};
use crate::os::{now_epoch, now_ms, FileLock};
use crate::retrieval::{
    cart_search_long_prompt, merge_dual_hits, search_personal_layer, DualHit, DEFAULT_ELBOW_RAT,
    MAX_TOKENS_HARD,
};
use crate::security::{is_safe_key_or_slot, sanitize_bundle, sanitize_text};
use crate::supersede::{keys_should_autosupersede, scan_conflict_badges_fast};
use crate::temporal::{
    intervals_are_disjoint, normalize_scope_tags, parse_time_utc, QueryFilter,
};

const MCP_FRAME_CAP: usize = 262_144;
const MCP_MAX_DEPTH: usize = 32;

fn check_json_depth(v: &serde_json::Value, depth: usize) -> bool {
    if depth > MCP_MAX_DEPTH {
        return false;
    }
    match v {
        serde_json::Value::Array(arr) => arr.iter().all(|x| check_json_depth(x, depth + 1)),
        serde_json::Value::Object(map) => map.values().all(|x| check_json_depth(x, depth + 1)),
        _ => true,
    }
}

fn validate_rpc_id(v: Option<&serde_json::Value>) -> Result<Option<serde_json::Value>, ()> {
    match v {
        None => Ok(None),
        Some(serde_json::Value::Null) => Ok(Some(serde_json::Value::Null)),
        Some(serde_json::Value::String(s)) if s.len() <= 128 && !s.contains('\0') => {
            Ok(Some(serde_json::Value::String(s.clone())))
        }
        Some(serde_json::Value::Number(n)) if n.is_i64() || n.is_u64() => {
            Ok(Some(serde_json::Value::Number(n.clone())))
        }
        _ => Err(()),
    }
}

fn extract_opt_str<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    max_len: usize,
) -> Result<Option<&'a str>, &'static str> {
    match obj.get(key) {
        None => Ok(None),
        Some(serde_json::Value::String(s)) => {
            if s.contains('\0') {
                return Err("embedded NUL byte");
            }
            if s.len() >= max_len {
                return Err("string exceeds limit");
            }
            Ok(Some(s.as_str()))
        }
        Some(_) => Err("expected string"),
    }
}

fn repo_dir_from_jsonl(jsonl_path: &Path) -> PathBuf {
    if let Some(home) = crate::os::home_dir() {
        let user_engram = home.join(".dotengram");
        if jsonl_path.starts_with(&user_engram) {
            return PathBuf::from(".");
        }
    }
    let s = jsonl_path.to_string_lossy();
    if let Some(pos) = s.find("/.dotengram/") {
        if pos == 0 {
            return PathBuf::from("/");
        }
        return PathBuf::from(&s[..pos]);
    }
    jsonl_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn emit_rpc_error(id: &serde_json::Value, code: i32, msg: &str) {
    let out = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": msg }
    });
    println!("{}", out);
    let _ = io::stdout().flush();
}

fn emit_tool_error(id: &serde_json::Value, msg: &str) {
    let out = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "isError": true,
            "content": [{ "type": "text", "text": msg }]
        }
    });
    println!("{}", out);
    let _ = io::stdout().flush();
}

fn emit_tool_ok(id: &serde_json::Value, text: &str) {
    emit_result(id, text, None);
}

fn emit_result(id: &serde_json::Value, text: &str, event: Option<serde_json::Value>) {
    let mut out = serde_json::json!({
        "jsonrpc": "2.0", "id": id,
        "result": { "content": [{ "type": "text", "text": text }] }
    });
    if let Some(activity) = event {
        crate::activity::log(&activity);
        if get_display_mode() > 0 {
            out["result"]["_meta"] = serde_json::json!({"dotengram.com/activity":activity});
        }
    }
    println!("{}", out);
    let _ = io::stdout().flush();
}

pub fn cmd_mcp_stdio(jsonl_path: Option<&Path>, cart_path: Option<&Path>, model_opt: Option<&Path>) -> i32 {
    let effective_model = model_opt
        .map(|p| p.to_path_buf())
        .or_else(find_default_model_path);
    let mcp_bm = if let Some(ref mp) = effective_model {
        match BertModel::load_file(mp) {
            Ok(bm) => Some(bm),
            Err(e) => {
                eprintln!("mcp: failed to load neural model {}: {}", mp.display(), e);
                return 1;
            }
        }
    } else {
        None
    };

    let stdin = io::stdin();
    let mut reader = BufReader::with_capacity(65536, stdin.lock());
    let mut buf = Vec::with_capacity(4096);

    loop {
        buf.clear();
        let mut trunc = false;
        let mut nul_seen = false;
        let mut got_any = false;
        loop {
            let chunk = match reader.fill_buf() {
                Ok([]) => break,
                Ok(c) => c,
                Err(_) => break,
            };
            got_any = true;
            if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
                let take = &chunk[..=nl];
                if take.contains(&0) {
                    nul_seen = true;
                }
                if buf.len() + take.len() > MCP_FRAME_CAP {
                    trunc = true;
                } else {
                    buf.extend_from_slice(take);
                }
                let consumed = nl + 1;
                reader.consume(consumed);
                break;
            } else {
                if chunk.contains(&0) {
                    nul_seen = true;
                }
                if buf.len() + chunk.len() > MCP_FRAME_CAP {
                    trunc = true;
                } else {
                    buf.extend_from_slice(chunk);
                }
                let len = chunk.len();
                reader.consume(len);
            }
        }
        if !got_any {
            break;
        }
        if trunc {
            emit_rpc_error(
                &serde_json::Value::Null,
                -32600,
                &format!("Request exceeds {} byte limit", MCP_FRAME_CAP),
            );
            continue;
        }
        if nul_seen {
            emit_rpc_error(
                &serde_json::Value::Null,
                -32700,
                "Parse error: raw NUL byte in frame",
            );
            continue;
        }
        let mut slice = buf.as_slice();
        if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
            slice = &slice[3..];
        }
        let Ok(line_str) = std::str::from_utf8(slice) else {
            emit_rpc_error(
                &serde_json::Value::Null,
                -32700,
                "Parse error: invalid UTF-8",
            );
            continue;
        };
        let ws = line_str.trim();
        if ws.is_empty() {
            continue;
        }

        let val: serde_json::Value = match serde_json::from_str::<serde_json::Value>(ws) {
            Ok(v) if v.is_object() && check_json_depth(&v, 0) => v,
            _ => {
                emit_rpc_error(
                    &serde_json::Value::Null,
                    -32700,
                    "Parse error: malformed JSON or nesting depth > 32",
                );
                continue;
            }
        };
        let obj = val.as_object().unwrap();

        let id_opt = match validate_rpc_id(obj.get("id")) {
            Ok(v) => v,
            Err(_) => {
                emit_rpc_error(
                    &serde_json::Value::Null,
                    -32600,
                    "Invalid Request: invalid id type",
                );
                continue;
            }
        };
        let id_for_err = id_opt.clone().unwrap_or(serde_json::Value::Null);

        let jver = obj.get("jsonrpc").and_then(|v| v.as_str()).unwrap_or("");
        if jver != "2.0" {
            emit_rpc_error(
                &id_for_err,
                -32600,
                "Invalid Request: jsonrpc must be 2.0",
            );
            continue;
        }

        let method = match obj.get("method").and_then(|v| v.as_str()) {
            Some(m) if !m.is_empty() && m.len() < 128 && !m.contains('\0') => m,
            _ => {
                emit_rpc_error(
                    &id_for_err,
                    -32600,
                    "Invalid Request: missing or non-string method",
                );
                continue;
            }
        };

        // Notifications (absent `id`) emit nothing
        let Some(id_val) = id_opt else {
            continue;
        };

        match method {
            "ping" => {
                println!(
                    "{}",
                    serde_json::json!({"jsonrpc": "2.0", "id": id_val, "result": {}})
                );
            }
            "initialize" => {
                println!(
                    "{}",
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "serverInfo": { "name": "dotengram", "version": ENGRAM_VERSION_STR },
                            "capabilities": { "tools": {} }
                        }
                    })
                );
            }
            "tools/list" => {
                println!(
                    "{}",
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "tools": [
                                {
                                    "name": "dotengram_remember",
                                    "description": "Save or supersede a project rule with optional valid_from/valid_until/scope_tags",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {
                                            "key": {"type": "string"},
                                            "text": {"type": "string"},
                                            "valid_from": {"type": "string"},
                                            "valid_until": {"type": "string"},
                                            "scope_tags": {"type": "string"}
                                        },
                                        "required": ["key", "text"]
                                    }
                                },
                                {
                                    "name": "dotengram_enrich",
                                    "description": "Retrieve top-3 valid rules filtered by as_of UTC date and scope_tags",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {
                                            "prompt": {"type": "string"},
                                            "as_of": {"type": "string"},
                                            "scope_tags": {"type": "string"}
                                        },
                                        "required": ["prompt"]
                                    }
                                },
                                {
                                    "name": "dotengram_forget",
                                    "description": "Shred a memory by key or slot_id to 0 bytes on disk (<1ms GDPR)",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {
                                            "key": {"type": "string"},
                                            "slot_id": {"type": "integer"}
                                        }
                                    }
                                },
                                {
                                    "name": "dotengram_save",
                                    "description": "Save a named <=300-token fresh-thread handoff slot with SHA-256 cartridge digest",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {
                                            "slot": {"type": "string"},
                                            "goal": {"type": "string"},
                                            "active": {"type": "string"},
                                            "as_of": {"type": "string"},
                                            "compact": {"type": "boolean"}
                                        }
                                    }
                                },
                                {
                                    "name": "dotengram_resume",
                                    "description": "Load a named <=300-token fresh-thread handoff boot card",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {
                                            "slot": {"type": "string"}
                                        }
                                    }
                                },
                                {
                                    "name": "dotengram_polish_plan",
                                    "description": "Read-only opt-in Audit Packet of unpolished/auto-captured memories with nearest neighbors and hygiene hints. Always preserve original language, concrete tokens, and polarity, and show the user a clear diff for approval before applying edits.",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {
                                            "include_all": {"type": "boolean"},
                                            "personal": {"type": "boolean"}
                                        }
                                    }
                                }
                            ]
                        }
                    })
                );
            }
            "tools/call" => {
                let Some(params) = obj.get("params").and_then(|v| v.as_object()) else {
                    emit_rpc_error(&id_val, -32602, "Invalid params: expected object");
                    continue;
                };
                let tname = match params.get("name").and_then(|v| v.as_str()) {
                    Some(n) if !n.is_empty() && n.len() < 96 && !n.contains('\0') => n,
                    _ => {
                        emit_rpc_error(&id_val, -32602, "Invalid params: missing tool name");
                        continue;
                    }
                };
                let empty_map = serde_json::Map::new();
                let args = match params.get("arguments") {
                    None => &empty_map,
                    Some(serde_json::Value::Object(m)) => m,
                    Some(_) => {
                        emit_rpc_error(&id_val, -32602, "Invalid params: arguments must be object");
                        continue;
                    }
                };

                let paths;
                let (jsonl_path,cart_path) = if let Some(src)=jsonl_path {
                    (src,cart_path)
                } else {
                    let result = crate::discovery::resolve(Path::new("."),None).and_then(|loc| {
                        if tname=="dotengram_enrich" || tname=="dotengram_resume" || tname=="dotengram_polish_plan" {
                            Ok((loc.source.unwrap_or_default(),loc.cart))
                        } else if tname=="dotengram_forget" && loc.kind=="personal" {
                            Ok((loc.source.unwrap(),loc.cart))
                        } else {loc.writable()}
                    });
                    match result {
                        Ok(pair) => {paths=pair; (paths.0.as_path(),Some(paths.1.as_path()))}
                        Err(e) => {emit_tool_error(&id_val,&e.to_string());continue;}
                    }
                };
                match tname {
                    "dotengram_remember" => handle_remember(
                        &id_val,
                        args,
                        jsonl_path,
                        cart_path,
                        if mcp_bm.is_some() {
                            effective_model.as_deref()
                        } else {
                            None
                        },
                    ),
                    "dotengram_enrich" => {
                        handle_enrich(
                            &id_val,
                            args,
                            cart_path,
                            mcp_bm.as_ref(),
                            if mcp_bm.is_some() {
                                effective_model.as_deref()
                            } else {
                                None
                            },
                        )
                    }
                    "dotengram_forget" => handle_forget(
                        &id_val,
                        args,
                        jsonl_path,
                        cart_path,
                        if mcp_bm.is_some() {
                            effective_model.as_deref()
                        } else {
                            None
                        },
                    ),
                    "dotengram_save" => handle_save(&id_val, args, jsonl_path, cart_path),
                    "dotengram_resume" => handle_resume(&id_val, args, jsonl_path),
                    "dotengram_polish_plan" => handle_polish_plan(
                        &id_val,
                        args,
                        jsonl_path,
                        cart_path,
                        mcp_bm.as_ref(),
                        if mcp_bm.is_some() {
                            effective_model.as_deref()
                        } else {
                            None
                        },
                    ),
                    _ => emit_rpc_error(&id_val, -32601, "Unknown tool"),
                }
            }
            _ => {
                emit_rpc_error(&id_val, -32601, "Method not found");
            }
        }
        let _ = io::stdout().flush();
    }
    0
}

fn handle_remember(
    id: &serde_json::Value,
    args: &serde_json::Map<String, serde_json::Value>,
    jsonl_path: &Path,
    cart_path: Option<&Path>,
    model_opt: Option<&Path>,
) {
    // Fail-closed metadata validation BEFORE any disk mutation
    let sc_opt = match extract_opt_str(args, "scope_tags", 256) {
        Ok(v) => v,
        Err(_) => {
            emit_tool_error(id, "Invalid scope_tags (expected string)");
            return;
        }
    };
    let vf_opt = match extract_opt_str(args, "valid_from", 64) {
        Ok(v) => v,
        Err(_) => {
            emit_tool_error(id, "Invalid valid_from (expected ISO-8601 date string)");
            return;
        }
    };
    let vu_opt = match extract_opt_str(args, "valid_until", 64) {
        Ok(v) => v,
        Err(_) => {
            emit_tool_error(id, "Invalid valid_until (expected ISO-8601 date string)");
            return;
        }
    };

    let mut vf_ep = 0i64;
    if let Some(vf_s) = vf_opt {
        if !vf_s.is_empty() {
            match parse_time_utc(vf_s, 0) {
                Some(ep) => vf_ep = ep,
                None => {
                    emit_tool_error(id, "Malformed valid_from date");
                    return;
                }
            }
        }
    }
    let mut vu_ep = 0i64;
    if let Some(vu_s) = vu_opt {
        if !vu_s.is_empty() {
            match parse_time_utc(vu_s, 1) {
                Some(ep) => vu_ep = ep,
                None => {
                    emit_tool_error(id, "Malformed valid_until date");
                    return;
                }
            }
        }
    }
    if vf_ep > 0 && vu_ep > 0 && vf_ep > vu_ep {
        emit_tool_error(id, "Invalid interval: valid_from is after valid_until");
        return;
    }

    let key = match extract_opt_str(args, "key", 128) {
        Ok(Some(k)) if is_safe_key_or_slot(k) => k,
        _ => {
            emit_tool_error(id, "Invalid, unsafe, or oversized key/text");
            return;
        }
    };
    let text = match extract_opt_str(args, "text", MAX_BLOCK_BYTES - 1) {
        Ok(Some(t)) if !t.is_empty() => t,
        _ => {
            emit_tool_error(id, "Invalid, unsafe, or oversized key/text");
            return;
        }
    };

    let (sr, clean) = sanitize_text(text);
    let (kr, clean_k) = sanitize_text(key);
    if sr.blocked || kr.blocked || !is_safe_key_or_slot(&clean_k) {
        let rsn = if sr.blocked {
            sr.reason
        } else if kr.blocked {
            kr.reason
        } else {
            "unsafe_key"
        };
        emit_tool_error(id, &format!("Blocked by engram_sec: {}", rsn));
        return;
    }

    let norm_sc = sc_opt
        .filter(|s| !s.is_empty())
        .map(|s| normalize_scope_tags(s).0)
        .unwrap_or_default();

    let lock_path = PathBuf::from(format!("{}.lock", jsonl_path.display()));
    let _lock = FileLock::open(&lock_path, true, false).ok();
    let mut arr = load_jsonl_blocks(jsonl_path);

    let mut checked = 0usize;
    for prev in arr.iter().rev() {
        if checked >= 32 {
            break;
        }
        if !prev.alive || prev.key == clean_k {
            continue;
        }
        let cr = sanitize_bundle(&[prev.text.as_str(), clean.as_str()]);
        if cr.blocked {
            emit_tool_error(
                id,
                &format!("Blocked by engram_sec (split_rule_collusion): {}", cr.reason),
            );
            return;
        }
        checked += 1;
    }

    let now_ep = now_epoch();
    let new_dsig = crate::hygiene::build_dup_sig(&clean);
    let new_subj = crate::supersede::extract_subject_tokens(&clean);
    let mut mv = 0i32;
    let mut superseded = 0i32;
    let mut upgraded_drafts: Vec<String> = Vec::new();
    let mut retired_undo: Vec<crate::undo::UndoRetired> = Vec::new();
    for b in &mut arr {
        if !b.alive {
            continue;
        }
        if keys_should_autosupersede(&b.key, &clean_k) {
            if b.version > mv {
                mv = b.version;
            }
            if intervals_are_disjoint(b.valid_from_epoch, b.valid_until_epoch, vf_ep, vu_ep) {
                continue;
            }
            retired_undo.push(crate::undo::UndoRetired {
                key: b.key.clone(),
                version: b.version,
                preview: crate::undo::make_preview(&b.text),
            });
            b.alive = false;
            superseded += 1;
        } else if crate::supersede::should_auto_supersede_captured_rule(
            &b.key,
            &b.text,
            &b.scope_tags,
            b.valid_from_epoch,
            b.valid_until_epoch,
            &clean_k,
            &clean,
            &norm_sc,
            vf_ep,
            vu_ep,
        ) {
            if b.version > mv {
                mv = b.version;
            }
            retired_undo.push(crate::undo::UndoRetired {
                key: b.key.clone(),
                version: b.version,
                preview: crate::undo::make_preview(&b.text),
            });
            b.alive = false;
            superseded += 1;
        } else if !intervals_are_disjoint(b.valid_from_epoch, b.valid_until_epoch, vf_ep, vu_ep)
            && b.scope_tags == norm_sc
            && !crate::supersede::has_disjoint_qualifiers(&b.text, &clean)
        {
            // Deduplicate against an existing near-duplicate rule (e.g. hook auto-save followed
            // seconds later by agent MCP `dotengram_remember` with a rephrased title/key).
            let old_dsig = crate::hygiene::build_dup_sig(&b.text);
            let dsim = crate::hygiene::dup_similarity(
                &old_dsig,
                &new_dsig,
                &b.key,
                &b.text,
                &clean_k,
                &clean,
                &b.scope_tags,
                &norm_sc,
            );
            let recent_hook_dup = b.source_file == "capture-hook"
                && b.created_epoch > 0
                && now_ep.saturating_sub(b.created_epoch) <= 120
                && {
                    let old_subj = crate::supersede::extract_subject_tokens(&b.text);
                    let shared = old_subj
                        .iter()
                        .filter(|t| new_subj.iter().any(|u| u == *t))
                        .count();
                    let min_l = old_subj.len().min(new_subj.len());
                    (shared >= 2 && min_l > 0 && shared * 3 >= min_l)
                        || (b.key.starts_with("cap_") && dsim >= 0.55)
                };
            if dsim >= 0.72 || recent_hook_dup {
                if b.version > mv {
                    mv = b.version;
                }
                if recent_hook_dup {
                    upgraded_drafts.push(b.key.clone());
                }
                retired_undo.push(crate::undo::UndoRetired {
                    key: b.key.clone(),
                    version: b.version,
                    preview: crate::undo::make_preview(&b.text),
                });
                b.alive = false;
                superseded += 1;
            }
        }
    }

    arr.push(JsonlBlock {
        key: clean_k.clone(),
        text: clean.clone(),
        scope_tags: norm_sc,
        valid_from_epoch: vf_ep,
        valid_until_epoch: vu_ep,
        created_epoch: now_epoch(),
        alive: true,
        version: mv + 1,
        source_file: "mcp".to_string(),
        ..Default::default()
    });

    if save_jsonl_blocks(jsonl_path, &arr).is_err() {
        emit_tool_error(id, "Write failed (read-only mount or I/O error)");
        return;
    }
    if let Some(cp) = cart_path {
        if !cp.as_os_str().is_empty() {
            let _ = compile_jsonl_preserving_model(jsonl_path, cp, model_opt);
        }
    }
    crate::undo::record_undo(
        jsonl_path,
        cart_path.filter(|p| !p.as_os_str().is_empty()),
        &clean_k,
        mv + 1,
        &clean,
        retired_undo,
    );

    let action = if mv > 0 || superseded > 0 { "updated" } else { "saved" };
    let msg = if !upgraded_drafts.is_empty() {
        format!(
            "Saved key={} v{} (upgraded capture draft: {})",
            clean_k,
            mv + 1,
            upgraded_drafts.join(", ")
        )
    } else if superseded > 0 {
        format!("Saved key={} v{} (superseded {})", clean_k, mv + 1, superseded)
    } else {
        format!("Saved key={} v{}", clean_k, mv + 1)
    };
    emit_result(id, &msg, Some(crate::activity::mutation(action, &clean_k)));
}

fn handle_polish_plan(
    id: &serde_json::Value,
    args: &serde_json::Map<String, serde_json::Value>,
    jsonl_path: &Path,
    cart_path: Option<&Path>,
    bm: Option<&BertModel>,
    model_opt: Option<&Path>,
) {
    let include_all = args
        .get("include_all")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let personal = args
        .get("personal")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let (target_j, target_c) = if personal {
        let Some(home) = crate::os::home_dir() else {
            emit_tool_error(id, "Could not determine home directory");
            return;
        };
        let base = home.join(".dotengram");
        let me_c = {
            let primary = base.join("me.dotengram");
            if primary.is_file() {
                primary
            } else {
                let legacy = base.join("me.engram");
                if legacy.is_file() {
                    legacy
                } else {
                    primary
                }
            }
        };
        (base.join("me.jsonl"), Some(me_c))
    } else {
        (jsonl_path.to_path_buf(), cart_path.map(Path::to_path_buf))
    };

    match crate::polish::build_polish_plan(
        &target_j,
        target_c.as_deref(),
        bm,
        model_opt,
        include_all,
    ) {
        Ok(plan) => {
            let text = serde_json::to_string_pretty(&plan).unwrap_or_default();
            emit_tool_ok(id, &text);
        }
        Err(e) => emit_tool_error(id, &format!("polish_plan: {e}")),
    }
}

fn handle_enrich(
    id: &serde_json::Value,
    args: &serde_json::Map<String, serde_json::Value>,
    cart_path: Option<&Path>,
    bm: Option<&BertModel>,
    model_opt: Option<&Path>,
) {
    let t_req = now_ms();
    let prompt = match extract_opt_str(args, "prompt", MAX_PROMPT_BYTES) {
        Ok(Some(p)) if !p.is_empty() => p,
        _ => {
            emit_tool_error(id, "Invalid or missing prompt/as_of/scope_tags");
            return;
        }
    };
    let as_of = match extract_opt_str(args, "as_of", 64) {
        Ok(v) => v.filter(|s| !s.is_empty()),
        Err(_) => {
            emit_tool_error(id, "Invalid or missing prompt/as_of/scope_tags");
            return;
        }
    };
    let sc = match extract_opt_str(args, "scope_tags", 256) {
        Ok(v) => v.filter(|s| !s.is_empty()),
        Err(_) => {
            emit_tool_error(id, "Invalid or missing prompt/as_of/scope_tags");
            return;
        }
    };

    let (sec_p, clean_p) = sanitize_text(prompt);
    if sec_p.blocked {
        emit_tool_error(id, &format!("Blocked by engram_sec: {}", sec_p.reason));
        return;
    }

    let Some(qf) = QueryFilter::init(as_of, sc, true) else {
        emit_tool_error(id, "Invalid as_of or cartridge unavailable");
        return;
    };
    let Some(cp) = cart_path.filter(|p| !p.as_os_str().is_empty()) else {
        emit_tool_error(id, "Invalid as_of or cartridge unavailable");
        return;
    };
    let Ok(cart) = Cartridge::load_file(cp) else {
        emit_tool_error(id, "Invalid as_of or cartridge unavailable");
        return;
    };

    let (hres, _) =
        match cart_search_long_prompt(&cart, bm, None, &clean_p, 0, 0, Some(&qf), 3, true) {
            Ok(v) => v,
            Err(_) => {
                emit_tool_error(id, "Search failed");
                return;
            }
        };
    let mut primary_hits: Vec<DualHit> = Vec::new();
    for (idx_i, &sid) in hres.ids[..hres.n.min(3)].iter().enumerate() {
        if sid >= 0 && (sid as usize) < cart.n_slots() {
            let tp = cart.slot_text(sid as usize);
            let (hsr, _) = sanitize_text(tp);
            if !tp.is_empty() && !hsr.blocked {
                primary_hits.push(DualHit {
                    sym: cart.slot_sym(sid as usize).to_string(),
                    text: tp.to_string(),
                    score: hres.scores[idx_i],
                    is_personal: false,
                });
            }
        }
    }

    // Dual-layer retrieval: always stack personal `~/.dotengram/me.dotengram` when present & distinct.
    let (_, personal_hits) = search_personal_layer(
        cp,
        bm,
        model_opt,
        &clean_p,
        Some(&qf),
        3,
        DEFAULT_ELBOW_RAT,
        true,
        false,
    );
    let (merged, tot_toks) = merge_dual_hits(primary_hits, personal_hits, 5, MAX_TOKENS_HARD);

    let keys: Vec<&str> = merged.iter().map(|h| h.sym.as_str()).collect();
    let snips: Vec<&str> = merged.iter().map(|h| h.text.as_str()).collect();
    let (conf_flags, _) = scan_conflict_badges_fast(&keys, &snips);
    if !snips.is_empty() {
        let bres = sanitize_bundle(&snips);
        if bres.blocked {
            emit_tool_error(
                id,
                &format!("Blocked by engram_sec bundle guard: {}", bres.reason),
            );
            return;
        }
    }
    let formatted: Vec<String> = snips
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            if conf_flags[i] {
                format!("[\u{26A0}\u{FE0F} conflict] {}", s)
            } else {
                s.to_string()
            }
        })
        .collect();
    let joined = formatted.join("\n");
    let event = (!snips.is_empty())
        .then(|| crate::activity::recalled(&keys, tot_toks, now_ms() - t_req));
    emit_result(id, &joined, event);
}

fn handle_forget(
    id: &serde_json::Value,
    args: &serde_json::Map<String, serde_json::Value>,
    jsonl_path: &Path,
    cart_path: Option<&Path>,
    model_opt: Option<&Path>,
) {
    if args.contains_key("key") {
        let fkey = match extract_opt_str(args, "key", 128) {
            Ok(Some(k)) if !k.is_empty() && is_safe_key_or_slot(k) => k,
            _ => {
                emit_tool_error(
                    id,
                    "Invalid slot_id (expected non-negative integer) or unsafe key",
                );
                return;
            }
        };
        let lock_path = PathBuf::from(format!("{}.lock", jsonl_path.display()));
        let _lock = FileLock::open(&lock_path, true, false).ok();
        let arr = load_jsonl_blocks(jsonl_path);
        let mut kept = Vec::with_capacity(arr.len());
        let mut scrubbed = 0usize;
        for mut b in arr {
            if b.key == fkey {
                unsafe {
                    crate::os::secure_zero(b.text.as_bytes_mut());
                    crate::os::secure_zero(b.key.as_bytes_mut());
                    crate::os::secure_zero(b.scope_tags.as_bytes_mut());
                }
                scrubbed += 1;
            } else {
                kept.push(b);
            }
        }
        if scrubbed == 0 {
            crate::undo::purge_key_from_undo(fkey, Some(jsonl_path), cart_path);
            emit_tool_error(id, "Forget failed: key not found");
            return;
        }
        if save_jsonl_blocks(jsonl_path, &kept).is_err() {
            emit_tool_error(id, "Forget failed (read-only or I/O error)");
            return;
        }
        if let Some(cp) = cart_path.filter(|p| !p.as_os_str().is_empty()) {
            let _ = compile_jsonl_preserving_model(jsonl_path, cp, model_opt);
        }
        crate::undo::purge_key_from_undo(fkey, Some(jsonl_path), cart_path);
        audit_auto_log(jsonl_path, "forget_key", fkey, "mcp_gdpr_shred=true");

        emit_result(id, &format!("Forgot key={} ({} version(s) shredded)", fkey, scrubbed),
            Some(crate::activity::mutation("forgotten", fkey)));
        return;
    }

    let sid_opt = args.get("slot_id").and_then(|v| {
        if v.is_i64() || v.is_u64() {
            v.as_i64().filter(|&n| n >= 0 && n <= u32::MAX as i64)
        } else {
            None
        }
    });
    let (Some(cp), Some(sid)) = (cart_path.filter(|p| !p.as_os_str().is_empty()), sid_opt) else {
        emit_tool_error(
            id,
            "Invalid slot_id (expected non-negative integer) or no cartridge configured",
        );
        return;
    };
    match forget_slot_inplace(cp, sid as u32) {
        Ok(res) => {
            if !res.forgot_key.is_empty() {
                if !jsonl_path.as_os_str().is_empty() {
                    let _ = crate::ops::shred_key_from_jsonl(jsonl_path, &res.forgot_key);
                }
                crate::undo::purge_key_from_undo(&res.forgot_key, Some(jsonl_path), Some(cp));
            }
            emit_result(id, &format!("Shredded slot {} (ok=1)", sid),
                Some(crate::activity::mutation("forgotten", &res.forgot_key)));
        }
        Err(_) => {
            emit_tool_error(id, "Forget failed (slot out of range or read-only)");
        }
    }
}

fn handle_save(
    id: &serde_json::Value,
    args: &serde_json::Map<String, serde_json::Value>,
    jsonl_path: &Path,
    cart_path: Option<&Path>,
) {
    let slot = match extract_opt_str(args, "slot", 128) {
        Ok(Some(s)) if !s.is_empty() && is_safe_key_or_slot(s) => s,
        Ok(None) => "latest",
        _ => {
            emit_tool_error(id, "Invalid or unsafe handoff slot name");
            return;
        }
    };
    let goal = args.get("goal").and_then(|v| v.as_str());
    let active = args.get("active").and_then(|v| v.as_str());
    let as_of = args.get("as_of").and_then(|v| v.as_str());
    let do_compact = args
        .get("compact")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let rdir = repo_dir_from_jsonl(jsonl_path);
    match save_slot_internal(slot, &rdir, jsonl_path, cart_path, goal, active, as_of, do_compact) {
        Ok(info) => emit_tool_ok(
            id,
            &format!(
                "Saved slot={} active={} tokens={} sha256={}",
                info.clean_slot, info.active_cnt, info.est_toks, info.sha_hex
            ),
        ),
        Err(_) => emit_tool_error(id, "dotengram_save failed (invalid slot or IO error)"),
    }
}

fn handle_resume(
    id: &serde_json::Value,
    args: &serde_json::Map<String, serde_json::Value>,
    jsonl_path: &Path,
) {
    let slot = match extract_opt_str(args, "slot", 128) {
        Ok(Some(s)) if !s.is_empty() && is_safe_key_or_slot(s) => s,
        Ok(None) => "latest",
        _ => {
            emit_tool_error(id, "Invalid or unsafe handoff slot name");
            return;
        }
    };
    let rdir = repo_dir_from_jsonl(jsonl_path);
    match resume_slot_internal(slot, &rdir) {
        Ok((_, _, md)) => emit_tool_ok(id, &md),
        Err(_) => emit_tool_error(id, "dotengram_resume failed: slot not found or invalid"),
    }
}
