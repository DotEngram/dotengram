use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use crate::audit::audit_auto_log;
use crate::cartridge::{
    compile_jsonl_preserving_model, forget_slot_inplace, load_jsonl_blocks, save_jsonl_blocks,
    Cartridge, JsonlBlock, MAX_BLOCK_BYTES,
};
use crate::egb::BertModel;
use crate::model_mgr::{
    find_default_model_path, format_preview_line, get_display_mode, ENGRAM_VERSION_STR,
};
use crate::norm::MAX_PROMPT_BYTES;
use crate::ops::{resume_slot_internal, save_slot_internal};
use crate::os::{now_epoch, now_ms, FileLock};
use crate::retrieval::cart_search_long_prompt;
use crate::security::{is_safe_key_or_slot, sanitize_bundle, sanitize_text};
use crate::supersede::keys_should_autosupersede;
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
    let s = jsonl_path.to_string_lossy();
    if let Some(pos) = s.find("/.engram/") {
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
    let out = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }]
        }
    });
    println!("{}", out);
    let _ = io::stdout().flush();
}

pub fn cmd_mcp_stdio(jsonl_path: &Path, cart_path: Option<&Path>, model_opt: Option<&Path>) -> i32 {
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
                            "serverInfo": { "name": "engram-rust", "version": ENGRAM_VERSION_STR },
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
                                    "name": "engram_remember",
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
                                    "name": "engram_enrich",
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
                                    "name": "engram_forget",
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
                                    "name": "engram_save",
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
                                    "name": "engram_resume",
                                    "description": "Load a named <=300-token fresh-thread handoff boot card",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {
                                            "slot": {"type": "string"}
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

                match tname {
                    "engram_remember" => handle_remember(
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
                    "engram_enrich" => {
                        handle_enrich(&id_val, args, cart_path, mcp_bm.as_ref())
                    }
                    "engram_forget" => handle_forget(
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
                    "engram_save" => handle_save(&id_val, args, jsonl_path, cart_path),
                    "engram_resume" => handle_resume(&id_val, args, jsonl_path),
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
    let t_req = now_ms();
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

    let mut mv = 0i32;
    for b in &mut arr {
        if b.alive && keys_should_autosupersede(&b.key, &clean_k) {
            if b.version > mv {
                mv = b.version;
            }
            if intervals_are_disjoint(b.valid_from_epoch, b.valid_until_epoch, vf_ep, vu_ep) {
                continue;
            }
            b.alive = false;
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

    let w_ms = now_ms() - t_req;
    let dmode = get_display_mode();
    let mut resp = format!("Saved key={} v{} (0% stale)", clean_k, mv + 1);
    if dmode > 0 {
        let bdg = if mv > 0 {
            format!(
                "\u{25CF} DotEngram \u{00B7} updated 1 memory ({} v{} \u{2192} v{}) ({:.2} ms)",
                clean_k,
                mv,
                mv + 1,
                w_ms
            )
        } else {
            format!(
                "\u{25CF} DotEngram \u{00B7} saved 1 memory ({}) ({:.2} ms)",
                clean_k, w_ms
            )
        };
        if dmode == 1 {
            resp.push_str(&format!(
                "\n[Visibility: End your final reply with a blank line followed by this exact muted status line: `*{}*`]",
                bdg
            ));
        } else {
            let prev = format_preview_line(&clean, 80);
            resp.push_str(&format!(
                "\n[Visibility: End your final reply with a blank line followed by this exact muted status block:\n*{}*\n*  \u{00B7} `{}`: {}*]",
                bdg, clean_k, prev
            ));
        }
    }
    emit_tool_ok(id, &resp);
}

fn handle_enrich(
    id: &serde_json::Value,
    args: &serde_json::Map<String, serde_json::Value>,
    cart_path: Option<&Path>,
    bm: Option<&BertModel>,
) {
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
    let mut snips = Vec::new();
    for &sid in &hres.ids[..hres.n.min(3)] {
        if sid >= 0 && (sid as usize) < cart.n_slots() {
            let tp = cart.slot_text(sid as usize);
            if !tp.is_empty() {
                snips.push(tp);
            }
        }
    }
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
    let joined = snips.join("\n");
    emit_tool_ok(id, &joined);
}

fn handle_forget(
    id: &serde_json::Value,
    args: &serde_json::Map<String, serde_json::Value>,
    jsonl_path: &Path,
    cart_path: Option<&Path>,
    model_opt: Option<&Path>,
) {
    let t_req = now_ms();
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
        for b in arr {
            if b.key == fkey {
                scrubbed += 1;
            } else {
                kept.push(b);
            }
        }
        if scrubbed == 0 {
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
        audit_auto_log(jsonl_path, "forget_key", fkey, "mcp_gdpr_shred=true");

        let w_ms = now_ms() - t_req;
        let dmode = get_display_mode();
        let mut resp = format!("Forgot key={} ({} version(s) shredded)", fkey, scrubbed);
        if dmode > 0 {
            let bdg = format!(
                "\u{25CF} DotEngram \u{00B7} forgot 1 memory ({}) ({:.2} ms)",
                fkey, w_ms
            );
            if dmode == 1 {
                resp.push_str(&format!(
                    "\n[Visibility: End your final reply with a blank line followed by this exact muted status line: `*{}*`]",
                    bdg
                ));
            } else {
                resp.push_str(&format!(
                    "\n[Visibility: End your final reply with a blank line followed by this exact muted status block:\n*{}*\n*  \u{00B7} shredded key `{}` ({} version(s))*]",
                    bdg, fkey, scrubbed
                ));
            }
        }
        emit_tool_ok(id, &resp);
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
            let w_ms = now_ms() - t_req;
            let dmode = get_display_mode();
            let mut resp = format!("Shredded slot {} (ok=1)", sid);
            if dmode > 0 {
                let bdg = if !res.forgot_key.is_empty() {
                    format!(
                        "\u{25CF} DotEngram \u{00B7} forgot 1 memory ({}) ({:.2} ms)",
                        res.forgot_key, w_ms
                    )
                } else {
                    format!(
                        "\u{25CF} DotEngram \u{00B7} forgot 1 memory (slot {}) ({:.2} ms)",
                        sid, w_ms
                    )
                };
                if dmode == 1 {
                    resp.push_str(&format!(
                        "\n[Visibility: End your final reply with a blank line followed by this exact muted status line: `*{}*`]",
                        bdg
                    ));
                } else {
                    let det = if !res.forgot_key.is_empty() {
                        format!("shredded slot {} (`{}`)", sid, res.forgot_key)
                    } else {
                        format!("shredded slot {}", sid)
                    };
                    resp.push_str(&format!(
                        "\n[Visibility: End your final reply with a blank line followed by this exact muted status block:\n*{}*\n*  \u{00B7} {}*]",
                        bdg, det
                    ));
                }
            }
            emit_tool_ok(id, &resp);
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
        Err(_) => emit_tool_error(id, "engram_save failed (invalid slot or IO error)"),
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
        Err(_) => emit_tool_error(id, "engram_resume failed: slot not found or invalid"),
    }
}
