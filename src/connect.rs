//! Pure-Rust interactive setup, AI tool wiring (`dotengram connect`), and clean removal
//! (`dotengram disconnect`). Zero Python or shell-embedded JS dependencies.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::handoff::write_handoff_pref;
use crate::hook::write_auto_save_pref;
use crate::os::{home_dir, write_atomic_durable};

pub const OPENCODE_PLUGIN_JS: &str =
    include_str!("../integrations/harnesses/opencode/dotengram.js");
pub const OPENCODE_V1_PLUGIN_JS: &str =
    include_str!("../integrations/harnesses/opencode/dotengram-v1.js");
pub const OPENCODE_PACKAGE_JSON: &str =
    include_str!("../integrations/harnesses/opencode/package.json");

#[derive(Debug, Clone, Default)]
struct DetectedTools {
    claude: bool,
    codex: bool,
    gemini: bool,
    opencode: bool,
    cursor: bool,
}

impl DetectedTools {
    fn detect(home: &Path) -> Self {
        let claude = home.join(".claude").is_dir()
            || home.join(".claude.json").is_file()
            || which_in_path("claude");
        let codex = home.join(".codex").is_dir() || which_in_path("codex");
        let gemini = home.join(".gemini").is_dir()
            || home.join(".t3").is_dir()
            || which_in_path("gemini");
        let opencode = home.join(".config/opencode").is_dir()
            || home.join(".opencode/bin/opencode").is_file()
            || which_in_path("opencode");
        let cursor = home.join(".cursor").is_dir();
        Self {
            claude,
            codex,
            gemini,
            opencode,
            cursor,
        }
    }

    fn count(&self) -> usize {
        [
            self.claude,
            self.codex,
            self.gemini,
            self.opencode,
            self.cursor,
        ]
        .into_iter()
        .filter(|&x| x)
        .count()
    }

    fn hook_count(&self) -> usize {
        [self.claude, self.codex, self.gemini, self.opencode]
            .into_iter()
            .filter(|&x| x)
            .count()
    }

    fn list_csv(&self) -> String {
        let mut names = Vec::new();
        if self.claude {
            names.push("Claude Code");
        }
        if self.codex {
            names.push("Codex");
        }
        if self.gemini {
            names.push("Gemini CLI");
        }
        if self.opencode {
            names.push("OpenCode");
        }
        if self.cursor {
            names.push("Cursor");
        }
        names.join(", ")
    }

    fn clear(&mut self) {
        self.claude = false;
        self.codex = false;
        self.gemini = false;
        self.opencode = false;
        self.cursor = false;
    }
}

fn which_in_path(cmd: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(cmd);
        if cand.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if fs::metadata(&cand)
                    .map(|m| m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
                {
                    return true;
                }
            }
            #[cfg(not(unix))]
            {
                return true;
            }
        }
    }
    false
}

fn pretty_path(p: &Path, home: &Path) -> String {
    if p == home {
        return "~".to_string();
    }
    if let Ok(rel) = p.strip_prefix(home) {
        return format!("~/{}", rel.display());
    }
    p.display().to_string()
}

fn is_interactive() -> bool {
    if std::env::var("DOTENGRAM_NONINTERACTIVE").as_deref() == Ok("1")
        || std::env::var("CI").is_ok_and(|v| !v.is_empty())
        || std::env::var("DEBIAN_FRONTEND").as_deref() == Ok("noninteractive")
    {
        return false;
    }
    if std::env::var("DOTENGRAM_FORCE_TTY").as_deref() == Ok("1") {
        return true;
    }
    if io::stdout().is_terminal() {
        if io::stdin().is_terminal() {
            return true;
        }
        #[cfg(unix)]
        if File::open("/dev/tty").is_ok() {
            return true;
        }
    }
    false
}

/// Reads one line from stdin (when TTY or `DOTENGRAM_FORCE_TTY=1`) or `/dev/tty`.
/// Returns `None` on EOF / Ctrl-D or read failure — callers MUST treat `None` as Cancel!
struct PromptReader {
    use_stdin: bool,
    tty_reader: Option<BufReader<File>>,
}

impl PromptReader {
    fn open() -> Self {
        let force_tty = std::env::var("DOTENGRAM_FORCE_TTY").as_deref() == Ok("1");
        let use_stdin = force_tty || io::stdin().is_terminal();
        #[cfg(unix)]
        let tty_reader = if !use_stdin {
            File::open("/dev/tty").ok().map(BufReader::new)
        } else {
            None
        };
        #[cfg(not(unix))]
        let tty_reader = None;
        Self {
            use_stdin,
            tty_reader,
        }
    }

    fn read_line(&mut self) -> Option<String> {
        let mut buf = String::new();
        let n = if self.use_stdin {
            let stdin = io::stdin();
            let mut lock = stdin.lock();
            lock.read_line(&mut buf).ok()?
        } else {
            let rdr = self.tty_reader.as_mut()?;
            rdr.read_line(&mut buf).ok()?
        };
        if n == 0 {
            return None; // EOF / Ctrl-D
        }
        while buf.ends_with('\n') || buf.ends_with('\r') {
            buf.pop();
        }
        Some(buf)
    }
}

/// Returns `Some(true)` for yes, `Some(false)` for no, `None` for EOF / Ctrl-D (cancel!).
fn ask_yes_no(reader: &mut PromptReader, label: &str, default_val: bool) -> Option<bool> {
    loop {
        if default_val {
            print!("{label} [Y/n]: ");
        } else {
            print!("{label} [y/N]: ");
        }
        let _ = io::stdout().flush();
        let ans = reader.read_line()?;
        match ans.trim().to_ascii_lowercase().as_str() {
            "" => return Some(default_val),
            "y" | "yes" => return Some(true),
            "n" | "no" => return Some(false),
            _ => println!("  Please answer y or n."),
        }
    }
}

fn model_label(model_choice: &str) -> &str {
    match model_choice {
        "engram-1" => "English, 20 MB",
        "engram-1-multilingual" => "Multilingual (14 languages), 68 MB",
        "none" => "None (lexical only)",
        other => other,
    }
}

fn backup_once(path: &Path) -> io::Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
        return Ok(());
    };
    let bak = path.with_file_name(format!("{fname}.dotengram.bak"));
    if !bak.exists() {
        fs::copy(path, bak)?;
    }
    Ok(())
}

fn save_text_with_backup(path: &Path, text: &str, existed: bool) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if existed {
        backup_once(path)?;
    }
    write_atomic_durable(path, text.as_bytes())
}

fn load_json_safe(path: &Path) -> Result<(Value, bool), String> {
    if !path.exists() {
        return Ok((Value::Object(Map::new()), false));
    }
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    if raw.trim().is_empty() {
        return Ok((Value::Object(Map::new()), true));
    }
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("invalid JSON: {e}"))?;
    if !v.is_object() {
        return Err("expected JSON object".to_string());
    }
    Ok((v, true))
}

fn is_dotengram_entry(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if let Some(cmd) = obj.get("command").and_then(|c| c.as_str()) {
        if cmd.contains("dotengram-hook.py")
            || cmd.ends_with("dotengram hook")
            || cmd.contains(" dotengram hook")
            || cmd.contains("/dotengram hook")
            || cmd.contains("dotengram capture-hook")
        {
            return true;
        }
    }
    if let Some(inner) = obj.get("hooks").and_then(|h| h.as_array()) {
        if inner.iter().any(is_dotengram_entry) {
            return true;
        }
    }
    false
}

fn entry_has_exact_cmd(v: &Value, target_cmd: &str) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if let Some(inner) = obj.get("hooks").and_then(|h| h.as_array()) {
        return inner
            .iter()
            .any(|h| h.get("command").and_then(|c| c.as_str()) == Some(target_cmd));
    }
    obj.get("command").and_then(|c| c.as_str()) == Some(target_cmd)
}

fn merge_nested_hooks(
    path: &Path,
    connect: bool,
    include_matcher: bool,
    events: &[&str],
    cmd: &str,
) -> String {
    let (mut data, existed) = match load_json_safe(path) {
        Ok(x) => x,
        Err(e) => return format!("skipped ({}: {})", path.display(), e),
    };
    let Some(root) = data.as_object_mut() else {
        return format!("skipped ({}: expected JSON object)", path.display());
    };

    if connect {
        let hooks_v = root
            .entry("hooks")
            .or_insert_with(|| Value::Object(Map::new()));
        let Some(hooks) = hooks_v.as_object_mut() else {
            return format!("skipped ({}: unexpected hooks structure)", path.display());
        };
        let mut changed = false;
        for &event in events {
            let ev_v = hooks
                .entry(event)
                .or_insert_with(|| Value::Array(Vec::new()));
            let Some(ev_list) = ev_v.as_array_mut() else {
                return format!(
                    "skipped ({}: unexpected {} hook structure)",
                    path.display(),
                    event
                );
            };
            let timeout_val = if event == "BeforeAgent" { 5000 } else { 5 };
            let desired = if include_matcher {
                json!({
                    "matcher": "",
                    "hooks": [{"type": "command", "command": cmd, "timeout": timeout_val}]
                })
            } else {
                json!({
                    "hooks": [{"type": "command", "command": cmd, "timeout": timeout_val}]
                })
            };

            let existing_idx: Vec<usize> = ev_list
                .iter()
                .enumerate()
                .filter_map(|(i, item)| is_dotengram_entry(item).then_some(i))
                .collect();
            if !existing_idx.is_empty() {
                if existing_idx.len() == 1 && entry_has_exact_cmd(&ev_list[existing_idx[0]], cmd) {
                    continue;
                }
                ev_list.retain(|item| !is_dotengram_entry(item));
                ev_list.push(desired);
                changed = true;
            } else {
                ev_list.push(desired);
                changed = true;
            }
        }
        if !changed {
            return format!("already connected ({})", path.display());
        }
        let Ok(pretty) = serde_json::to_string_pretty(&data) else {
            return format!("skipped ({}: JSON serialize failed)", path.display());
        };
        match save_text_with_backup(path, &(pretty + "\n"), existed) {
            Ok(()) => format!("connected ({})", path.display()),
            Err(e) => format!("skipped ({}: {})", path.display(), e),
        }
    } else {
        if !existed {
            return String::new();
        }
        let Some(hooks) = root.get_mut("hooks").and_then(|h| h.as_object_mut()) else {
            return String::new();
        };
        let mut changed = false;
        let keys: Vec<String> = hooks.keys().cloned().collect();
        for ev in keys {
            let remove_ev = if let Some(ev_list) = hooks.get_mut(&ev).and_then(|v| v.as_array_mut())
            {
                let before = ev_list.len();
                ev_list.retain(|item| !is_dotengram_entry(item));
                if ev_list.len() != before {
                    changed = true;
                }
                ev_list.is_empty()
            } else {
                false
            };
            if remove_ev {
                hooks.remove(&ev);
            }
        }
        if !changed {
            return String::new();
        }
        if hooks.is_empty() {
            root.remove("hooks");
        }
        let Ok(pretty) = serde_json::to_string_pretty(&data) else {
            return String::new();
        };
        match save_text_with_backup(path, &(pretty + "\n"), existed) {
            Ok(()) => format!("disconnected ({})", path.display()),
            Err(e) => format!("skipped ({}: {})", path.display(), e),
        }
    }
}

fn merge_gemini_pre_invocation(path: &Path, connect: bool, hook_cmd: &str) -> String {
    let (mut data, existed) = match load_json_safe(path) {
        Ok(x) => x,
        Err(e) => return format!("skipped ({}: {})", path.display(), e),
    };
    let Some(root) = data.as_object_mut() else {
        return format!("skipped ({}: expected JSON object)", path.display());
    };

    let has_any = |obj: &Map<String, Value>| -> bool {
        if let Some(pre) = obj
            .get("dotengram-memory")
            .and_then(|d| d.get("PreInvocation"))
            .and_then(|v| v.as_array())
        {
            if pre.iter().any(is_dotengram_entry) {
                return true;
            }
        }
        for v in obj.values() {
            if let Some(arr) = v.as_array() {
                if arr.iter().any(is_dotengram_entry) {
                    return true;
                }
            }
            if let Some(pre) = v.get("PreInvocation").and_then(|p| p.as_array()) {
                if pre.iter().any(is_dotengram_entry) {
                    return true;
                }
            }
        }
        false
    };

    if connect {
        if has_any(root) {
            return format!("already connected ({})", path.display());
        }
        root.insert(
            "dotengram-memory".to_string(),
            json!({
                "PreInvocation": [{"type": "command", "command": hook_cmd, "timeout": 5}]
            }),
        );
        let Ok(pretty) = serde_json::to_string_pretty(&data) else {
            return format!("skipped ({}: JSON serialize failed)", path.display());
        };
        match save_text_with_backup(path, &(pretty + "\n"), existed) {
            Ok(()) => format!("connected ({})", path.display()),
            Err(e) => format!("skipped ({}: {})", path.display(), e),
        }
    } else {
        if !existed {
            return String::new();
        }
        let mut changed = root.remove("dotengram-memory").is_some();
        let remove_pre = if let Some(arr) = root
            .get_mut("PreInvocation")
            .and_then(|v| v.as_array_mut())
        {
            let before = arr.len();
            arr.retain(|item| !is_dotengram_entry(item));
            if arr.len() != before {
                changed = true;
            }
            arr.is_empty()
        } else {
            false
        };
        if remove_pre {
            root.remove("PreInvocation");
        }
        if !changed {
            return String::new();
        }
        let Ok(pretty) = serde_json::to_string_pretty(&data) else {
            return String::new();
        };
        match save_text_with_backup(path, &(pretty + "\n"), existed) {
            Ok(()) => format!("disconnected ({})", path.display()),
            Err(e) => format!("skipped ({}: {})", path.display(), e),
        }
    }
}

fn merge_json_mcp(path: &Path, connect: bool, mcp_bin: &str) -> String {
    let (mut data, existed) = match load_json_safe(path) {
        Ok(x) => x,
        Err(e) => return format!("skipped ({}: {})", path.display(), e),
    };
    let Some(root) = data.as_object_mut() else {
        return format!("skipped ({}: expected JSON object)", path.display());
    };

    if connect {
        let srv_v = root
            .entry("mcpServers")
            .or_insert_with(|| Value::Object(Map::new()));
        let Some(servers) = srv_v.as_object_mut() else {
            return format!(
                "skipped ({}: unexpected mcpServers structure)",
                path.display()
            );
        };
        if servers.contains_key("dotengram") {
            return format!("already connected ({})", path.display());
        }
        servers.insert(
            "dotengram".to_string(),
            json!({"command": mcp_bin, "args": ["mcp"]}),
        );
        let Ok(pretty) = serde_json::to_string_pretty(&data) else {
            return format!("skipped ({}: JSON serialize failed)", path.display());
        };
        match save_text_with_backup(path, &(pretty + "\n"), existed) {
            Ok(()) => format!("connected ({})", path.display()),
            Err(e) => format!("skipped ({}: {})", path.display(), e),
        }
    } else {
        if !existed {
            return String::new();
        }
        let Some(servers) = root.get_mut("mcpServers").and_then(|s| s.as_object_mut()) else {
            return String::new();
        };
        if servers.remove("dotengram").is_none() {
            return String::new();
        }
        if servers.is_empty() {
            root.remove("mcpServers");
        }
        let Ok(pretty) = serde_json::to_string_pretty(&data) else {
            return String::new();
        };
        match save_text_with_backup(path, &(pretty + "\n"), existed) {
            Ok(()) => format!("disconnected ({})", path.display()),
            Err(e) => format!("skipped ({}: {})", path.display(), e),
        }
    }
}

fn is_codex_engram_mcp_header(line: &str) -> bool {
    let trimmed = line.split('#').next().unwrap_or("").trim();
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return false;
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    matches!(
        inner,
        "mcp_servers.dotengram" | "mcp_servers.\"dotengram\"" | "mcp_servers.'dotengram'"
    )
}

fn is_any_toml_header(line: &str) -> bool {
    line.trim_start().starts_with('[')
}

fn toml_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn merge_codex_mcp_toml(path: &Path, connect: bool, mcp_bin: &str) -> String {
    let existed = path.is_file();
    let raw = if existed {
        match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => return format!("skipped ({}: {})", path.display(), e),
        }
    } else {
        String::new()
    };

    if connect {
        if raw.lines().any(is_codex_engram_mcp_header) {
            return format!("already connected ({})", path.display());
        }
        let block = format!(
            "[mcp_servers.dotengram]\ncommand = \"{}\"\nargs = [\"mcp\"]\n",
            toml_escape(mcp_bin)
        );
        let new_text = if raw.trim().is_empty() {
            block
        } else if raw.ends_with("\n\n") {
            format!("{raw}{block}")
        } else if raw.ends_with('\n') {
            format!("{raw}\n{block}")
        } else {
            format!("{raw}\n\n{block}")
        };
        match save_text_with_backup(path, &new_text, existed) {
            Ok(()) => format!("connected ({})", path.display()),
            Err(e) => format!("skipped ({}: {})", path.display(), e),
        }
    } else {
        if !existed {
            return String::new();
        }
        let lines: Vec<&str> = raw.split_inclusive('\n').collect();
        let mut out_lines: Vec<&str> = Vec::with_capacity(lines.len());
        let mut i = 0usize;
        let mut removed = false;
        while i < lines.len() {
            if is_codex_engram_mcp_header(lines[i]) {
                let mut j = i + 1;
                while j < lines.len() && !is_any_toml_header(lines[j]) {
                    j += 1;
                }
                let sec: String = lines[i..j].concat();
                if sec.contains("dotengram") {
                    removed = true;
                    if out_lines.last().is_some_and(|l| l.trim().is_empty())
                        && (j >= lines.len() || lines[j].trim().is_empty())
                    {
                        out_lines.pop();
                    }
                    i = j;
                    continue;
                }
            }
            out_lines.push(lines[i]);
            i += 1;
        }
        if !removed {
            return String::new();
        }
        let mut new_text: String = out_lines.concat();
        if !new_text.is_empty() && !new_text.ends_with('\n') {
            new_text.push('\n');
        }
        match save_text_with_backup(path, &new_text, existed) {
            Ok(()) => format!("disconnected ({})", path.display()),
            Err(e) => format!("skipped ({}: {})", path.display(), e),
        }
    }
}

fn parse_major_version(raw: &str) -> Option<u32> {
    let digits: String = raw
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

fn detect_opencode_major(home: &Path) -> Option<u32> {
    if let Ok(ov) = std::env::var("DOTENGRAM_OPENCODE_VERSION") {
        if !ov.trim().is_empty() {
            return parse_major_version(&ov);
        }
    }
    let home_bin = home.join(".opencode/bin/opencode");
    let candidates: [&std::ffi::OsStr; 2] = [home_bin.as_os_str(), std::ffi::OsStr::new("opencode")];
    for cand in candidates {
        if cand == home_bin.as_os_str() && !home_bin.is_file() {
            continue;
        }
        if let Ok(out) = std::process::Command::new(cand).arg("--version").output() {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout);
                if let Some(m) = parse_major_version(&s) {
                    return Some(m);
                }
            }
        }
    }
    None
}

fn write_opencode_plugin(home: &Path) -> io::Result<PathBuf> {
    let plugins_dir = home.join(".config/opencode/plugins");
    let oc_dir = plugins_dir.join("dotengram");
    let oc_file = oc_dir.join("dotengram.js");
    let v1_file = plugins_dir.join("dotengram.js");
    fs::create_dir_all(&plugins_dir)?;

    if detect_opencode_major(home).is_some_and(|m| m < 2) {
        if oc_dir.is_dir() {
            let _ = fs::remove_dir_all(&oc_dir);
        }
        if v1_file.is_file() {
            backup_once(&v1_file)?;
        }
        write_atomic_durable(&v1_file, OPENCODE_V1_PLUGIN_JS.as_bytes())?;
        return Ok(v1_file);
    }

    fs::create_dir_all(&oc_dir)?;
    if v1_file.is_file() {
        backup_once(&v1_file)?;
        let _ = fs::remove_file(&v1_file);
    }
    if oc_file.is_file() {
        backup_once(&oc_file)?;
    }
    write_atomic_durable(&oc_dir.join("package.json"), OPENCODE_PACKAGE_JSON.as_bytes())?;
    write_atomic_durable(&oc_file, OPENCODE_PLUGIN_JS.as_bytes())?;
    Ok(oc_dir)
}

fn wire_selected_tools(
    home: &Path,
    engram_bin: &str,
    sel: &DetectedTools,
    with_handoff: bool,
) -> (Vec<(&'static str, String)>, bool) {
    let eff_mcp_bin = if Path::new(engram_bin).exists() {
        engram_bin
    } else {
        "dotengram"
    };
    let hook_cmd = format!("{engram_bin} hook");
    let agent_events: &[&str] = if with_handoff {
        &["SessionStart", "UserPromptSubmit", "Stop"]
    } else {
        &["UserPromptSubmit"]
    };

    let mut results = Vec::new();
    let mut codex_fresh = false;

    if sel.claude {
        let r = merge_nested_hooks(
            &home.join(".claude/settings.json"),
            true,
            true,
            agent_events,
            &format!("{engram_bin} hook --agent claude-code"),
        );
        results.push(("Claude Code hooks", r));
        let r_mcp = merge_json_mcp(&home.join(".claude.json"), true, eff_mcp_bin);
        results.push(("Claude Code MCP", r_mcp));
    }

    if sel.gemini {
        if home.join(".gemini").is_dir() || which_in_path("gemini") {
            let r = merge_nested_hooks(
                &home.join(".gemini/settings.json"),
                true,
                false,
                &["BeforeAgent"],
                &format!("{engram_bin} hook --agent gemini"),
            );
            results.push(("Gemini CLI", r));
        }
        let r2 = merge_gemini_pre_invocation(&home.join(".gemini/config/hooks.json"), true, &hook_cmd);
        results.push(("Gemini / T3 Code", r2));
    }

    if sel.codex {
        let r = merge_nested_hooks(
            &home.join(".codex/hooks.json"),
            true,
            false,
            agent_events,
            &format!("{engram_bin} hook --agent codex"),
        );
        if r.starts_with("connected") {
            codex_fresh = true;
        }
        results.push(("Codex CLI hooks", r));
        let r_mcp = merge_codex_mcp_toml(&home.join(".codex/config.toml"), true, eff_mcp_bin);
        results.push(("Codex CLI MCP", r_mcp));
    }

    if sel.cursor {
        let r = merge_json_mcp(&home.join(".cursor/mcp.json"), true, eff_mcp_bin);
        results.push(("Cursor MCP", r));
    }

    if sel.opencode {
        match write_opencode_plugin(home) {
            Ok(path) => {
                let suffix = if path.is_dir() { "/" } else { "" };
                results.push(("OpenCode", format!("connected ({}{})", path.display(), suffix)));
            }
            Err(e) => results.push(("OpenCode", format!("skipped ({e})"))),
        }
    }

    (results, codex_fresh)
}

pub fn cmd_disconnect() -> i32 {
    let Some(home) = home_dir() else {
        eprintln!("disconnect: could not determine home directory");
        return 1;
    };
    println!("Removing DotEngram hooks, MCP entries, and plugins (your other tool settings stay intact)...");
    let mut results: Vec<(&str, String)> = Vec::new();

    if home.join(".claude").is_dir() || home.join(".claude.json").is_file() {
        let r = merge_nested_hooks(&home.join(".claude/settings.json"), false, true, &[], "");
        if !r.is_empty() {
            results.push(("Claude Code hooks", r));
        }
        let r_mcp = merge_json_mcp(&home.join(".claude.json"), false, "");
        if !r_mcp.is_empty() {
            results.push(("Claude Code MCP", r_mcp));
        }
    }

    if home.join(".gemini").is_dir() || home.join(".t3").is_dir() {
        let r = merge_nested_hooks(&home.join(".gemini/settings.json"), false, false, &[], "");
        if !r.is_empty() {
            results.push(("Gemini CLI", r));
        }
        let r2 = merge_gemini_pre_invocation(&home.join(".gemini/config/hooks.json"), false, "");
        if !r2.is_empty() {
            results.push(("Gemini / T3 Code", r2));
        }
    }

    if home.join(".codex").is_dir() {
        let r = merge_nested_hooks(&home.join(".codex/hooks.json"), false, false, &[], "");
        if !r.is_empty() {
            results.push(("Codex CLI hooks", r));
        }
        let r_mcp = merge_codex_mcp_toml(&home.join(".codex/config.toml"), false, "");
        if !r_mcp.is_empty() {
            results.push(("Codex CLI MCP", r_mcp));
        }
    }

    if home.join(".cursor").is_dir() {
        let r = merge_json_mcp(&home.join(".cursor/mcp.json"), false, "");
        if !r.is_empty() {
            results.push(("Cursor MCP", r));
        }
    }

    let oc_legacy = home.join(".config/opencode/plugins/dotengram.js");
    if oc_legacy.is_file() {
        let _ = fs::remove_file(&oc_legacy);
        results.push(("OpenCode", format!("removed ({})", oc_legacy.display())));
    }
    let oc_pkg = home.join(".config/opencode/plugins/dotengram");
    if oc_pkg.join("dotengram.js").is_file()
        && !fs::symlink_metadata(&oc_pkg)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    {
        let _ = fs::remove_file(oc_pkg.join("dotengram.js"));
        let _ = fs::remove_file(oc_pkg.join("package.json"));
        let _ = fs::remove_dir(&oc_pkg);
        results.push(("OpenCode", format!("removed ({})", oc_pkg.display())));
    }

    let hook_py = home.join(".dotengram/hooks/dotengram-hook.py");
    if hook_py.is_file() {
        let _ = fs::remove_file(&hook_py);
        results.push(("Hook script", format!("removed ({})", hook_py.display())));
    }

    let handoff_flag = home.join(".dotengram/handoff_enabled");
    if handoff_flag.is_file() {
        let _ = fs::remove_file(&handoff_flag);
        results.push((
            "Auto-handoff",
            format!("disabled ({})", handoff_flag.display()),
        ));
    }

    if results.is_empty() {
        println!("  No DotEngram hooks were installed.");
    } else {
        for (label, status) in results {
            println!("  \u{2713} {:18} {}", label, status);
        }
    }
    println!("Done. Existing backups (*.dotengram.bak) were left untouched if present.");
    0
}

#[allow(clippy::too_many_arguments)]
fn print_plan_screen(
    home: &Path,
    bin_display: &Path,
    plan_modified: bool,
    skip_model: bool,
    model_choice: &str,
    connect_mode: &str,
    det: &DetectedTools,
    sel: &DetectedTools,
    auto_save: bool,
    with_handoff: bool,
) {
    println!();
    println!("DotEngram setup");
    println!();
    if plan_modified {
        println!("Custom:");
    } else {
        println!("Default:");
    }
    if !skip_model {
        println!("  Binary    {}", pretty_path(bin_display, home));
        println!("  Model     {}", model_label(model_choice));
    }
    if connect_mode == "no" || sel.count() == 0 {
        if det.count() == 0 {
            println!("  Connect   None detected (binary & model only)");
        } else {
            println!("  Connect   Off (no AI tool configs will be edited)");
        }
    } else {
        if sel.count() == det.count() {
            println!("  Connect   {} (detected)", sel.list_csv());
        } else {
            println!("  Connect   {}", sel.list_csv());
        }
        println!("            Edits their hook & MCP configs, with backups");
    }
    if auto_save {
        println!("  Auto-save On where supported (clear instructions only)");
    } else {
        println!("  Auto-save Off (prompts nudge instead of silent writes)");
    }
    if with_handoff {
        println!("  Handoff   On (Stop/SessionStart hooks + local session log resume)");
    } else {
        println!("  Handoff   Off");
    }
    println!();
}

#[allow(clippy::too_many_arguments)]
fn run_custom_wizard(
    reader: &mut PromptReader,
    skip_model: bool,
    model_choice: &mut String,
    det: &DetectedTools,
    sel: &mut DetectedTools,
    connect_mode: &mut String,
    auto_save: &mut bool,
    auto_save_explicit: &mut bool,
    with_handoff: &mut bool,
    handoff_explicit: &mut bool,
) -> bool {
    println!();
    println!("Custom setup (press Enter to keep the current setting; Ctrl-D cancels):");
    println!();

    if !skip_model {
        println!("1. Language model:");
        println!("   1) English \u{2014} engram-1 (20 MB)");
        println!("   2) Multilingual \u{2014} 14 languages (68 MB)");
        println!("   3) None \u{2014} lexical only (0 MB)");
        loop {
            print!("   Choose [1/2/3] (current: {}): ", model_label(model_choice));
            let _ = io::stdout().flush();
            let Some(ans) = reader.read_line() else {
                return false;
            };
            match ans.trim() {
                "" => break,
                "1" => {
                    *model_choice = "engram-1".to_string();
                    break;
                }
                "2" => {
                    *model_choice = "engram-1-multilingual".to_string();
                    break;
                }
                "3" => {
                    *model_choice = "none".to_string();
                    break;
                }
                _ => println!("   Please choose 1, 2, or 3."),
            }
        }
        println!();
    }

    if det.count() > 0 {
        println!("2. AI coding tools to connect (backups saved as *.dotengram.bak):");
        if det.claude {
            let Some(v) = ask_yes_no(reader, "   Connect Claude Code (hooks + MCP)?", sel.claude)
            else {
                return false;
            };
            sel.claude = v;
        }
        if det.codex {
            let Some(v) = ask_yes_no(reader, "   Connect Codex (hooks + MCP)?", sel.codex) else {
                return false;
            };
            sel.codex = v;
        }
        if det.gemini {
            let Some(v) =
                ask_yes_no(reader, "   Connect Gemini CLI / T3 Code (hooks)?", sel.gemini)
            else {
                return false;
            };
            sel.gemini = v;
        }
        if det.opencode {
            let Some(v) =
                ask_yes_no(reader, "   Connect OpenCode (memory plugin)?", sel.opencode)
            else {
                return false;
            };
            sel.opencode = v;
        }
        if det.cursor {
            let Some(v) = ask_yes_no(reader, "   Connect Cursor (MCP)?", sel.cursor) else {
                return false;
            };
            sel.cursor = v;
        }
        *connect_mode = if sel.count() > 0 {
            "yes".to_string()
        } else {
            "no".to_string()
        };
        println!();
    } else {
        println!("2. AI coding tools: none detected on this machine (skipping).");
        *connect_mode = "no".to_string();
        println!();
    }

    let Some(as_v) = ask_yes_no(
        reader,
        "3. Auto-save clear instructions from prompts? (Off = nudge only)",
        *auto_save,
    ) else {
        return false;
    };
    *auto_save = as_v;
    *auto_save_explicit = true;
    println!();

    if sel.hook_count() > 0 {
        let Some(ho_v) = ask_yes_no(
            reader,
            "4. Enable automatic cross-agent handoff? (Stop/SessionStart hooks + local session logs)",
            *with_handoff,
        ) else {
            return false;
        };
        *with_handoff = ho_v;
        *handoff_explicit = true;
    } else {
        *with_handoff = false;
    }
    true
}

pub fn cmd_connect(args: &[String]) -> i32 {
    let Some(home) = home_dir() else {
        eprintln!("connect: could not determine home directory");
        return 1;
    };

    let mut prefix: Option<PathBuf> = None;
    let mut model_choice = if std::env::var("DOTENGRAM_NO_MODEL").as_deref() == Ok("1") {
        "none".to_string()
    } else {
        "engram-1".to_string()
    };
    let mut skip_model = false;
    let mut skip_personal = false;
    let mut connect_mode = "auto".to_string(); // auto | yes | no
    let mut yes_mode = false;
    let mut confirmed = false;
    let mut custom_mode = false;
    let mut with_handoff = false;
    let mut handoff_explicit = false;
    let mut auto_save = true;
    let mut auto_save_explicit = false;
    let mut plan_modified = model_choice == "none";
    let mut dry_run = false;
    let mut piped = false;
    let mut uninstall = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--prefix" if i + 1 < args.len() => {
                prefix = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            a if a.starts_with("--prefix=") => {
                prefix = Some(PathBuf::from(&a["--prefix=".len()..]));
                i += 1;
            }
            "--model" if i + 1 < args.len() => {
                model_choice = args[i + 1].clone();
                if model_choice != "engram-1" {
                    plan_modified = true;
                }
                i += 2;
            }
            "--english" => {
                model_choice = "engram-1".to_string();
                i += 1;
            }
            "--multilingual" => {
                model_choice = "engram-1-multilingual".to_string();
                plan_modified = true;
                i += 1;
            }
            "--no-model" => {
                model_choice = "none".to_string();
                plan_modified = true;
                i += 1;
            }
            "--skip-model" => {
                skip_model = true;
                i += 1;
            }
            "--skip-personal" => {
                skip_personal = true;
                i += 1;
            }
            "--connect" => {
                connect_mode = "yes".to_string();
                i += 1;
            }
            "--connect-only" | "--hooks-only" => {
                skip_model = true;
                skip_personal = true;
                connect_mode = "yes".to_string();
                i += 1;
            }
            "--no-hooks" | "--no-connect" => {
                connect_mode = "no".to_string();
                plan_modified = true;
                i += 1;
            }
            "--with-handoff" => {
                with_handoff = true;
                handoff_explicit = true;
                plan_modified = true;
                i += 1;
            }
            "--no-handoff" => {
                with_handoff = false;
                handoff_explicit = true;
                i += 1;
            }
            "--auto-save" => {
                auto_save = true;
                auto_save_explicit = true;
                i += 1;
            }
            "--no-auto-save" => {
                auto_save = false;
                auto_save_explicit = true;
                plan_modified = true;
                i += 1;
            }
            "--custom" | "--interactive" => {
                custom_mode = true;
                i += 1;
            }
            "--yes" | "-y" => {
                yes_mode = true;
                i += 1;
            }
            "--confirmed" => {
                confirmed = true;
                i += 1;
            }
            "--piped" => {
                piped = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--uninstall" | "--uninstall-hooks" => {
                uninstall = true;
                i += 1;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: dotengram connect [OPTIONS]\n\
                     \n\
                     Connects detected AI coding tools (Claude Code, Codex, OpenCode, Gemini CLI, Cursor)\n\
                     with local shared memory hooks & MCP (automatic *.dotengram.bak backups).\n\
                     \n\
                     Options:\n\
                       --custom           Interactive picker (model, per-tool wiring, auto-save, handoff)\n\
                       -y, --yes          Non-interactive: accept defaults and connect detected tools\n\
                       --connect          Consent to wiring detected tools\n\
                       --no-hooks         Skip AI tool config edits\n\
                       --english          Use engram-1 (20 MB, default)\n\
                       --multilingual     Use engram-1-multilingual (68 MB, 14 languages)\n\
                       --no-model         Skip local AI model download\n\
                       --skip-model       Do not download/check models (hooks/MCP only)\n\
                       --no-auto-save     Persist auto-save off (nudge only)\n\
                       --with-handoff     Opt in to automatic cross-agent handoff (Stop/SessionStart)\n\
                       --uninstall        Same as 'dotengram disconnect'\n\
                       --dry-run          Show detected tools and plan without writing files"
                );
                return 0;
            }
            other => {
                eprintln!("dotengram connect: unknown option: {other}");
                return 2;
            }
        }
    }

    if uninstall {
        return cmd_disconnect();
    }

    let self_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("dotengram"));
    let eff_prefix = prefix.unwrap_or_else(|| {
        self_bin
            .parent()
            .and_then(|p| p.parent())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| home.join(".local"))
    });
    let target_bin = eff_prefix.join("bin/dotengram");
    let bin_for_hooks = if target_bin.is_file() {
        target_bin.clone()
    } else {
        self_bin
    };

    let det = DetectedTools::detect(&home);
    let mut sel = det.clone();
    if connect_mode == "no" {
        sel.clear();
    }

    if dry_run {
        println!("dotengram connect --dry-run (writes 0 files)");
        println!("  target_bin:   {}", bin_for_hooks.display());
        println!("  local_model:  {}", if skip_model { "skipped" } else { &model_choice });
        println!(
            "  detected:     {}",
            if det.count() > 0 {
                det.list_csv()
            } else {
                "none".to_string()
            }
        );
        println!("  hook_wiring:  {}", connect_mode);
        println!(
            "  auto_save:    {}",
            if auto_save { "on" } else { "off" }
        );
        println!(
            "  auto_handoff: {}",
            if with_handoff {
                "enabled (opt-in)"
            } else {
                "off (opt-in)"
            }
        );
        return 0;
    }

    let mut skipped_noninteractive = false;
    let interactive = is_interactive();

    if yes_mode {
        if connect_mode == "auto" {
            connect_mode = "yes".to_string();
        }
    } else if confirmed && !custom_mode {
        if connect_mode == "auto" {
            connect_mode = if sel.count() > 0 {
                "yes".to_string()
            } else {
                "no".to_string()
            };
        }
    } else if interactive && (custom_mode || !skip_model || connect_mode == "auto") {
        let mut reader = PromptReader::open();
        if custom_mode {
            plan_modified = true;
            if !run_custom_wizard(
                &mut reader,
                skip_model,
                &mut model_choice,
                &det,
                &mut sel,
                &mut connect_mode,
                &mut auto_save,
                &mut auto_save_explicit,
                &mut with_handoff,
                &mut handoff_explicit,
            ) {
                println!("\nCancelled. No files were changed.");
                return 0;
            }
        }
        loop {
            print_plan_screen(
                &home,
                &bin_for_hooks,
                plan_modified,
                skip_model,
                &model_choice,
                &connect_mode,
                &det,
                &sel,
                auto_save,
                with_handoff,
            );
            let verb = if skip_model { "apply" } else { "install" };
            print!("[Enter] {verb}   [c] customize   [q] quit: ");
            let _ = io::stdout().flush();
            let Some(ans) = reader.read_line() else {
                println!("\nCancelled. No files were changed.");
                return 0;
            };
            match ans.trim().to_ascii_lowercase().as_str() {
                "" | "y" | "i" | "a" => {
                    if connect_mode == "auto" {
                        connect_mode = if sel.count() > 0 {
                            "yes".to_string()
                        } else {
                            "no".to_string()
                        };
                    }
                    break;
                }
                "c" => {
                    plan_modified = true;
                    if !run_custom_wizard(
                        &mut reader,
                        skip_model,
                        &mut model_choice,
                        &det,
                        &mut sel,
                        &mut connect_mode,
                        &mut auto_save,
                        &mut auto_save_explicit,
                        &mut with_handoff,
                        &mut handoff_explicit,
                    ) {
                        println!("\nCancelled. No files were changed.");
                        return 0;
                    }
                }
                "q" | "n" => {
                    println!("Cancelled. No files were changed.");
                    return 0;
                }
                _ => println!("Please press Enter to {verb}, c to customize, or q to quit."),
            }
        }
    } else if !interactive {
        // Non-interactive shell without --yes: NEVER edit AI tool configs unless --connect was passed.
        if connect_mode == "auto" {
            connect_mode = "no".to_string();
            sel.clear();
            if det.count() > 0 {
                skipped_noninteractive = true;
            }
        }
    }

    // 1. Optional local AI model download (SHA-256 verified)
    if !skip_model {
        if model_choice != "none" {
            let model_dir = home.join(".dotengram/models");
            let rc = crate::model_mgr::cmd_model(&[
                "pull".to_string(),
                model_choice.clone(),
                "--dest".to_string(),
                model_dir.display().to_string(),
            ]);
            if rc != 0 {
                println!(
                    "  Note: Could not download {} right now (pull anytime: dotengram model pull {})",
                    model_choice, model_choice
                );
            }
        } else {
            println!("Skipped local AI model download (pull anytime: dotengram model pull engram-1).");
        }
    }

    // 2. Personal memory init
    if !skip_personal {
        match crate::discovery::init_personal() {
            Ok(()) => println!("\u{2713} Personal memory ready"),
            Err(e) => eprintln!("personal memory: {e}"),
        }
    }

    // 3. Tool wiring
    let mut codex_fresh = false;
    if connect_mode == "yes" && sel.count() > 0 {
        println!();
        println!("Connecting AI coding tools...");
        let (results, c_fresh) = wire_selected_tools(
            &home,
            &bin_for_hooks.display().to_string(),
            &sel,
            with_handoff,
        );
        codex_fresh = c_fresh;
        for (label, status) in results {
            let mark = if status.starts_with("skipped") {
                "!"
            } else {
                "\u{2713}"
            };
            println!("  {} {:18} {}", mark, label, status);
        }
    } else if connect_mode == "yes" && det.count() == 0 {
        println!("No supported AI coding tools detected.");
    } else if connect_mode == "no" && !skipped_noninteractive && det.count() > 0 {
        println!("Skipped AI tool hook wiring.");
    }

    // 4. Persisted auto-save & handoff preferences
    if !auto_save {
        if write_auto_save_pref(false).is_ok() {
            println!(
                "  \u{2713} {:18} off (prompts nudge instead of silent writes; enable anytime: dotengram auto-save enable)",
                "Auto-save"
            );
        }
    } else if auto_save_explicit && write_auto_save_pref(true).is_ok() {
        println!(
            "  \u{2713} {:18} on (clear instructions only; disable anytime: dotengram auto-save disable)",
            "Auto-save"
        );
    }

    if with_handoff {
        if write_handoff_pref(true).is_ok() {
            println!(
                "  \u{2713} {:18} enabled (opt-in; disable anytime: dotengram handoff disable)",
                "Auto-handoff"
            );
        }
    } else if handoff_explicit && write_handoff_pref(false).is_ok() {
        println!("  \u{2713} {:18} off (opt-in)", "Auto-handoff");
    }

    // 5. Actionable post-install summary (PATH fix FIRST!)
    println!();
    let bin_dir = bin_for_hooks
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| eff_prefix.join("bin"));
    let on_path = std::env::var_os("PATH")
        .map(|pv| std::env::split_paths(&pv).any(|p| p == bin_dir))
        .unwrap_or(false);
    if !on_path {
        println!("Add dotengram to your PATH first:");
        println!("  export PATH=\"{}:$PATH\"", bin_dir.display());
        println!();
    }

    if codex_fresh {
        println!("Codex approval step:");
        println!("  Open 'codex' and run '/hooks' once to approve DotEngram safely.");
        println!();
    }

    if skipped_noninteractive {
        println!("Non-interactive shell: skipped editing AI tool configs.");
        println!("  Connect detected tools anytime: dotengram connect --yes");
        println!();
    }

    let uninstall_cmd = if piped {
        "curl -fsSL https://dotengram.com/install.sh | sh -s -- --uninstall-hooks"
    } else {
        "dotengram disconnect"
    };
    println!("Next steps:");
    println!("  dotengram doctor          Verify memory health, model, and connected tools");
    println!("  dotengram setup           Import existing repo docs (CLAUDE.md, AGENTS.md)");
    println!("  Customize later:       dotengram connect --custom");
    println!("  Uninstall hooks:       {uninstall_cmd}");

    0
}
