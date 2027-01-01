//! Side channel for host UIs. Never put this data in model-facing text.
use serde_json::{json, Value};
use std::io::Write;

pub fn recalled(keys: &[&str], tokens: usize, ms: f64) -> Value {
    json!({"event":"memory.recalled","count":keys.len(),"keys":keys,
           "tokens":tokens,"latency_ms":ms,"timestamp":crate::os::now_epoch()})
}

pub fn mutation(action: &str, key: &str) -> Value {
    json!({"event":format!("memory.{action}"),"count":1,"keys":[key],
           "timestamp":crate::os::now_epoch()})
}

pub fn handoff(action: &str, agent: &str, tokens: usize) -> Value {
    json!({"event":format!("handoff.{action}"),"agent":agent,
           "tokens":tokens,"timestamp":crate::os::now_epoch()})
}

// Local logging is explicitly opt-in. A broken sink must never break a turn.
pub fn log(event: &Value) {
    let Some(path) = std::env::var_os("DOTENGRAM_ACTIVITY_LOG").filter(|p| !p.is_empty()) else {
        return;
    };
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    if let Ok(mut file) = options.open(path) {
        if file.metadata().is_ok_and(|m| m.is_file()) {
            let _ = file.write_all(format!("{event}\n").as_bytes());
        }
    }
}

// Some CLI searches merge multiple cartridges without retaining slot keys.
pub fn log_search(blocks: &[&str], ms: f64) {
    if blocks.is_empty() || std::env::var_os("DOTENGRAM_ACTIVITY_LOG").is_none() {
        return;
    }
    let tokens: usize = blocks.iter().map(|text| crate::retrieval::est_tokens(text)).sum();
    log(&json!({"event":"memory.recalled", "count":blocks.len(),
                "tokens":tokens, "latency_ms":ms, "timestamp":crate::os::now_epoch()}));
}
