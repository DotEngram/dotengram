use std::path::{Path, PathBuf};

use crate::audit::{audit_auto_log, ed25519_rfc8032_selftest};
use crate::cartridge::{
    cmd_diff_cart, cmd_diff_jsonl, cmd_export, cmd_inspect, cmd_merge, compile_jsonl_ex,
    forget_slot_inplace,
};
use crate::doctor::{clean_orphans, cmd_doctor};
use crate::hash::sha256_selftest;
use crate::hook::cmd_hook_ex;
use crate::mcp::cmd_mcp_stdio;
use crate::model_mgr::{cmd_model, find_default_model_path, ENGRAM_VERSION_STR};
use crate::ops::{
    cmd_approve, cmd_audit_verify, cmd_capture_hook, cmd_ci_check, cmd_compact, cmd_embed,
    cmd_embed_batch, cmd_fleet_forget, cmd_forget_by_key, cmd_genswap, cmd_handoff, cmd_hygiene,
    cmd_import, cmd_init, cmd_keygen, cmd_list, cmd_map, cmd_norm, cmd_pending, cmd_reject,
    cmd_remember, cmd_resume, cmd_save, cmd_scan, cmd_security_selftest, cmd_setup, cmd_sign,
    cmd_status, cmd_verify, cmd_verify_cert, cmd_wi_eval,
};
use crate::retrieval::{
    cmd_enrich, cmd_enrich_adaptive, cmd_enrich_federated, cmd_enrich_rbac, DEFAULT_ELBOW_RAT,
    MAX_HOPS_HARD, MAX_TOKENS_HARD,
};

fn has_suffix_ci(s: &str, suf: &str) -> bool {
    s.len() >= suf.len() && s[s.len() - suf.len()..].eq_ignore_ascii_case(suf)
}

fn print_usage(prog: &str) {
    eprintln!(
        "dotengram {} \u{2014} Swappable Memory Cartridges for Any AI Agent (Pure Rust)\n\
Usage:\n\
  {p} connect [--custom] [--yes] [--no-hooks] [--with-handoff] [--no-auto-save] [--english|--multilingual|--no-model]\n\
  {p} disconnect\n\
  {p} mount <cart.dotengram> [--jsonl <source.jsonl>]\n\
  {p} setup [repo_dir] [--dry-run] [--json] [--trust-existing]\n\
  {p} init [repo_dir]\n\
  {p} map <repo_dir> [out_blocks.jsonl] [--changed-files <f1,f2>] [--compile <cart.dotengram>]\n\
  {p} scan <repo_dir> [out_blocks.jsonl]\n\
  {p} import <path> [out_blocks.jsonl] [--scope <t1,t2>] [--valid-from <d>] [--valid-until <d>]\n\
  {p} compile <blocks.jsonl> <out.dotengram> [--model <m.engram.model>] [--proj-dim <0|256>] [--kvec-q8] [--kvec-cache <path>] [--genswap <dir> <prefix>]\n\
  {p} enrich|search <cart.dotengram> \"<prompt>\" [dir_scope] [branch] [--model <m>] [--adaptive-k] [--hops <adaptive|N>] [--write-intent] [--as-of <d>] [--scope <t1,t2>] [--org <org> --repo <repo>] [--carts <c1,c2>]\n\
  {p} hook [--cart <cart.dotengram>] [--jsonl <blocks.jsonl>] [--model <m.engram.model>] [--agent <name>]\n\
  {p} remember <blocks.jsonl> <key> \"<text>\" [--valid-from <d>] [--valid-until <d>] [--scope <t1,t2>] [--cart <out.dotengram>]\n\
  {p} forget <cart.dotengram> <slot_id>  |  {p} forget <blocks.jsonl> [cart.dotengram] --key <key>\n\
  {p} undo [repo_dir] [--cart <cart.dotengram>] [--jsonl <blocks.jsonl>] [--dry-run] [--json]\n\
  {p} polish [repo_dir] [--prompt|--apply <patch.json|->] [--all] [--personal] [--dry-run] [--yes] [--json]\n\
  {p} fleet-forget --root <dir> --id <pattern> --sign-key <sk> --cert-out <cert.json>\n\
  {p} inspect <cart.dotengram> [--json] [--as-of <d>] [--pubkey <pub.key>]\n\
  {p} diff <old> <new> [--json] [--as-of <d>]\n\
  {p} export <cart.dotengram> [--format jsonl|markdown] [--out <path>] [--as-of <d>] [--scope <t1,t2>]\n\
  {p} merge <left.dotengram> <right.dotengram> --out <merged.dotengram> [--strategy newer|left|right] [--json]\n\
  {p} save [slot] [--dir <repo>] [--goal \"...\"] [--active \"...\"]\n\
  {p} resume [slot] [--dir <repo>] [--json]\n\
  {p} handoff <enable|disable|status>  |  {p} handoff <blocks.jsonl> <cart.dotengram> [--goal \"...\"] [--active \"...\"] [--out HANDOFF.md]\n\
  {p} auto-save <enable|disable|status>\n\
  {p} hygiene <blocks.jsonl> [cart.dotengram] [--repo <dir>] [--dry-run] [--auto] [--archive-days N] [--restore <key>]\n\
  {p} doctor [repo_dir] [--cart <cart.dotengram>] [--jsonl <blocks.jsonl>] [--json] [--fix]\n\
  {p} status <blocks.jsonl> [cart.dotengram] [--as-of <d>] [--pubkey <pub.key>]\n\
  {p} list <blocks.jsonl> [--scope <t1,t2>] [--as-of <d>] [--all] [--limit <N>]\n\
  {p} audit-verify <audit.jsonl>\n\
  {p} model <list|info|verify|pull|use> ...\n\
  {p} keygen <priv.key> <pub.key>  |  sign <cart> <priv> [sig]  |  verify <cart> <pub> [sig]\n\
  {p} mcp [<blocks.jsonl> [cart.dotengram]] [--model <m.engram.model>]\n\
  {p} embed <model> \"<text>\"  |  embed-batch <model> <tsv>  |  wi-eval <head.bin> <scale> \"<prompt>\"\n\
  {p} ci-check <blocks.jsonl>  |  compact <blocks.jsonl> <cart.dotengram>  |  gc [dir]  |  genswap <dir> <prefix> <cart>  |  norm \"<text>\"\n\
  {p} security-selftest  |  ed25519-selftest  |  audit-selftest  |  version | --version | --help",
        ENGRAM_VERSION_STR,
        p = prog
    );
}

pub fn run_cli(args: &[String]) -> i32 {
    let prog = args.first().map(|s| s.as_str()).unwrap_or("dotengram");
    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" {
        print_usage(prog);
        return if args.len() < 2 { 1 } else { 0 };
    }
    let cmd = args[1].as_str();
    match cmd {
        "--version" | "-v" | "version" => {
            #[cfg(target_arch = "x86_64")]
            let backend = if is_x86_feature_detected!("avx2") {
                "x86_64_AVX2_RUST"
            } else {
                "PORTABLE_SCALAR_RUST"
            };
            #[cfg(target_arch = "aarch64")]
            let backend = "ARM64_NEON_RUST";
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            let backend = "PORTABLE_SCALAR_RUST";
            println!("dotengram {} ({})", ENGRAM_VERSION_STR, backend);
            0
        }
        "connect" => crate::connect::cmd_connect(&args[2..]),
        "disconnect" => crate::connect::cmd_disconnect(),
        "init-personal" => match crate::discovery::init_personal() {
            Ok(()) => 0,
            Err(e) => { eprintln!("personal memory: {e}"); 1 }
        },
        "mount" => {
            if !(args.len()==3 || (args.len()==5 && args[3]=="--jsonl")) {
                eprintln!("usage: dotengram mount <cartridge> [--jsonl <source>]"); return 2;
            }
            match crate::discovery::mount(Path::new("."), Path::new(&args[2]), args.get(4).map(Path::new)) {
                Ok(()) => { println!("Mounted {} ({})",args[2],if args.len()==3 {"read-only"} else {"writable"}); 0 }
                Err(e) => { eprintln!("mount: {e}"); 1 }
            }
        }
        "init" => {
            let root = args.get(2).map(Path::new).unwrap_or_else(|| Path::new("."));
            cmd_init(root)
        }
        "setup" => {
            let mut dir = ".";
            let mut dry_run = false;
            let mut json_mode = false;
            let mut trust_existing = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" | "--repo" if i + 1 < args.len() => {
                        dir = &args[i + 1];
                        i += 2;
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    "--json" => {
                        json_mode = true;
                        i += 1;
                    }
                    "--trust-existing" => {
                        trust_existing = true;
                        i += 1;
                    }
                    a if !a.starts_with('-') => {
                        dir = a;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            cmd_setup(Path::new(dir), dry_run, json_mode, trust_existing)
        }
        "scan" => {
            if args.len() < 3 {
                print_usage(prog);
                return 1;
            }
            let repo = Path::new(&args[2]);
            let out = args
                .get(3)
                .map(PathBuf::from)
                .unwrap_or_else(|| repo.join(".dotengram").join("blocks.jsonl"));
            cmd_scan(repo, &out)
        }
        "map" => {
            if args.len() < 3 {
                print_usage(prog);
                return 1;
            }
            let repo = Path::new(&args[2]);
            let mut out_j: Option<PathBuf> = None;
            let mut changed: Option<&str> = None;
            let mut comp_c: Option<PathBuf> = None;
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--changed-files" && i + 1 < args.len() {
                    changed = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--compile" && i + 1 < args.len() {
                    comp_c = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else if out_j.is_none() && !args[i].starts_with('-') {
                    out_j = Some(PathBuf::from(&args[i]));
                    i += 1;
                } else {
                    i += 1;
                }
            }
            let out_p = out_j.unwrap_or_else(|| repo.join(".dotengram").join("blocks.jsonl"));
            cmd_map(repo, &out_p, changed, comp_c.as_deref())
        }
        "import" => {
            if args.len() < 3 {
                print_usage(prog);
                return 1;
            }
            let in_p = Path::new(&args[2]);
            let mut out_j: Option<PathBuf> = None;
            let mut scope: Option<&str> = None;
            let mut vf: Option<&str> = None;
            let mut vu: Option<&str> = None;
            let mut chunk_tokens: usize = 0;
            let mut stride: usize = 0;
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--scope" && i + 1 < args.len() {
                    scope = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--valid-from" && i + 1 < args.len() {
                    vf = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--valid-until" && i + 1 < args.len() {
                    vu = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--chunk-tokens" && i + 1 < args.len() {
                    chunk_tokens = args[i + 1].parse().unwrap_or(0);
                    i += 2;
                } else if args[i] == "--stride" && i + 1 < args.len() {
                    stride = args[i + 1].parse().unwrap_or(0);
                    i += 2;
                } else if out_j.is_none() && !args[i].starts_with('-') {
                    out_j = Some(PathBuf::from(&args[i]));
                    i += 1;
                } else {
                    i += 1;
                }
            }
            let out_p = out_j.unwrap_or_else(|| PathBuf::from("./.dotengram/blocks.jsonl"));
            cmd_import(in_p, &out_p, vf, vu, scope, chunk_tokens, stride)
        }
        "compile" => {
            if args.len() < 4 {
                print_usage(prog);
                return 1;
            }
            let jsonl_p = Path::new(&args[2]);
            let out_c = Path::new(&args[3]);
            let mut gdir: Option<PathBuf> = None;
            let mut gpre: Option<String> = None;
            let mut kv_cache: Option<PathBuf> = None;
            let mut model_p: Option<PathBuf> = None;
            let mut proj_dim: u32 = 0;
            let mut quant_i8 = false;
            let mut i = 4;
            while i < args.len() {
                if args[i] == "--genswap" && i + 2 < args.len() {
                    gdir = Some(PathBuf::from(&args[i + 1]));
                    gpre = Some(args[i + 2].clone());
                    i += 3;
                } else if args[i] == "--proj-dim" && i + 1 < args.len() {
                    proj_dim = args[i + 1].parse().unwrap_or(0);
                    i += 2;
                } else if args[i] == "--model" && i + 1 < args.len() {
                    model_p = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else if args[i] == "--kvec-q8" {
                    quant_i8 = true;
                    i += 1;
                } else if args[i] == "--quant-kvec" && i + 1 < args.len() {
                    quant_i8 = matches!(args[i + 1].as_str(), "int8" | "q8");
                    i += 2;
                } else if args[i] == "--kvec-cache" && i + 1 < args.len() {
                    kv_cache = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if model_p.is_none() && proj_dim == 0 {
                if let Some(auto_m) = find_default_model_path() {
                    model_p = Some(auto_m);
                    quant_i8 = true;
                    if kv_cache.is_none() {
                        kv_cache = Some(PathBuf::from(format!("{}.kvc", out_c.display())));
                    }
                }
            }
            match compile_jsonl_ex(
                jsonl_p,
                out_c,
                gdir.as_deref(),
                gpre.as_deref(),
                proj_dim,
                quant_i8,
                kv_cache.as_deref(),
                model_p.as_deref(),
                false,
            ) {
                Ok(_) => 0,
                Err(e) => {
                    eprintln!("{}", e);
                    1
                }
            }
        }
        "enrich" | "search" => {
            if args.len() < 4 {
                print_usage(prog);
                return 1;
            }
            let mut cart_p: Option<&str> = None;
            let mut carts_csv: Option<&str> = None;
            let mut prompt_s: Option<&str> = None;
            let mut org_p: Option<&str> = None;
            let mut org_pk: Option<&str> = None;
            let mut repo_p: Option<&str> = None;
            let mut dir_s = "-";
            let mut br_s = "-";
            let mut w_p: Option<PathBuf> = None;
            let mut as_of_s: Option<&str> = None;
            let mut scope_s: Option<&str> = None;
            let mut wi_head_p: Option<PathBuf> = None;
            let mut wi_enabled = false;
            let mut neural_always = true;
            let mut lexical_only = false;
            let mut use_adaptive = false;
            let mut hops_mode = 1i32;
            let mut max_hops = MAX_HOPS_HARD;
            let mut max_tokens = MAX_TOKENS_HARD;
            let mut top_k_mode = 3i32;
            let mut elbow_ratio = DEFAULT_ELBOW_RAT;
            let mut pos = 0;

            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--carts" if i + 1 < args.len() => {
                        carts_csv = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--org" if i + 1 < args.len() => {
                        org_p = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--org-pubkey" if i + 1 < args.len() => {
                        org_pk = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--repo" if i + 1 < args.len() => {
                        repo_p = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--weights" | "--model" if i + 1 < args.len() => {
                        w_p = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--neural-always" => {
                        neural_always = true;
                        i += 1;
                    }
                    "--fast-bypass" => {
                        neural_always = false;
                        i += 1;
                    }
                    "--lexical-only" => {
                        lexical_only = true;
                        i += 1;
                    }
                    "--tok" if i + 1 < args.len() => i += 2,
                    "--dir" if i + 1 < args.len() => {
                        dir_s = &args[i + 1];
                        i += 2;
                    }
                    "--branch" if i + 1 < args.len() => {
                        br_s = &args[i + 1];
                        i += 2;
                    }
                    "--as-of" if i + 1 < args.len() => {
                        as_of_s = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--scope" if i + 1 < args.len() => {
                        scope_s = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--write-intent" => {
                        wi_enabled = true;
                        i += 1;
                    }
                    "--wi-head" if i + 1 < args.len() => {
                        wi_head_p = Some(PathBuf::from(&args[i + 1]));
                        wi_enabled = true;
                        i += 2;
                    }
                    "--hops" if i + 1 < args.len() => {
                        use_adaptive = true;
                        hops_mode = if args[i + 1] == "adaptive" {
                            0
                        } else {
                            args[i + 1].parse().unwrap_or(1)
                        };
                        i += 2;
                    }
                    "--max-hops" if i + 1 < args.len() => {
                        max_hops = args[i + 1].parse().unwrap_or(MAX_HOPS_HARD);
                        use_adaptive = true;
                        i += 2;
                    }
                    "--max-tokens" if i + 1 < args.len() => {
                        max_tokens = args[i + 1].parse().unwrap_or(MAX_TOKENS_HARD);
                        use_adaptive = true;
                        i += 2;
                    }
                    "--adaptive-k" => {
                        top_k_mode = 0;
                        use_adaptive = true;
                        i += 1;
                    }
                    "--top-k" if i + 1 < args.len() => {
                        use_adaptive = true;
                        top_k_mode = if args[i + 1] == "adaptive" {
                            0
                        } else {
                            args[i + 1].parse().unwrap_or(3)
                        };
                        i += 2;
                    }
                    "--elbow" if i + 1 < args.len() => {
                        elbow_ratio = args[i + 1].parse().unwrap_or(DEFAULT_ELBOW_RAT);
                        use_adaptive = true;
                        i += 2;
                    }
                    a => {
                        if carts_csv.is_some() || (org_p.is_some() && repo_p.is_some()) {
                            if prompt_s.is_none() {
                                prompt_s = Some(a);
                            } else if pos == 0 {
                                dir_s = a;
                                pos += 1;
                            } else if pos == 1 {
                                br_s = a;
                                pos += 1;
                            }
                        } else if cart_p.is_none() {
                            cart_p = Some(a);
                        } else if prompt_s.is_none() {
                            prompt_s = Some(a);
                        } else if pos == 0 {
                            dir_s = a;
                            pos += 1;
                        } else if pos == 1 {
                            br_s = a;
                            pos += 1;
                        }
                        i += 1;
                    }
                }
            }
            if w_p.is_none() && !lexical_only {
                w_p = find_default_model_path();
            }
            if let Some(csv) = carts_csv {
                let Some(pr) = prompt_s else {
                    print_usage(prog);
                    return 1;
                };
                return cmd_enrich_federated(
                    csv,
                    org_p.map(Path::new),
                    org_pk.map(Path::new),
                    pr,
                    dir_s,
                    br_s,
                    as_of_s,
                    scope_s,
                    wi_enabled,
                );
            }
            if use_adaptive {
                let use_cart = repo_p.or(cart_p);
                let (Some(cp), Some(pr)) = (use_cart, prompt_s) else {
                    print_usage(prog);
                    return 1;
                };
                return cmd_enrich_adaptive(
                    Path::new(cp),
                    org_p.map(Path::new),
                    org_pk.map(Path::new),
                    pr,
                    dir_s,
                    br_s,
                    as_of_s,
                    scope_s,
                    hops_mode,
                    max_hops,
                    max_tokens,
                    top_k_mode,
                    elbow_ratio,
                    wi_enabled,
                    wi_head_p.as_deref(),
                    w_p.as_deref(),
                    neural_always,
                );
            }
            if let Some(op) = org_p {
                let use_repo = repo_p.or(cart_p);
                let (Some(rp), Some(pr)) = (use_repo, prompt_s) else {
                    print_usage(prog);
                    return 1;
                };
                return cmd_enrich_rbac(
                    Path::new(op),
                    org_pk.map(Path::new),
                    Path::new(rp),
                    pr,
                    dir_s,
                    br_s,
                    as_of_s,
                    scope_s,
                    wi_enabled,
                );
            }
            let (Some(cp), Some(pr)) = (cart_p, prompt_s) else {
                print_usage(prog);
                return 1;
            };
            cmd_enrich(
                Path::new(cp),
                pr,
                dir_s,
                br_s,
                w_p.as_deref(),
                as_of_s,
                scope_s,
                wi_enabled,
                wi_head_p.as_deref(),
                neural_always,
            )
        }
        "hook" => {
            let mut cart_p: Option<PathBuf> = None;
            let mut jsonl_p: Option<PathBuf> = None;
            let mut model_p: Option<PathBuf> = None;
            let mut agent_s: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--cart" && i + 1 < args.len() {
                    cart_p = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else if args[i] == "--jsonl" && i + 1 < args.len() {
                    jsonl_p = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else if args[i] == "--model" && i + 1 < args.len() {
                    model_p = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else if args[i] == "--agent" && i + 1 < args.len() {
                    agent_s = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            cmd_hook_ex(
                cart_p.as_deref(),
                jsonl_p.as_deref(),
                model_p.as_deref(),
                agent_s.as_deref(),
            )
        }
        "mcp" => {
            let mut j_p: Option<PathBuf> = None;
            let mut c_p: Option<PathBuf> = None;
            let mut m_p: Option<PathBuf> = None;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--model" && i + 1 < args.len() {
                    m_p = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else if j_p.is_none() {
                    j_p = Some(PathBuf::from(&args[i]));
                    i += 1;
                } else if c_p.is_none() {
                    c_p = Some(PathBuf::from(&args[i]));
                    i += 1;
                } else {
                    i += 1;
                }
            }
            cmd_mcp_stdio(j_p.as_deref(), c_p.as_deref(), m_p.as_deref())
        }
        "remember" => {
            if args.len() < 4 {
                println!("{{\"cmd\":\"remember\",\"ok\":false,\"error\":\"missing_arguments\"}}");
                return 2;
            }
            let shorthand = args[2].starts_with("--");
            let mut jpath = if shorthand {
                ".dotengram/blocks.jsonl".to_string()
            } else {
                args[2].clone()
            };
            let mut key_s: Option<String> = None;
            let mut text_s: Option<String> = None;
            let mut cart_s: Option<String> = if shorthand {
                Some(".dotengram/project.dotengram".to_string())
            } else {
                None
            };
            let mut src_s = "-".to_string();
            let mut dir_s = "-".to_string();
            let mut br_s = "-".to_string();
            let mut vf_s: Option<String> = None;
            let mut vu_s: Option<String> = None;
            let mut sc_s: Option<String> = None;
            let start_i = if shorthand { 2 } else { 3 };
            let mut flag_mode = shorthand;
            if !flag_mode {
                for a in &args[start_i..] {
                    if matches!(a.as_str(), "--key" | "--text" | "--cart" | "--jsonl") {
                        flag_mode = true;
                        break;
                    }
                }
            }
            let mut pos_args: Vec<&str> = Vec::new();
            let mut i = start_i;
            while i < args.len() {
                let a = args[i].as_str();
                if a.starts_with('-') && a.len() > 1 {
                    let known = matches!(
                        a,
                        "--key"
                            | "--text"
                            | "--cart"
                            | "--jsonl"
                            | "--valid-from"
                            | "--valid-until"
                            | "--scope"
                            | "--source"
                            | "--dir"
                            | "--branch"
                    );
                    if !known {
                        println!(
                            "{}",
                            serde_json::json!({"cmd":"remember","ok":false,"error":"unknown_flag","flag":a})
                        );
                        return 2;
                    }
                    if i + 1 >= args.len() || args[i + 1].starts_with("--") {
                        println!(
                            "{}",
                            serde_json::json!({"cmd":"remember","ok":false,"error":"missing_flag_value","flag":a})
                        );
                        return 2;
                    }
                    let val = args[i + 1].clone();
                    match a {
                        "--key" => key_s = Some(val),
                        "--text" => text_s = Some(val),
                        "--cart" => cart_s = Some(val),
                        "--jsonl" => jpath = val,
                        "--valid-from" => vf_s = Some(val),
                        "--valid-until" => vu_s = Some(val),
                        "--scope" => sc_s = Some(val),
                        "--source" => src_s = val,
                        "--dir" => dir_s = val,
                        "--branch" => br_s = val,
                        _ => {}
                    }
                    i += 2;
                } else {
                    pos_args.push(a);
                    i += 1;
                }
            }
            if flag_mode {
                for p in pos_args {
                    if cart_s.is_none() && (has_suffix_ci(p, ".dotengram") || has_suffix_ci(p, ".engram")) {
                        cart_s = Some(p.to_string());
                    } else {
                        println!(
                            "{}",
                            serde_json::json!({"cmd":"remember","ok":false,"error":"unexpected_positional_arg","arg":p})
                        );
                        return 2;
                    }
                }
            } else {
                if pos_args.len() < 2 {
                    println!("{{\"cmd\":\"remember\",\"ok\":false,\"error\":\"missing_key_or_text\"}}");
                    return 2;
                }
                if has_suffix_ci(pos_args[0], ".dotengram") || has_suffix_ci(pos_args[0], ".engram") {
                    println!("{{\"cmd\":\"remember\",\"ok\":false,\"error\":\"cart_path_in_key_slot\"}}");
                    return 2;
                }
                key_s = Some(pos_args[0].to_string());
                text_s = Some(pos_args[1].to_string());
                if pos_args.len() >= 3 {
                    src_s = pos_args[2].to_string();
                }
                if pos_args.len() >= 4 {
                    dir_s = pos_args[3].to_string();
                }
                if pos_args.len() >= 5 {
                    br_s = pos_args[4].to_string();
                }
            }
            let (Some(k), Some(t)) = (key_s.filter(|s| !s.is_empty()), text_s.filter(|s| !s.is_empty())) else {
                println!("{{\"cmd\":\"remember\",\"ok\":false,\"error\":\"missing_key_or_text\"}}");
                return 2;
            };
            if shorthand && !args.iter().any(|a| a=="--cart" || a=="--jsonl") {
                match crate::discovery::resolve(Path::new("."), None).and_then(|loc|loc.writable()) {
                    Ok((src, cart)) => {
                        jpath=src.to_string_lossy().into_owned();
                        cart_s=Some(cart.to_string_lossy().into_owned());
                    }
                    Err(e) => {eprintln!("remember: {e}"); return 1;}
                }
            } else if shorthand && jpath==".dotengram/blocks.jsonl" {
                let _ = std::fs::create_dir_all(".dotengram");
            }
            cmd_remember(
                Path::new(&jpath),
                &k,
                &t,
                &src_s,
                &dir_s,
                &br_s,
                vf_s.as_deref(),
                vu_s.as_deref(),
                sc_s.as_deref(),
                cart_s.as_deref().map(Path::new),
            )
        }
        "forget" => {
            if args.len() < 4 {
                println!("{{\"cmd\":\"forget\",\"ok\":false,\"error\":\"missing_arguments\"}}");
                return 2;
            }
            let has_key = args[2..]
                .iter()
                .any(|a| matches!(a.as_str(), "--key" | "--jsonl" | "--cart"));
            if has_key {
                let mut j_p: Option<String> = None;
                let mut c_p: Option<String> = None;
                let mut k_p: Option<String> = None;
                let mut i = 2;
                while i < args.len() {
                    let a = args[i].as_str();
                    if a.starts_with('-') && a.len() > 1 {
                        if !matches!(a, "--key" | "--jsonl" | "--cart") {
                            println!(
                                "{}",
                                serde_json::json!({"cmd":"forget","ok":false,"error":"unknown_flag","flag":a})
                            );
                            return 2;
                        }
                        if i + 1 >= args.len() || args[i + 1].starts_with("--") {
                            println!(
                                "{}",
                                serde_json::json!({"cmd":"forget","ok":false,"error":"missing_flag_value","flag":a})
                            );
                            return 2;
                        }
                        let v = args[i + 1].clone();
                        match a {
                            "--key" => k_p = Some(v),
                            "--jsonl" => j_p = Some(v),
                            "--cart" => c_p = Some(v),
                            _ => {}
                        }
                        i += 2;
                    } else {
                        if j_p.is_none() {
                            j_p = Some(a.to_string());
                        } else if c_p.is_none() {
                            c_p = Some(a.to_string());
                        } else {
                            println!("{{\"cmd\":\"forget\",\"ok\":false,\"error\":\"unexpected_arg\"}}");
                            return 2;
                        }
                        i += 1;
                    }
                }
                if j_p.is_none() && c_p.is_none() && k_p.as_ref().is_some_and(|s| !s.is_empty()) {
                    let resolved = crate::discovery::resolve(Path::new("."), None).and_then(|loc| {
                        if loc.kind == "personal" {
                            Ok((loc.source.unwrap(), loc.cart))
                        } else {
                            loc.writable()
                        }
                    });
                    match resolved {
                        Ok((src, cart)) => {
                            j_p = Some(src.to_string_lossy().into_owned());
                            c_p = Some(cart.to_string_lossy().into_owned());
                        }
                        Err(e) => {
                            eprintln!("forget: {e}");
                            return 1;
                        }
                    }
                } else if j_p.is_none() && k_p.as_ref().is_some_and(|s| !s.is_empty()) {
                    j_p = Some(".dotengram/blocks.jsonl".to_string());
                }
                let (Some(jp), Some(kp)) = (j_p, k_p.filter(|s| !s.is_empty())) else {
                    println!("{{\"cmd\":\"forget\",\"ok\":false,\"error\":\"missing_jsonl_or_key\"}}");
                    return 2;
                };
                return cmd_forget_by_key(Path::new(&jp), c_p.as_deref().map(Path::new), &kp);
            }
            for a in &args[2..] {
                if a.starts_with('-') && a.len() > 1 {
                    println!(
                        "{}",
                        serde_json::json!({"cmd":"forget","ok":false,"error":"unknown_flag","flag":a})
                    );
                    return 2;
                }
            }
            let Ok(slot) = args[3].parse::<u32>() else {
                println!("{{\"cmd\":\"forget\",\"ok\":false,\"error\":\"invalid_slot_id\"}}");
                return 2;
            };
            let cart_p = Path::new(&args[2]);
            match forget_slot_inplace(cart_p, slot) {
                Ok(res) => {
                    // Scrub sibling source `.jsonl` file(s) so 0 secret bytes remain on disk in JSONL too!
                    let mut jsonl_shredded = 0usize;
                    if !res.forgot_key.is_empty() {
                        let same_stem = cart_p.with_extension("jsonl");
                        let blocks_sib = cart_p.with_file_name("blocks.jsonl");
                        let mut cands = Vec::new();
                        if same_stem.is_file() {
                            cands.push(same_stem);
                        }
                        if blocks_sib.is_file() && !cands.contains(&blocks_sib) {
                            cands.push(blocks_sib);
                        }
                        for jp in cands {
                            jsonl_shredded +=
                                crate::ops::shred_key_from_jsonl(&jp, &res.forgot_key);
                        }
                        crate::undo::purge_key_from_undo(&res.forgot_key, None, Some(cart_p));
                    }
                    crate::activity::log(&crate::activity::mutation("forgotten", &res.forgot_key));
                    let det = format!("slot={},gdpr_shred=true,jsonl={}", slot, jsonl_shredded);
                    audit_auto_log(cart_p, "forget", &args[2], &det);
                    println!(
                        "{{\"cmd\":\"forget\",\"slot_id\":{},\"zeroed_text_bytes\":{},\"zeroed_k_bytes\":{},\"vocab_terms_scrubbed\":{},\"jsonl_records_shredded\":{},\"zero_write_ms\":{:.3},\"fsync_total_ms\":{:.3}}}",
                        res.slot_id,
                        res.zeroed_text_bytes,
                        res.zeroed_k_bytes,
                        res.vocab_terms_scrubbed,
                        jsonl_shredded,
                        res.write_ms,
                        res.fsync_total_ms
                    );
                    0
                }
                Err(e) => {
                    eprintln!("forget: {}", e);
                    1
                }
            }
        }
        "polish" => crate::polish::cmd_polish(&args[2..]),
        "undo" => {
            let mut dir = ".";
            let mut cart_p: Option<&str> = None;
            let mut jsonl_p: Option<&str> = None;
            let mut dry_run = false;
            let mut json_mode = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" | "--repo" if i + 1 < args.len() => {
                        dir = &args[i + 1];
                        i += 2;
                    }
                    "--cart" if i + 1 < args.len() => {
                        cart_p = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--jsonl" if i + 1 < args.len() => {
                        jsonl_p = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    "--json" => {
                        json_mode = true;
                        i += 1;
                    }
                    "-h" | "--help" => {
                        println!(
                            "Usage: {prog} undo [repo_dir] [--cart <cart.dotengram>] [--jsonl <blocks.jsonl>] [--dry-run] [--json]\n\
                             Undo the most recent memory save or superseding update for this repo or personal memory."
                        );
                        return 0;
                    }
                    a if a.starts_with('-') => {
                        eprintln!("undo: unknown or incomplete option: {a}");
                        return 2;
                    }
                    a => {
                        dir = a;
                        i += 1;
                    }
                }
            }
            crate::undo::cmd_undo(
                Path::new(dir),
                cart_p.map(Path::new),
                jsonl_p.map(Path::new),
                dry_run,
                json_mode,
            )
        }
        "doctor" => {
            let mut repo_d = ".";
            let mut cart_p: Option<&str> = None;
            let mut jsonl_p: Option<&str> = None;
            let mut org_p: Option<&str> = None;
            let mut org_pk: Option<&str> = None;
            let mut model_p: Option<&str> = None;
            let mut as_json = false;
            let mut do_fix = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--cart" if i + 1 < args.len() => {
                        cart_p = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--jsonl" if i + 1 < args.len() => {
                        jsonl_p = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--org" if i + 1 < args.len() => {
                        org_p = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--org-pubkey" if i + 1 < args.len() => {
                        org_pk = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--model" if i + 1 < args.len() => {
                        model_p = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--json" => {
                        as_json = true;
                        i += 1;
                    }
                    "--fix" => {
                        do_fix = true;
                        i += 1;
                    }
                    a if !a.starts_with('-') => {
                        repo_d = a;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            cmd_doctor(
                Path::new(repo_d),
                cart_p.map(Path::new),
                jsonl_p.map(Path::new),
                org_p.map(Path::new),
                org_pk.map(Path::new),
                model_p.map(Path::new),
                as_json,
                do_fix,
            )
        }
        "gc" => {
            let root = args
                .get(2)
                .filter(|a| !a.starts_with('-'))
                .map(|s| s.as_str())
                .unwrap_or(".");
            let rp = Path::new(root);
            let rem = clean_orphans(&rp.join(".dotengram")) + clean_orphans(rp);
            println!(
                "{}",
                serde_json::json!({"cmd":"gc","dir":root,"removed":rem,"ok":true})
            );
            0
        }
        "model" => cmd_model(&args[2..]),
        "inspect" => {
            if args.len() < 3 {
                println!("{{\"cmd\":\"inspect\",\"ok\":false,\"error\":\"missing_cartridge_path\"}}");
                return 2;
            }
            let mut cart_p: Option<&str> = None;
            let mut pk_p: Option<&str> = None;
            let mut sig_p: Option<&str> = None;
            let mut as_of: Option<&str> = None;
            let mut json_m = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--pubkey" if i + 1 < args.len() => {
                        pk_p = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--sig" if i + 1 < args.len() => {
                        sig_p = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--as-of" if i + 1 < args.len() => {
                        as_of = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--json" => {
                        json_m = true;
                        i += 1;
                    }
                    a if a.starts_with('-') && a.len() > 1 => {
                        println!(
                            "{}",
                            serde_json::json!({"cmd":"inspect","ok":false,"error":"unknown_flag","flag":a})
                        );
                        return 2;
                    }
                    a => {
                        if cart_p.is_none() {
                            cart_p = Some(a);
                        }
                        i += 1;
                    }
                }
            }
            let Some(cp) = cart_p else {
                return 2;
            };
            cmd_inspect(
                Path::new(cp),
                pk_p.map(Path::new),
                sig_p.map(Path::new),
                as_of,
                json_m,
            )
        }
        "diff" => {
            if args.len() < 4 {
                println!("{{\"cmd\":\"diff\",\"ok\":false,\"error\":\"missing_paths\"}}");
                return 2;
            }
            let mut p1: Option<&str> = None;
            let mut p2: Option<&str> = None;
            let mut as_of: Option<&str> = None;
            let mut json_m = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--as-of" if i + 1 < args.len() => {
                        as_of = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--json" => {
                        json_m = true;
                        i += 1;
                    }
                    a if !a.starts_with('-') => {
                        if p1.is_none() {
                            p1 = Some(a);
                        } else if p2.is_none() {
                            p2 = Some(a);
                        }
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            let (Some(a), Some(b)) = (p1, p2) else {
                return 2;
            };
            if has_suffix_ci(a, ".jsonl") && has_suffix_ci(b, ".jsonl") {
                cmd_diff_jsonl(Path::new(a), Path::new(b), as_of)
            } else {
                cmd_diff_cart(Path::new(a), Path::new(b), json_m)
            }
        }
        "export" => {
            if args.len() < 3 {
                println!("{{\"cmd\":\"export\",\"ok\":false,\"error\":\"missing_cartridge_path\"}}");
                return 2;
            }
            let mut cart_p: Option<&str> = None;
            let mut fmt = "jsonl";
            let mut out_p: Option<&str> = None;
            let mut as_of: Option<&str> = None;
            let mut scope: Option<&str> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--format" if i + 1 < args.len() => {
                        fmt = &args[i + 1];
                        i += 2;
                    }
                    "--out" if i + 1 < args.len() => {
                        out_p = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--as-of" if i + 1 < args.len() => {
                        as_of = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--scope" if i + 1 < args.len() => {
                        scope = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--json" => i += 1,
                    a if !a.starts_with('-') => {
                        cart_p = Some(a);
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            let Some(cp) = cart_p else {
                return 2;
            };
            cmd_export(Path::new(cp), fmt, out_p.map(Path::new), as_of, scope)
        }
        "merge" => {
            if args.len() < 4 {
                return 2;
            }
            let mut lp: Option<&str> = None;
            let mut rp: Option<&str> = None;
            let mut out_p: Option<&str> = None;
            let mut strat = "newer";
            let mut json_m = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--out" if i + 1 < args.len() => {
                        out_p = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--strategy" if i + 1 < args.len() => {
                        strat = &args[i + 1];
                        i += 2;
                    }
                    "--json" => {
                        json_m = true;
                        i += 1;
                    }
                    a if !a.starts_with('-') => {
                        if lp.is_none() {
                            lp = Some(a);
                        } else if rp.is_none() {
                            rp = Some(a);
                        }
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            let (Some(l), Some(r)) = (lp, rp) else {
                return 2;
            };
            cmd_merge(Path::new(l), Path::new(r), out_p.map(Path::new), strat, json_m)
        }
        "status" => {
            if args.len() < 3 {
                return 1;
            }
            let jp = Path::new(&args[2]);
            let mut cp: Option<&str> = None;
            let mut as_of: Option<&str> = None;
            let mut pk: Option<&str> = None;
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--as-of" && i + 1 < args.len() {
                    as_of = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--pubkey" && i + 1 < args.len() {
                    pk = Some(&args[i + 1]);
                    i += 2;
                } else if cp.is_none() && !args[i].starts_with('-') {
                    cp = Some(&args[i]);
                    i += 1;
                } else {
                    i += 1;
                }
            }
            cmd_status(jp, cp.map(Path::new), as_of, pk.map(Path::new))
        }
        "list" => {
            if args.len() < 3 {
                return 1;
            }
            let jp = Path::new(&args[2]);
            let mut as_of: Option<&str> = None;
            let mut scope: Option<&str> = None;
            let mut all = false;
            let mut lim = 100usize;
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--as-of" && i + 1 < args.len() {
                    as_of = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--scope" && i + 1 < args.len() {
                    scope = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--all" {
                    all = true;
                    i += 1;
                } else if args[i] == "--limit" && i + 1 < args.len() {
                    lim = args[i + 1].parse().unwrap_or(100);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            cmd_list(jp, as_of, scope, all, lim)
        }
        "save" => {
            let mut slot = "latest";
            let mut repo = ".";
            let mut jp: Option<&str> = None;
            let mut cp: Option<&str> = None;
            let mut goal: Option<&str> = None;
            let mut active: Option<&str> = None;
            let mut as_of: Option<&str> = None;
            let mut compact = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" | "--repo" if i + 1 < args.len() => {
                        repo = &args[i + 1];
                        i += 2;
                    }
                    "--jsonl" if i + 1 < args.len() => {
                        jp = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--cart" if i + 1 < args.len() => {
                        cp = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--goal" if i + 1 < args.len() => {
                        goal = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--active" if i + 1 < args.len() => {
                        active = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--as-of" if i + 1 < args.len() => {
                        as_of = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--compact" => {
                        compact = true;
                        i += 1;
                    }
                    a if !a.starts_with('-') => {
                        slot = a;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            cmd_save(
                slot,
                Path::new(repo),
                jp.map(Path::new),
                cp.map(Path::new),
                goal,
                active,
                as_of,
                compact,
            )
        }
        "resume" => {
            let mut slot = "latest";
            let mut repo = ".";
            let mut as_json = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" | "--repo" if i + 1 < args.len() => {
                        repo = &args[i + 1];
                        i += 2;
                    }
                    "--json" => {
                        as_json = true;
                        i += 1;
                    }
                    a if !a.starts_with('-') => {
                        slot = a;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            cmd_resume(slot, Path::new(repo), as_json)
        }
        "auto-save" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("status");
            crate::hook::cmd_auto_save_toggle(sub)
        }
        "handoff" => {
            if let Some(sub) = args.get(2).map(|s| s.as_str()) {
                if matches!(sub, "enable" | "disable" | "status") {
                    return crate::handoff::cmd_handoff_toggle(sub);
                }
            }
            if args.len() < 4 {
                eprintln!("Usage: dotengram handoff <enable|disable|status>  |  dotengram handoff <blocks.jsonl> <cart.dotengram> [--goal \"...\"] [--active \"...\"] [--out HANDOFF.md]");
                return 1;
            }
            let jp = Path::new(&args[2]);
            let cp = Path::new(&args[3]);
            let mut goal: Option<&str> = None;
            let mut active: Option<&str> = None;
            let mut out_md = "HANDOFF.md";
            let mut as_of: Option<&str> = None;
            let mut compact = false;
            let mut i = 4;
            while i < args.len() {
                match args[i].as_str() {
                    "--goal" if i + 1 < args.len() => {
                        goal = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--active" if i + 1 < args.len() => {
                        active = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--out" if i + 1 < args.len() => {
                        out_md = &args[i + 1];
                        i += 2;
                    }
                    "--as-of" if i + 1 < args.len() => {
                        as_of = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--compact" => {
                        compact = true;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            cmd_handoff(jp, cp, goal, active, Path::new(out_md), as_of, compact)
        }
        "hygiene" => {
            if args.len() < 3 {
                return 1;
            }
            let jp = Path::new(&args[2]);
            let mut cp: Option<&str> = None;
            let mut repo: Option<&str> = None;
            let mut as_of: Option<&str> = None;
            let mut restore: Option<&str> = None;
            let mut usage: Option<&str> = None;
            let mut dry_run = false;
            let mut auto_a = false;
            let mut days = 90i64;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" if i + 1 < args.len() => {
                        repo = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    "--auto" | "--prune" => {
                        auto_a = true;
                        i += 1;
                    }
                    "--archive-days" if i + 1 < args.len() => {
                        days = args[i + 1].parse().unwrap_or(90);
                        i += 2;
                    }
                    "--as-of" if i + 1 < args.len() => {
                        as_of = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--restore" if i + 1 < args.len() => {
                        restore = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--usage" if i + 1 < args.len() => {
                        usage = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--compile" if i + 1 < args.len() => {
                        cp = Some(&args[i + 1]);
                        i += 2;
                    }
                    a if cp.is_none() && !a.starts_with('-') => {
                        cp = Some(a);
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            cmd_hygiene(
                jp,
                cp.map(Path::new),
                repo.map(Path::new),
                dry_run,
                auto_a,
                days,
                as_of,
                restore,
                usage.map(Path::new),
            )
        }
        "compact" => {
            if args.len() < 4 {
                return 1;
            }
            let mut purge: Option<&str> = None;
            let mut gdir: Option<&str> = None;
            let mut gpre: Option<&str> = None;
            let mut i = 4;
            while i < args.len() {
                if args[i] == "--purge-expired-before" && i + 1 < args.len() {
                    purge = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--genswap" && i + 2 < args.len() {
                    gdir = Some(&args[i + 1]);
                    gpre = Some(&args[i + 2]);
                    i += 3;
                } else {
                    i += 1;
                }
            }
            cmd_compact(
                Path::new(&args[2]),
                Path::new(&args[3]),
                purge,
                gdir.map(Path::new),
                gpre,
            )
        }
        "ci-check" => {
            if args.len() < 3 {
                return 1;
            }
            cmd_ci_check(Path::new(&args[2]))
        }
        "capture-hook" => {
            let mut jp: Option<&str> = None;
            let mut cp: Option<&str> = None;
            let mut pp: Option<&str> = None;
            let mut dry = false;
            let mut stage = false;
            let mut nc = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--jsonl" if i + 1 < args.len() => {
                        jp = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--cart" if i + 1 < args.len() => {
                        cp = Some(&args[i + 1]);
                        i += 2;
                    }
                    "--pending" if i + 1 < args.len() => {
                        pp = Some(&args[i + 1]);
                        stage = true;
                        i += 2;
                    }
                    "--stage" => {
                        stage = true;
                        i += 1;
                    }
                    "--dry-run" => {
                        dry = true;
                        i += 1;
                    }
                    "--neural-confirmed" => {
                        nc = true;
                        i += 1;
                    }
                    a if jp.is_none() && !a.starts_with('-') => {
                        jp = Some(a);
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            cmd_capture_hook(jp.map(Path::new), cp.map(Path::new), dry, stage, pp.map(Path::new), nc)
        }
        "pending" => {
            let pp = args
                .get(2)
                .map(|s| s.as_str())
                .unwrap_or(".dotengram/pending.jsonl");
            cmd_pending(Path::new(pp))
        }
        "approve" => {
            if args.len() < 3 {
                return 1;
            }
            let target = &args[2];
            let mut pp: Option<&str> = None;
            let mut jp: Option<&str> = None;
            let mut cp: Option<&str> = None;
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--pending" && i + 1 < args.len() {
                    pp = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--jsonl" && i + 1 < args.len() {
                    jp = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--cart" && i + 1 < args.len() {
                    cp = Some(&args[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            cmd_approve(target, pp.map(Path::new), jp.map(Path::new), cp.map(Path::new))
        }
        "reject" => {
            if args.len() < 3 {
                return 1;
            }
            let mut pp: Option<&str> = None;
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--pending" && i + 1 < args.len() {
                    pp = Some(&args[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            cmd_reject(&args[2], pp.map(Path::new))
        }
        "keygen" => {
            if args.len() < 4 {
                return 1;
            }
            cmd_keygen(Path::new(&args[2]), Path::new(&args[3]))
        }
        "sign" => {
            if args.len() < 4 {
                return 1;
            }
            cmd_sign(
                Path::new(&args[2]),
                Path::new(&args[3]),
                args.get(4).map(Path::new),
            )
        }
        "verify" => {
            if args.len() < 4 {
                return 1;
            }
            cmd_verify(
                Path::new(&args[2]),
                Path::new(&args[3]),
                args.get(4).map(Path::new),
            )
        }
        "audit-verify" => {
            if args.len() < 3 {
                return 1;
            }
            cmd_audit_verify(Path::new(&args[2]))
        }
        "fleet-forget" => {
            let mut root_d: Option<&str> = None;
            let mut pat: Option<&str> = None;
            let mut sk: Option<&str> = None;
            let mut cout: Option<&str> = None;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--root" && i + 1 < args.len() {
                    root_d = Some(&args[i + 1]);
                    i += 2;
                } else if (args[i] == "--id" || args[i] == "--key") && i + 1 < args.len() {
                    pat = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--sign-key" && i + 1 < args.len() {
                    sk = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--cert-out" && i + 1 < args.len() {
                    cout = Some(&args[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let (Some(r), Some(p), Some(s), Some(c)) = (root_d, pat, sk, cout) else {
                eprintln!("Usage: dotengram fleet-forget --root <dir> --id <pattern> --sign-key <sk> --cert-out <cert.json>");
                return 1;
            };
            cmd_fleet_forget(Path::new(r), p, Path::new(s), Path::new(c))
        }
        "verify-cert" => {
            if args.len() < 4 {
                return 1;
            }
            let mut pk: Option<&str> = None;
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--pubkey" && i + 1 < args.len() {
                    pk = Some(&args[i + 1]);
                    i += 2;
                } else if pk.is_none() {
                    pk = Some(&args[i]);
                    i += 1;
                } else {
                    i += 1;
                }
            }
            let Some(p) = pk else {
                return 1;
            };
            cmd_verify_cert(Path::new(&args[2]), Path::new(p))
        }
        "genswap" => {
            if args.len() < 5 {
                return 1;
            }
            cmd_genswap(Path::new(&args[2]), &args[3], Path::new(&args[4]))
        }
        "embed" => {
            if args.len() < 4 {
                return 1;
            }
            cmd_embed(Path::new(&args[2]), &args[3])
        }
        "embed-batch" => {
            if args.len() < 4 {
                return 1;
            }
            cmd_embed_batch(Path::new(&args[2]), Path::new(&args[3]))
        }
        "wi-eval" => {
            if args.len() < 5 {
                return 1;
            }
            let scale: f32 = args[3].parse().unwrap_or(1.0);
            cmd_wi_eval(Path::new(&args[2]), scale, &args[4])
        }
        "norm" => {
            if args.len() < 3 {
                return 1;
            }
            cmd_norm(&args[2])
        }
        "security-selftest" => cmd_security_selftest(),
        "ed25519-selftest" => {
            let ok = ed25519_rfc8032_selftest();
            println!(
                "{}",
                serde_json::json!({"cmd":"ed25519-selftest","rfc8032_vectors":3,"all_pass":ok})
            );
            if ok { 0 } else { 1 }
        }
        "audit-selftest" => {
            let ok = sha256_selftest();
            println!(
                "{}",
                serde_json::json!({"cmd":"audit-selftest","sha256_nist":ok})
            );
            if ok { 0 } else { 1 }
        }
        other => {
            eprintln!("Unknown command: {}", other);
            1
        }
    }
}
