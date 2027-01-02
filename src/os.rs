use crate::hash::{crc32, fnv1a_64};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static START_INSTANT: OnceLock<Instant> = OnceLock::new();

/// Compiler-optimization-resistant memory wipe for shredded secrets and key buffers.
#[inline(never)]
pub fn secure_zero(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0u8);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[inline]
pub fn now_ms() -> f64 {
    let base = START_INSTANT.get_or_init(Instant::now);
    base.elapsed().as_secs_f64() * 1000.0
}

#[inline]
pub fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn peak_rss_mib() -> f64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    if let Some(tok) = rest.split_whitespace().next() {
                        if let Ok(kb) = tok.parse::<f64>() {
                            if kb > 0.0 {
                                return kb / 1024.0;
                            }
                        }
                    }
                }
            }
        }
    }
    #[cfg(unix)]
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut ru) == 0 {
            #[cfg(target_os = "macos")]
            {
                return (ru.ru_maxrss as f64) / (1024.0 * 1024.0);
            }
            #[cfg(not(target_os = "macos"))]
            {
                return (ru.ru_maxrss as f64) / 1024.0;
            }
        }
    }
    0.0
}

pub fn is_regular_nosymlink(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(m) => m.file_type().is_file(),
        Err(_) => false,
    }
}

pub fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

pub fn write_atomic_durable(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let pid = std::process::id();
    let tmp = PathBuf::from(format!("{}.{}.tmp", path.display(), pid));
    let res = (|| -> io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            let dir = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            if let Ok(df) = File::open(dir) {
                let _ = df.sync_all();
            }
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub struct FileLock {
    #[cfg(unix)]
    file: Option<File>,
}

impl FileLock {
    pub fn open(path: &Path, exclusive: bool, nonblocking: bool) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)?;
            let mut op = if exclusive {
                libc::LOCK_EX
            } else {
                libc::LOCK_SH
            };
            if nonblocking {
                op |= libc::LOCK_NB;
            }
            let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { file: Some(file) })
        }
        #[cfg(not(unix))]
        {
            let _ = (exclusive, nonblocking);
            Ok(Self {})
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(ref f) = self.file {
            use std::os::unix::io::AsRawFd;
            unsafe {
                libc::flock(f.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

/// Generation-numbered hot-swap publish matching `engram_gen_publish` in `engram_os.h`.
pub fn gen_publish(
    dir: &Path,
    prefix: &str,
    payload: &[u8],
    run_gc: bool,
) -> io::Result<(u64, usize, usize)> {
    fs::create_dir_all(dir)?;
    let lock_path = dir.join(format!("{prefix}.writer.lock"));
    let _lk = FileLock::open(&lock_path, true, false)?;

    let head_path = dir.join(format!("{prefix}.head"));
    let prev_gen = read_head_gen(&head_path).unwrap_or(0);
    let next_gen = prev_gen + 1;

    let cart_path = dir.join(format!("{prefix}.g{next_gen}.dotengram"));
    write_atomic_durable(&cart_path, payload)?;

    let hash = fnv1a_64(payload);
    let crc = crc32(payload);
    let head_txt = format!(
        "gen={next_gen}\nbytes={}\nfnv1a={hash:016x}\ncrc32={crc:08x}\n",
        payload.len()
    );
    write_atomic_durable(&head_path, head_txt.as_bytes())?;

    let (mut deleted, mut skipped) = (0usize, 0usize);
    if run_gc && next_gen > 1 {
        let (d, s) = gen_gc(dir, prefix, next_gen);
        deleted = d;
        skipped = s;
    }
    Ok((next_gen, deleted, skipped))
}

fn read_head_gen(head_path: &Path) -> Option<u64> {
    let txt = fs::read_to_string(head_path).ok()?;
    for line in txt.lines() {
        if let Some(v) = line.strip_prefix("gen=") {
            if let Ok(g) = v.trim().parse::<u64>() {
                return Some(g);
            }
        }
    }
    None
}

pub fn gen_gc(dir: &Path, prefix: &str, live_gen: u64) -> (usize, usize) {
    let mut deleted = 0usize;
    let mut skipped = 0usize;
    let pfx = format!("{prefix}.g");
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let name = ent.file_name();
            let Some(ns) = name.to_str() else { continue };
            if !ns.starts_with(&pfx) {
                continue;
            }
            let mid = if let Some(rest) = ns.strip_suffix(".dotengram") {
                &rest[pfx.len()..]
            } else if let Some(rest) = ns.strip_suffix(".engram") {
                &rest[pfx.len()..]
            } else {
                continue;
            };
            let Ok(g) = mid.parse::<u64>() else { continue };
            if g == live_gen {
                continue;
            }
            let lease_path = dir.join(format!("{prefix}.g{g}.lease"));
            if let Ok(_lk) = FileLock::open(&lease_path, true, true) {
                if fs::remove_file(ent.path()).is_ok() {
                    let _ = fs::remove_file(&lease_path);
                    deleted += 1;
                }
            } else {
                skipped += 1;
            }
        }
    }
    (deleted, skipped)
}
