/*
 * engram_os.h — Cross-Platform OS Abstraction & Windows-Safe Generation-Numbered
 *               Cartridge Hot-Swap Protocol (Pure C11, POSIX + Win32 + macOS)
 *
 * Solves Windows `ERROR_SHARING_VIOLATION` on active `mmap`/`MapViewOfFile` cartridges:
 *   - NEVER overwrites or renames an active `.engram` file.
 *   - Writes immutable `project.g<N>.engram`, fsyncs, then atomically swaps the tiny
 *     64-byte `project.head` manifest (which readers read-and-close in <10 us, NEVER mmap!).
 *   - Per-generation reader lease lock + safe GC skips any generation still held open by
 *     a reader (or returning `ERROR_SHARING_VIOLATION` on Win32) and cleans it on a later pass.
 */

#ifndef ENGRAM_OS_H
#define ENGRAM_OS_H

#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#if !defined(_WIN32)
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <io.h>
#include <windows.h>
#include <psapi.h>
#if defined(_MSC_VER)
#pragma comment(lib, "psapi.lib")
#endif
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach/mach.h>
#endif
#endif

#define ENGRAM_OK          0
#define ENGRAM_E_IO       -1
#define ENGRAM_E_SHARING  -2
#define ENGRAM_E_CORRUPT  -3
#define ENGRAM_E_NOTFOUND -4

#define ENGRAM_HEAD_MAGIC 0x44484745u /* "EGHD" */
#define ENGRAM_HEAD_VER   1u

/* 64-byte atomic generation manifest (NEVER mmapped; open-read-close in <10 us) */
typedef struct {
    uint32_t magic;        /* ENGRAM_HEAD_MAGIC */
    uint32_t version;      /* ENGRAM_HEAD_VER */
    uint64_t generation;   /* monotonically increasing 1, 2, ... */
    uint64_t cart_size;    /* exact byte size of project.g<N>.engram */
    uint64_t cart_hash64;  /* FNV-1a 64-bit integrity hash of cartridge bytes */
    uint64_t prev_gen;     /* previous generation (0 if initial) */
    uint32_t flags;        /* reserved flags */
    uint8_t  reserved[16]; /* zero-filled */
    uint32_t header_crc32; /* IEEE CRC32 over first 60 bytes */
} EngramHeadManifest;

_Static_assert(sizeof(EngramHeadManifest) == 64, "EngramHeadManifest must be exactly 64 bytes");

typedef struct {
    void  *data;
    size_t size;
#if defined(_WIN32)
    HANDLE h_file;
    HANDLE h_map;
#endif
} EngramOsMap;

typedef struct {
#if defined(_WIN32)
    HANDLE h_lock;
#else
    int fd;
#endif
    int locked;
} EngramOsLock;

/* =========================================================================
 * -O3-Immune Cryptographic / GDPR Memory Wipe (`engram_secure_zero`)
 * ========================================================================= */

static inline void engram_secure_zero(void *ptr, size_t n) {
    if (!ptr || n == 0u) return;
#if defined(_WIN32)
    SecureZeroMemory(ptr, n);
#else
    volatile uint8_t *vp = (volatile uint8_t *)ptr;
    while (n--) *vp++ = 0u;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
#endif
}

/* =========================================================================
 * Hashing & CRC32 (Zero external dependencies)
 * ========================================================================= */

static inline uint64_t engram_os_fnv1a64(const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static inline uint32_t engram_os_crc32(const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (crc & 1u) ? 0xFFFFFFFFu : 0u;
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

/* =========================================================================
 * High-Resolution Clock & Sleep & Peak RSS
 * ========================================================================= */

static inline double engram_os_now_ms(void) {
#if defined(_WIN32)
    static LARGE_INTEGER freq;
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER cur;
    QueryPerformanceCounter(&cur);
    return (double)cur.QuadPart * 1000.0 / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
#endif
}

static inline void engram_os_sleep_us(unsigned int us) {
#if defined(_WIN32)
    DWORD ms = (DWORD)(us / 1000u);
    Sleep(ms > 0 ? ms : 1u);
#else
    struct timespec ts;
    ts.tv_sec = (time_t)(us / 1000000u);
    ts.tv_nsec = (long)((us % 1000000u) * 1000u);
    nanosleep(&ts, NULL);
#endif
}

static inline double engram_os_peak_rss_mib(void) {
#if defined(_WIN32)
    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return (double)pmc.PeakWorkingSetSize / (1024.0 * 1024.0);
    }
    return 0.0;
#elif defined(__APPLE__)
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return (double)ru.ru_maxrss / (1024.0 * 1024.0);
#else
    FILE *f = fopen("/proc/self/status", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "VmHWM:", 6) == 0) {
                long kb = 0;
                if (sscanf(line + 6, "%ld", &kb) == 1 && kb > 0) {
                    fclose(f);
                    return (double)kb / 1024.0;
                }
            }
        }
        fclose(f);
    }
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return (double)ru.ru_maxrss / 1024.0;
#endif
}

/* =========================================================================
 * UTF-8 Path Helpers (Win32 Wide-Char Safe)
 * ========================================================================= */

#if defined(_WIN32)
static inline int engram_utf8_to_wide(const char *utf8, wchar_t *out, int out_cap) {
    int n = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, out, out_cap);
    return (n > 0) ? ENGRAM_OK : ENGRAM_E_IO;
}
#endif

/* =========================================================================
 * Memory Mapping (Win32 MapViewOfFile with SHARE_READ|WRITE|DELETE / POSIX mmap)
 * ========================================================================= */

static inline int engram_os_mmap_ro(const char *path, EngramOsMap *out) {
    memset(out, 0, sizeof(*out));
#if defined(_WIN32)
    wchar_t wpath[1024];
    if (engram_utf8_to_wide(path, wpath, 1024) != ENGRAM_OK) return ENGRAM_E_IO;
    HANDLE hf = CreateFileW(
        wpath, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return ENGRAM_E_NOTFOUND;
        if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) return ENGRAM_E_SHARING;
        return ENGRAM_E_IO;
    }
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart <= 0) { CloseHandle(hf); return ENGRAM_E_IO; }
    HANDLE hm = CreateFileMappingW(hf, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!hm) { CloseHandle(hf); return ENGRAM_E_IO; }
    void *p = MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 0);
    if (!p) { CloseHandle(hm); CloseHandle(hf); return ENGRAM_E_IO; }
    out->data = p; out->size = (size_t)sz.QuadPart; out->h_file = hf; out->h_map = hm;
    return ENGRAM_OK;
#else
    int fd = open(path, O_RDONLY);
    if (fd < 0) return (errno == ENOENT) ? ENGRAM_E_NOTFOUND : ENGRAM_E_IO;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); return ENGRAM_E_IO; }
    void *p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED) return ENGRAM_E_IO;
    out->data = p; out->size = (size_t)st.st_size;
    return ENGRAM_OK;
#endif
}

static inline void engram_os_munmap(EngramOsMap *m) {
    if (!m || !m->data) return;
#if defined(_WIN32)
    UnmapViewOfFile(m->data);
    if (m->h_map) CloseHandle(m->h_map);
    if (m->h_file) CloseHandle(m->h_file);
#else
    munmap(m->data, m->size);
#endif
    memset(m, 0, sizeof(*m));
}

/* =========================================================================
 * File Locks (Win32 LockFileEx / POSIX flock) — Shared (Reader) & Exclusive (Writer/GC)
 * ========================================================================= */

static inline int engram_os_lock_open(const char *path, int exclusive, int nonblock, EngramOsLock *out) {
    memset(out, 0, sizeof(*out));
#if defined(_WIN32)
    wchar_t wpath[1024];
    if (engram_utf8_to_wide(path, wpath, 1024) != ENGRAM_OK) return ENGRAM_E_IO;
    HANDLE h = CreateFileW(
        wpath, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return ENGRAM_E_IO;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    DWORD flags = 0;
    if (exclusive) flags |= LOCKFILE_EXCLUSIVE_LOCK;
    if (nonblock)  flags |= LOCKFILE_FAIL_IMMEDIATELY;
    if (!LockFileEx(h, flags, 0, 1, 0, &ov)) {
        DWORD err = GetLastError();
        CloseHandle(h);
        if (err == ERROR_LOCK_VIOLATION || err == ERROR_SHARING_VIOLATION) return ENGRAM_E_SHARING;
        return ENGRAM_E_IO;
    }
    out->h_lock = h;
    out->locked = 1;
    return ENGRAM_OK;
#else
    int fd = open(path, O_CREAT | O_RDWR, 0644);
    if (fd < 0) return ENGRAM_E_IO;
    int op = exclusive ? LOCK_EX : LOCK_SH;
    if (nonblock) op |= LOCK_NB;
    if (flock(fd, op) != 0) {
        int e = errno;
        close(fd);
        return (e == EWOULDBLOCK || e == EAGAIN) ? ENGRAM_E_SHARING : ENGRAM_E_IO;
    }
    out->fd = fd;
    out->locked = 1;
    return ENGRAM_OK;
#endif
}

static inline void engram_os_lock_close(EngramOsLock *lk) {
    if (!lk || !lk->locked) return;
#if defined(_WIN32)
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    UnlockFileEx(lk->h_lock, 0, 1, 0, &ov);
    CloseHandle(lk->h_lock);
    lk->h_lock = INVALID_HANDLE_VALUE;
#else
    flock(lk->fd, LOCK_UN);
    close(lk->fd);
    lk->fd = -1;
#endif
    lk->locked = 0;
}

/* =========================================================================
 * Durable Write + Atomic Replace + Safe Unlink
 * ========================================================================= */

static inline int engram_os_write_durable(const char *path, const void *buf, size_t n) {
#if defined(_WIN32)
    wchar_t wpath[1024];
    if (engram_utf8_to_wide(path, wpath, 1024) != ENGRAM_OK) return ENGRAM_E_IO;
    HANDLE h = CreateFileW(wpath, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return ENGRAM_E_IO;
    const uint8_t *p = (const uint8_t *)buf;
    size_t left = n;
    while (left > 0) {
        DWORD chunk = (left > 0x40000000u) ? 0x40000000u : (DWORD)left;
        DWORD wrote = 0;
        if (!WriteFile(h, p, chunk, &wrote, NULL) || wrote == 0) { CloseHandle(h); return ENGRAM_E_IO; }
        p += wrote; left -= wrote;
    }
    FlushFileBuffers(h);
    CloseHandle(h);
    return ENGRAM_OK;
#else
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) return ENGRAM_E_IO;
    const uint8_t *p = (const uint8_t *)buf;
    size_t left = n;
    while (left > 0) {
        ssize_t w = write(fd, p, left);
        if (w <= 0) {
            if (errno == EINTR) continue;
            close(fd);
            return ENGRAM_E_IO;
        }
        p += (size_t)w; left -= (size_t)w;
    }
    fsync(fd);
    close(fd);
    return ENGRAM_OK;
#endif
}

static inline int engram_os_read_exact(const char *path, void *buf, size_t n) {
#if defined(_WIN32)
    wchar_t wpath[1024];
    if (engram_utf8_to_wide(path, wpath, 1024) != ENGRAM_OK) return ENGRAM_E_IO;
    HANDLE h = CreateFileW(
        wpath, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return ENGRAM_E_NOTFOUND;
        if (err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED) return ENGRAM_E_SHARING;
        return ENGRAM_E_IO;
    }
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, (DWORD)n, &got, NULL);
    CloseHandle(h);
    return (ok && (size_t)got == n) ? ENGRAM_OK : ENGRAM_E_IO;
#else
    int fd = open(path, O_RDONLY);
    if (fd < 0) return (errno == ENOENT) ? ENGRAM_E_NOTFOUND : ENGRAM_E_IO;
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            close(fd);
            return ENGRAM_E_IO;
        }
        got += (size_t)r;
    }
    close(fd);
    return ENGRAM_OK;
#endif
}

static inline int engram_os_atomic_replace(const char *src_tmp, const char *dst_path) {
#if defined(_WIN32)
    wchar_t wsrc[1024], wdst[1024];
    if (engram_utf8_to_wide(src_tmp, wsrc, 1024) != ENGRAM_OK) return ENGRAM_E_IO;
    if (engram_utf8_to_wide(dst_path, wdst, 1024) != ENGRAM_OK) return ENGRAM_E_IO;
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (MoveFileExW(wsrc, wdst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return ENGRAM_OK;
        }
        DWORD err = GetLastError();
        if (err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED) {
            engram_os_sleep_us(250u * (unsigned int)(attempt + 1));
            continue;
        }
        return ENGRAM_E_IO;
    }
    return ENGRAM_E_SHARING;
#else
    return (rename(src_tmp, dst_path) == 0) ? ENGRAM_OK : ENGRAM_E_IO;
#endif
}

/* SIGKILL- & Concurrency-Proof Atomic Write: write(PID.tmp) -> fsync -> atomic rename -> dir fsync! */
static inline int engram_os_write_atomic_durable(const char *path, const void *buf, size_t n) {
    unsigned long pid_v = 0;
#if defined(_WIN32)
    pid_v = (unsigned long)GetCurrentProcessId();
#else
    pid_v = (unsigned long)getpid();
#endif
    char tmp[1088];
    snprintf(tmp, sizeof(tmp), "%.1000s.%lu.atom.tmp", path, pid_v);
    int rc = engram_os_write_durable(tmp, buf, n);
    if (rc != ENGRAM_OK) {
#if defined(_WIN32)
        wchar_t wt[1088];
        if (engram_utf8_to_wide(tmp, wt, 1088) == ENGRAM_OK) DeleteFileW(wt);
#else
        unlink(tmp);
#endif
        return rc;
    }
    rc = engram_os_atomic_replace(tmp, path);
    if (rc != ENGRAM_OK) {
#if defined(_WIN32)
        wchar_t wt[1088];
        if (engram_utf8_to_wide(tmp, wt, 1088) == ENGRAM_OK) DeleteFileW(wt);
#else
        unlink(tmp);
#endif
        return rc;
    }
#if !defined(_WIN32)
    {
        char pdir[1024];
        snprintf(pdir, sizeof(pdir), "%.1020s", path);
        char *sl = strrchr(pdir, '/');
        const char *dtarget = ".";
        if (sl) { *sl = '\0'; dtarget = pdir[0] ? pdir : "/"; }
        int dfd = open(dtarget, O_RDONLY);
        if (dfd >= 0) { (void)fsync(dfd); close(dfd); }
    }
#endif
    return ENGRAM_OK;
}

static inline int engram_os_fseek64(FILE *f, int64_t off, int whence) {
#if defined(_WIN32)
    return _fseeki64(f, (__int64)off, whence);
#else
    return fseeko(f, (off_t)off, whence);
#endif
}

static inline int64_t engram_os_ftell64(FILE *f) {
#if defined(_WIN32)
    return (int64_t)_ftelli64(f);
#else
    return (int64_t)ftello(f);
#endif
}

static inline int engram_os_fsync_file(FILE *f) {
    if (!f) return ENGRAM_E_IO;
    if (fflush(f) != 0) return ENGRAM_E_IO;
#if defined(_WIN32)
    intptr_t osfh = _get_osfhandle(_fileno(f));
    if (osfh == -1) return ENGRAM_E_IO;
    return FlushFileBuffers((HANDLE)osfh) ? ENGRAM_OK : ENGRAM_E_IO;
#else
    return (fsync(fileno(f)) == 0) ? ENGRAM_OK : ENGRAM_E_IO;
#endif
}

static inline int engram_os_ftruncate64(FILE *f, int64_t new_size) {
    if (!f || new_size < 0) return ENGRAM_E_IO;
    if (fflush(f) != 0) return ENGRAM_E_IO;
#if defined(_WIN32)
    return (_chsize_s(_fileno(f), (__int64)new_size) == 0) ? ENGRAM_OK : ENGRAM_E_IO;
#else
    return (ftruncate(fileno(f), (off_t)new_size) == 0) ? ENGRAM_OK : ENGRAM_E_IO;
#endif
}

static inline int engram_os_unlink(const char *path) {
#if defined(_WIN32)
    wchar_t wpath[1024];
    if (engram_utf8_to_wide(path, wpath, 1024) != ENGRAM_OK) return ENGRAM_E_IO;
    if (DeleteFileW(wpath)) return ENGRAM_OK;
    DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND) return ENGRAM_OK;
    if (err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED) return ENGRAM_E_SHARING;
    return ENGRAM_E_IO;
#else
    if (unlink(path) == 0 || errno == ENOENT) return ENGRAM_OK;
    return ENGRAM_E_IO;
#endif
}

/* =========================================================================
 * Generation-Numbered Cartridge Protocol (`<prefix>.g<N>.engram` + `<prefix>.head`)
 * ========================================================================= */

static inline void engram_gen_paths(
    const char *dir, const char *prefix, uint64_t gen,
    char *cart_path, size_t cart_cap,
    char *lease_path, size_t lease_cap
) {
    if (cart_path)  snprintf(cart_path, cart_cap, "%s/%s.g%llu.engram", dir, prefix, (unsigned long long)gen);
    if (lease_path) snprintf(lease_path, lease_cap, "%s/%s.g%llu.lease", dir, prefix, (unsigned long long)gen);
}

static inline int engram_head_read(const char *dir, const char *prefix, EngramHeadManifest *out) {
    char head_path[1024];
    snprintf(head_path, sizeof(head_path), "%s/%s.head", dir, prefix);
    for (int attempt = 0; attempt < 8; ++attempt) {
        int rc = engram_os_read_exact(head_path, out, sizeof(*out));
        if (rc == ENGRAM_E_NOTFOUND) return ENGRAM_E_NOTFOUND;
        if (rc == ENGRAM_OK && out->magic == ENGRAM_HEAD_MAGIC && out->version == ENGRAM_HEAD_VER) {
            uint32_t expect = engram_os_crc32(out, sizeof(*out) - sizeof(uint32_t));
            if (expect == out->header_crc32) return ENGRAM_OK;
        }
        engram_os_sleep_us(200u);
    }
    return ENGRAM_E_CORRUPT;
}

typedef struct {
    EngramHeadManifest head;
    EngramOsMap        map;
    EngramOsLock       lease;
    uint64_t           generation;
} EngramGenReader;

/*
 * Windows-safe reader acquire:
 *   1) Reads 64-byte `<prefix>.head` (open-read-close, never mmapped).
 *   2) Acquires shared lease (`LOCK_SH`) on `<prefix>.g<N>.lease` so GC knows gen N is live.
 *   3) Re-verifies `<prefix>.g<N>.engram` exists and maps read-only + verifies size/hash.
 */
static inline int engram_gen_reader_open(
    const char *dir, const char *prefix, EngramGenReader *out, int verify_hash
) {
    memset(out, 0, sizeof(*out));
    for (int attempt = 0; attempt < 8; ++attempt) {
        EngramHeadManifest h;
        int rc = engram_head_read(dir, prefix, &h);
        if (rc != ENGRAM_OK) return rc;

        char cpath[1024], lpath[1024];
        engram_gen_paths(dir, prefix, h.generation, cpath, sizeof(cpath), lpath, sizeof(lpath));

        EngramOsLock lease;
        if (engram_os_lock_open(lpath, /*exclusive=*/0, /*nonblock=*/1, &lease) != ENGRAM_OK) {
            /* Writer GC may be deleting an already-superseded generation; retry fresh head! */
            engram_os_sleep_us(250u);
            continue;
        }
        EngramOsMap m;
        int mrc = engram_os_mmap_ro(cpath, &m);
        if (mrc != ENGRAM_OK) {
            engram_os_lock_close(&lease);
            engram_os_sleep_us(250u);
            continue;
        }
        if (m.size != (size_t)h.cart_size) {
            engram_os_munmap(&m);
            engram_os_lock_close(&lease);
            return ENGRAM_E_CORRUPT;
        }
        if (verify_hash && engram_os_fnv1a64(m.data, m.size) != h.cart_hash64) {
            engram_os_munmap(&m);
            engram_os_lock_close(&lease);
            return ENGRAM_E_CORRUPT;
        }
        out->head = h;
        out->map = m;
        out->lease = lease;
        out->generation = h.generation;
        return ENGRAM_OK;
    }
    return ENGRAM_E_SHARING;
}

static inline void engram_gen_reader_close(EngramGenReader *r) {
    if (!r) return;
    engram_os_munmap(&r->map);
    engram_os_lock_close(&r->lease);
    memset(r, 0, sizeof(*r));
}

/*
 * Safe Garbage Collection of unreferenced old generations (`gen < keep_min_gen`):
 *   - Acquires non-blocking EXCLUSIVE lease (`LOCK_EX | LOCK_NB`) on `<prefix>.g<old>.lease`.
 *   - If ANY reader currently holds `LOCK_SH`, returns immediately (`skipped_busy++`) — ZERO
 *     sharing violation and ZERO reader interruption (identical to Windows `ERROR_SHARING_VIOLATION` guard!).
 *   - Otherwise unlinks `.g<old>.engram` and `.g<old>.lease` cleanly.
 */
static inline int engram_gen_gc(
    const char *dir, const char *prefix, uint64_t keep_min_gen,
    int *deleted_out, int *skipped_busy_out
) {
    int deleted = 0, skipped = 0;
#if !defined(_WIN32)
    DIR *dp = opendir(dir);
    if (!dp) return ENGRAM_E_IO;
    char pat[256];
    snprintf(pat, sizeof(pat), "%s.g", prefix);
    size_t pat_len = strlen(pat);
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strncmp(de->d_name, pat, pat_len) != 0) continue;
        const char *num_s = de->d_name + pat_len;
        char *endp = NULL;
        unsigned long long g = strtoull(num_s, &endp, 10);
        if (!endp || strcmp(endp, ".engram") != 0) continue;
        if ((uint64_t)g >= keep_min_gen) continue;

        char cpath[1024], lpath[1024];
        engram_gen_paths(dir, prefix, (uint64_t)g, cpath, sizeof(cpath), lpath, sizeof(lpath));

        EngramOsLock ex_lk;
        int lrc = engram_os_lock_open(lpath, /*exclusive=*/1, /*nonblock=*/1, &ex_lk);
        if (lrc == ENGRAM_E_SHARING) {
            skipped++;
            continue;
        }
        if (lrc != ENGRAM_OK) continue;

        int urc = engram_os_unlink(cpath);
        engram_os_lock_close(&ex_lk);
        if (urc == ENGRAM_OK) {
            engram_os_unlink(lpath);
            deleted++;
        } else if (urc == ENGRAM_E_SHARING) {
            skipped++;
        }
    }
    closedir(dp);
#else
    char pat[1024];
    snprintf(pat, sizeof(pat), "%s/%s.g*.engram", dir, prefix);
    wchar_t wpat[1024];
    if (engram_utf8_to_wide(pat, wpat, 1024) != ENGRAM_OK) return ENGRAM_E_IO;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(wpat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            char name[512];
            WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name, sizeof(name), NULL, NULL);
            size_t plen = strlen(prefix) + 2u;
            if (strlen(name) <= plen) continue;
            char *endp = NULL;
            unsigned long long g = strtoull(name + plen, &endp, 10);
            if (!endp || strcmp(endp, ".engram") != 0) continue;
            if ((uint64_t)g >= keep_min_gen) continue;
            char cpath[1024], lpath[1024];
            engram_gen_paths(dir, prefix, (uint64_t)g, cpath, sizeof(cpath), lpath, sizeof(lpath));
            EngramOsLock ex_lk;
            int lrc = engram_os_lock_open(lpath, 1, 1, &ex_lk);
            if (lrc == ENGRAM_E_SHARING) { skipped++; continue; }
            if (lrc != ENGRAM_OK) continue;
            int urc = engram_os_unlink(cpath);
            engram_os_lock_close(&ex_lk);
            if (urc == ENGRAM_OK) { engram_os_unlink(lpath); deleted++; }
            else if (urc == ENGRAM_E_SHARING) { skipped++; }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
#endif
    if (deleted_out) *deleted_out = deleted;
    if (skipped_busy_out) *skipped_busy_out = skipped;
    return ENGRAM_OK;
}

/*
 * Atomic Windows-Safe Generation Publish (`project.g<N+1>.engram` + `project.head` swap + safe GC)
 */
static inline int engram_gen_publish(
    const char *dir, const char *prefix,
    const void *cart_bytes, size_t cart_size,
    uint64_t keep_recent_gens,
    uint64_t *new_gen_out,
    int *gc_deleted_out, int *gc_skipped_out
) {
    char wlock_path[1024], head_path[1024], head_tmp[1024];
    snprintf(wlock_path, sizeof(wlock_path), "%s/%s.writer.lock", dir, prefix);
    snprintf(head_path, sizeof(head_path), "%s/%s.head", dir, prefix);

    EngramOsLock wlk;
    if (engram_os_lock_open(wlock_path, /*exclusive=*/1, /*nonblock=*/0, &wlk) != ENGRAM_OK) {
        return ENGRAM_E_IO;
    }

    uint64_t prev_gen = 0;
    EngramHeadManifest cur;
    if (engram_head_read(dir, prefix, &cur) == ENGRAM_OK) {
        prev_gen = cur.generation;
    }
    uint64_t next_gen = prev_gen + 1ULL;

    char cpath[1024], lpath[1024];
    engram_gen_paths(dir, prefix, next_gen, cpath, sizeof(cpath), lpath, sizeof(lpath));

    /* 1. Write immutable cartridge file `project.g<N+1>.engram` + fsync */
    if (engram_os_write_durable(cpath, cart_bytes, cart_size) != ENGRAM_OK) {
        engram_os_lock_close(&wlk);
        return ENGRAM_E_IO;
    }

    /* 2. Build & write 64-byte manifest to tmp file + fsync */
    EngramHeadManifest nh;
    memset(&nh, 0, sizeof(nh));
    nh.magic = ENGRAM_HEAD_MAGIC;
    nh.version = ENGRAM_HEAD_VER;
    nh.generation = next_gen;
    nh.cart_size = (uint64_t)cart_size;
    nh.cart_hash64 = engram_os_fnv1a64(cart_bytes, cart_size);
    nh.prev_gen = prev_gen;
    nh.flags = 0;
    nh.header_crc32 = engram_os_crc32(&nh, sizeof(nh) - sizeof(uint32_t));

    snprintf(head_tmp, sizeof(head_tmp), "%s/%s.head.tmp.%llu", dir, prefix, (unsigned long long)next_gen);
    if (engram_os_write_durable(head_tmp, &nh, sizeof(nh)) != ENGRAM_OK) {
        engram_os_lock_close(&wlk);
        return ENGRAM_E_IO;
    }

    /* 3. Atomically replace tiny 64-byte `project.head` */
    int sw = engram_os_atomic_replace(head_tmp, head_path);
    if (sw != ENGRAM_OK) {
        engram_os_unlink(head_tmp);
        engram_os_lock_close(&wlk);
        return sw;
    }

    /* 4. Safe GC of old unreferenced generations */
    uint64_t keep_min = (next_gen > keep_recent_gens) ? (next_gen - keep_recent_gens) : 1ULL;
    engram_gen_gc(dir, prefix, keep_min, gc_deleted_out, gc_skipped_out);

    engram_os_lock_close(&wlk);
    if (new_gen_out) *new_gen_out = next_gen;
    return ENGRAM_OK;
}

#endif /* ENGRAM_OS_H */
