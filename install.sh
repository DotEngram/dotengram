#!/usr/bin/env sh
# DotEngram (.dotengram) Minimal Zero-Dependency POSIX Installer (Apache-2.0)
# Homepage: https://dotengram.com | Source: https://github.com/DotEngram/dotengram
# Downloads the SHA-256-verified Pure-Rust `dotengram` binary, then hands off
# model setup and AI tool wiring to compiled Rust (`dotengram connect` / `dotengram disconnect`).

print_usage() {
  cat <<EOF
Usage: sh install.sh [OPTIONS]
  --prefix <dir>      Install directory prefix (default: \$HOME/.local)
  --version <tag>     Release tag to download (default: latest)
  --from-source       Build from local checkout Cargo.toml (rejected when piped)
  --english | --multilingual | --no-model
  --auto-save | --no-auto-save | --with-handoff | --no-handoff
  --connect | --connect-only | --no-hooks | --custom | -y, --yes
  --uninstall-hooks   Remove DotEngram hooks, MCP entries & plugins ('dotengram disconnect')
  --dry-run           Print platform and plan without writing any files
EOF
}

detect_piped() {
  case "$(basename -- "$1" 2>/dev/null || echo "$1")" in
    sh|-sh|dash|-dash|bash|-bash|zsh|-zsh|ash|-ash|ksh|-ksh) echo "1" ;;
    *) [ -f "$1" ] && echo "0" || echo "1" ;;
  esac
}

is_interactive() {
  [ "${DOTENGRAM_NONINTERACTIVE:-0}" = "1" ] || [ -n "${CI:-}" ] || [ "${DEBIAN_FRONTEND:-}" = "noninteractive" ] && return 1
  [ "${DOTENGRAM_FORCE_TTY:-0}" = "1" ] && return 0
  [ -t 1 ] && ( : < /dev/tty ) 2>/dev/null && return 0
  [ -t 0 ] && [ -t 1 ] && return 0
  return 1
}

# Returns non-zero on EOF / Ctrl-D — callers MUST cancel with 0 files written.
prompt_read() {
  REPLY=""
  if [ -t 0 ] || [ "${DOTENGRAM_FORCE_TTY:-0}" = "1" ]; then
    IFS= read -r REPLY || return 1
  elif ( : < /dev/tty ) 2>/dev/null; then
    IFS= read -r REPLY < /dev/tty || return 1
  else
    return 1
  fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else echo ""; fi
}

download_file() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL --connect-timeout 10 --max-time 60 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -qO "$2" --timeout=15 "$1"
  else return 1; fi
}

detect_tools_csv() {
  out=""
  if [ -d "${HOME}/.claude" ] || [ -f "${HOME}/.claude.json" ] || command -v claude >/dev/null 2>&1; then out="${out:+${out}, }Claude Code"; fi
  if [ -d "${HOME}/.codex" ] || command -v codex >/dev/null 2>&1; then out="${out:+${out}, }Codex"; fi
  if [ -d "${HOME}/.gemini" ] || [ -d "${HOME}/.t3" ] || command -v gemini >/dev/null 2>&1; then out="${out:+${out}, }Gemini CLI"; fi
  if [ -d "${HOME}/.config/opencode" ] || command -v opencode >/dev/null 2>&1; then out="${out:+${out}, }OpenCode"; fi
  if [ -d "${HOME}/.cursor" ]; then out="${out:+${out}, }Cursor"; fi
  printf '%s' "${out}"
}

find_installed_bin() {
  if [ -x "${PREFIX}/bin/dotengram" ]; then printf '%s' "${PREFIX}/bin/dotengram"
  elif command -v dotengram >/dev/null 2>&1; then command -v dotengram
  else printf ''; fi
}

main() {
  set -eu
  REPO="DotEngram/dotengram"; PREFIX="${PREFIX:-$HOME/.local}"; VERSION="${DOTENGRAM_VERSION:-latest}"
  FROM_SOURCE=0; DRY_RUN=0; CONNECT_ONLY=0; UNINSTALL_HOOKS=0; YES_MODE=0; CUSTOM_MODE=0
  CONNECT_MODE="auto"; MODEL_CHOICE="engram-1"; AUTO_SAVE=1; WITH_HANDOFF=0; CONNECT_FLAGS=""
  [ "${DOTENGRAM_NO_MODEL:-0}" = "1" ] && { MODEL_CHOICE="none"; CONNECT_FLAGS=" --no-model"; }

  IS_PIPED="$(detect_piped "$0")"
  if [ "${IS_PIPED}" -eq 1 ]; then SCRIPT_DIR=""; CONNECT_FLAGS="${CONNECT_FLAGS} --piped"
  else SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"; fi

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --prefix) shift; [ "$#" -gt 0 ] || { echo "install.sh: --prefix requires a directory" >&2; exit 2; }; PREFIX="$1" ;;
      --prefix=*) PREFIX="${1#--prefix=}" ;;
      --version) shift; [ "$#" -gt 0 ] || { echo "install.sh: --version requires a tag" >&2; exit 2; }; VERSION="$1" ;;
      --version=*) VERSION="${1#--version=}" ;;
      --from-source) FROM_SOURCE=1 ;;
      --dry-run) DRY_RUN=1 ;;
      --yes|-y) YES_MODE=1; CONNECT_FLAGS="${CONNECT_FLAGS} --yes" ;;
      --connect) CONNECT_MODE="yes"; CONNECT_FLAGS="${CONNECT_FLAGS} --connect" ;;
      --connect-only|--hooks-only) CONNECT_ONLY=1; CONNECT_MODE="yes" ;;
      --no-hooks|--no-connect) CONNECT_MODE="no"; CONNECT_FLAGS="${CONNECT_FLAGS} --no-hooks" ;;
      --custom|--interactive) CUSTOM_MODE=1; CONNECT_FLAGS="${CONNECT_FLAGS} --custom" ;;
      --english) MODEL_CHOICE="engram-1"; CONNECT_FLAGS="${CONNECT_FLAGS} --english" ;;
      --multilingual) MODEL_CHOICE="engram-1-multilingual"; CONNECT_FLAGS="${CONNECT_FLAGS} --multilingual" ;;
      --no-model) MODEL_CHOICE="none"; CONNECT_FLAGS="${CONNECT_FLAGS} --no-model" ;;
      --auto-save) AUTO_SAVE=1; CONNECT_FLAGS="${CONNECT_FLAGS} --auto-save" ;;
      --no-auto-save) AUTO_SAVE=0; CONNECT_FLAGS="${CONNECT_FLAGS} --no-auto-save" ;;
      --with-handoff) WITH_HANDOFF=1; CONNECT_FLAGS="${CONNECT_FLAGS} --with-handoff" ;;
      --no-handoff) WITH_HANDOFF=0; CONNECT_FLAGS="${CONNECT_FLAGS} --no-handoff" ;;
      --uninstall-hooks|--disconnect) UNINSTALL_HOOKS=1 ;;
      -h|--help) print_usage; exit 0 ;;
      *) echo "install.sh: unknown option: $1" >&2; exit 2 ;;
    esac
    shift
  done

  if [ "${FROM_SOURCE}" -eq 1 ] && [ "${IS_PIPED}" -eq 1 ]; then
    echo "install.sh: --from-source cannot be used with a piped install; clone https://github.com/${REPO} and run 'sh install.sh --from-source' locally" >&2
    exit 2
  fi

  case "$(uname -s 2>/dev/null || echo u)" in Linux*) OS_NAME="linux" ;; Darwin*) OS_NAME="darwin" ;; *) OS_NAME="unsupported" ;; esac
  case "$(uname -m 2>/dev/null || echo u)" in x86_64|amd64) ARCH_NAME="x86_64" ;; arm64|aarch64) ARCH_NAME="arm64" ;; *) ARCH_NAME="unsupported" ;; esac
  ASSET_NAME="dotengram-${OS_NAME}-${ARCH_NAME}"
  [ "${VERSION}" = "latest" ] && BASE_URL="https://github.com/${REPO}/releases/latest/download" || BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  BIN_URL="${BASE_URL}/${ASSET_NAME}"; SHA_URL="${BASE_URL}/${ASSET_NAME}.sha256"
  DET_LIST="$(detect_tools_csv)"

  if [ "${DRY_RUN}" -eq 1 ]; then
    echo "DotEngram install.sh --dry-run (writes 0 files)"
    echo "  repo:         https://github.com/${REPO}"
    echo "  platform:     ${OS_NAME}/${ARCH_NAME}"
    echo "  target_bin:   ${PREFIX}/bin/dotengram"
    echo "  release_url:  ${BIN_URL}"
    echo "  local_model:  ${MODEL_CHOICE}"
    echo "  detected:     ${DET_LIST:-none}"
    echo "  hook_wiring:  ${CONNECT_MODE} (non-interactive requires --yes or --connect)"
    echo "  auto_save:    $([ "${AUTO_SAVE}" -eq 1 ] && echo "on" || echo "off (--no-auto-save)")"
    echo "  auto_handoff: $([ "${WITH_HANDOFF}" -eq 1 ] && echo "enabled (--with-handoff)" || echo "off (opt-in)")"
    echo "  mode:         $([ "${FROM_SOURCE}" -eq 1 ] && echo "from-source" || echo "release-binary")"
    exit 0
  fi

  if [ "${UNINSTALL_HOOKS}" -eq 1 ]; then
    BIN="$(find_installed_bin)"; [ -n "${BIN}" ] || { echo "install.sh: dotengram binary not found" >&2; exit 1; }
    exec "${BIN}" disconnect
  fi
  if [ "${CONNECT_ONLY}" -eq 1 ]; then
    BIN="$(find_installed_bin)"; [ -n "${BIN}" ] || { echo "install.sh: dotengram binary not found" >&2; exit 1; }
    # shellcheck disable=SC2086
    exec "${BIN}" connect --prefix "${PREFIX}" --connect-only ${CONNECT_FLAGS}
  fi

  # Consent BEFORE downloading or writing any files. EOF / Ctrl-D ALWAYS cancels!
  PRE_CONFIRMED=0
  if [ "${YES_MODE}" -eq 0 ] && is_interactive; then
    case "${MODEL_CHOICE}" in engram-1) MODEL_DESC="English, 20 MB" ;; engram-1-multilingual) MODEL_DESC="Multilingual (14 languages), 68 MB" ;; *) MODEL_DESC="None (lexical only)" ;; esac
    printf '\nDotEngram installer\n\n  Install   %s/bin/dotengram\n  Model     %s\n' "${PREFIX}" "${MODEL_DESC}"
    if [ "${CONNECT_MODE}" = "no" ]; then echo "  Connect   Off (--no-hooks)"
    elif [ -n "${DET_LIST}" ]; then printf '  Connect   %s (detected)\n            Edits their hook & MCP configs, with backups\n' "${DET_LIST}"
    else echo "  Connect   None detected (binary & model only)"; fi
    echo "  Auto-save $([ "${AUTO_SAVE}" -eq 1 ] && echo "On where supported (clear instructions only)" || echo "Off (nudge only)")"
    echo "  Handoff   $([ "${WITH_HANDOFF}" -eq 1 ] && echo "On (Stop/SessionStart hooks)" || echo "Off")"
    echo ""
    while :; do
      if [ "${CUSTOM_MODE}" -eq 0 ]; then printf '[Enter] install   [c] customize   [q] quit: '
      else printf '[Enter] install binary & customize   [q] quit: '; fi
      if ! prompt_read; then printf '\nCancelled. No files were changed.\n'; exit 0; fi
      case "${REPLY}" in
        ""|y|Y|i|I) [ "${CUSTOM_MODE}" -eq 0 ] && PRE_CONFIRMED=1; break ;;
        c|C) CUSTOM_MODE=1; CONNECT_FLAGS="${CONNECT_FLAGS} --custom"; break ;;
        q|Q|n|N) echo "Cancelled. No files were changed."; exit 0 ;;
        *) echo "Please press Enter to continue, c to customize, or q to quit." ;;
      esac
    done
  fi

  SRC_MANIFEST=""
  if [ "${FROM_SOURCE}" -eq 1 ]; then
    [ -n "${SCRIPT_DIR}" ] && [ -f "${SCRIPT_DIR}/Cargo.toml" ] && SRC_MANIFEST="${SCRIPT_DIR}/Cargo.toml" || { echo "install.sh: --from-source requires a local DotEngram checkout" >&2; exit 1; }
    grep -q '^name = "dotengram"' "${SRC_MANIFEST}" 2>/dev/null || { echo "install.sh: refusing --from-source: ${SRC_MANIFEST} is not the DotEngram crate" >&2; exit 1; }
  fi

  mkdir -p "${PREFIX}/bin"
  TMP_BIN="${PREFIX}/bin/.dotengram.install.$$"; TMP_SHA="${PREFIX}/bin/.dotengram.sha256.$$"
  trap 'rm -f "${TMP_BIN}" "${TMP_SHA}"' EXIT

  if [ "${FROM_SOURCE}" -eq 0 ]; then
    [ "${OS_NAME}" != "unsupported" ] && [ "${ARCH_NAME}" != "unsupported" ] || { echo "install.sh: unsupported platform ${OS_NAME}/${ARCH_NAME}" >&2; exit 1; }
    echo "Fetching ${ASSET_NAME} from https://github.com/${REPO}..."
    download_file "${BIN_URL}" "${TMP_BIN}" 2>/dev/null && download_file "${SHA_URL}" "${TMP_SHA}" 2>/dev/null || { echo "install.sh: failed to download ${BIN_URL}" >&2; exit 1; }
    EXPECTED_SHA="$(awk '{print $1}' "${TMP_SHA}" | head -n 1)"; ACTUAL_SHA="$(sha256_file "${TMP_BIN}")"
    [ -n "${EXPECTED_SHA}" ] && [ "${EXPECTED_SHA}" = "${ACTUAL_SHA}" ] || { echo "install.sh: SHA-256 verification failed" >&2; exit 1; }
    echo "SHA-256 verified (${ACTUAL_SHA})"; INSTALLED_VIA="release"
  else
    echo "Building dotengram from source (${SRC_MANIFEST})..."
    "${CARGO:-cargo}" build --release --manifest-path "${SRC_MANIFEST}"
    cp "${SCRIPT_DIR}/target/release/dotengram" "${TMP_BIN}"; INSTALLED_VIA="source"
  fi

  chmod 755 "${TMP_BIN}"; "${TMP_BIN}" security-selftest >/dev/null
  mv -f "${TMP_BIN}" "${PREFIX}/bin/dotengram"; rm -f "${TMP_SHA}"; trap - EXIT
  printf '\n✓ Installed dotengram (%s) → %s/bin/dotengram\n' "${INSTALLED_VIA}" "${PREFIX}"
  "${PREFIX}/bin/dotengram" --version

  [ "${PRE_CONFIRMED}" -eq 1 ] && CONNECT_FLAGS="${CONNECT_FLAGS} --confirmed"
  # shellcheck disable=SC2086
  exec "${PREFIX}/bin/dotengram" connect --prefix "${PREFIX}" ${CONNECT_FLAGS}
}

main "$@"
