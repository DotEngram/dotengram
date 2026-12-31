#!/usr/bin/env sh
# DotEngram (.engram) Zero-Dependency POSIX Installer
# Homepage: https://dotengram.com
# Source:   https://github.com/DotEngram/engram
set -eu

REPO="DotEngram/engram"
PREFIX="${PREFIX:-$HOME/.local}"
CC_BIN="${CC:-cc}"
VERSION="${ENGRAM_VERSION:-latest}"
FROM_SOURCE=0
DRY_RUN=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix)
      shift
      if [ "$#" -eq 0 ]; then
        echo "install.sh: --prefix requires a directory argument" >&2
        exit 2
      fi
      PREFIX="$1"
      ;;
    --prefix=*)
      PREFIX="${1#--prefix=}"
      ;;
    --version)
      shift
      if [ "$#" -eq 0 ]; then
        echo "install.sh: --version requires a tag (e.g. v2.3.0 or latest)" >&2
        exit 2
      fi
      VERSION="$1"
      ;;
    --version=*)
      VERSION="${1#--version=}"
      ;;
    --from-source)
      FROM_SOURCE=1
      ;;
    --dry-run)
      DRY_RUN=1
      ;;
    -h|--help)
      cat <<EOF
Usage: sh install.sh [--prefix <dir>] [--from-source] [--dry-run] [--version <tag|latest>]

Installs the zero-dependency C11 'engram' binary (https://github.com/${REPO}).
  --prefix <dir>   Install directory prefix (default: \$HOME/.local -> \$HOME/.local/bin/engram)
  --from-source    Compile directly from local src/engram.c via \${CC:-cc}
  --dry-run        Print detected platform, URL / build plan, and exit without writing files
  --version <tag>  Release tag to download (default: latest)

Environment: PREFIX, CC, ENGRAM_VERSION
EOF
      exit 0
      ;;
    *)
      echo "install.sh: unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

detect_os() {
  u="$(uname -s 2>/dev/null || echo unknown)"
  case "$u" in
    Linux*)  echo "linux" ;;
    Darwin*) echo "darwin" ;;
    *)       echo "unsupported" ;;
  esac
}

detect_arch() {
  m="$(uname -m 2>/dev/null || echo unknown)"
  case "$m" in
    x86_64|amd64)  echo "x86_64" ;;
    arm64|aarch64) echo "arm64" ;;
    *)             echo "unsupported" ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo ""
  fi
}

download_file() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 10 --max-time 60 -o "$out" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" --timeout=15 "$url"
  else
    return 1
  fi
}

OS_NAME="$(detect_os)"
ARCH_NAME="$(detect_arch)"
ASSET_NAME="engram-${OS_NAME}-${ARCH_NAME}"

if [ "${VERSION}" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi
BIN_URL="${BASE_URL}/${ASSET_NAME}"
SHA_URL="${BASE_URL}/${ASSET_NAME}.sha256"

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SRC_C="${SCRIPT_DIR}/src/engram.c"

if [ "${DRY_RUN}" -eq 1 ]; then
  echo "DotEngram install.sh --dry-run"
  echo "  repo:        https://github.com/${REPO}"
  echo "  platform:    ${OS_NAME}/${ARCH_NAME}"
  echo "  prefix:      ${PREFIX}"
  echo "  target_bin:  ${PREFIX}/bin/engram"
  echo "  release_url: ${BIN_URL}"
  echo "  sha256_url:  ${SHA_URL}"
  if [ "${FROM_SOURCE}" -eq 1 ] || [ -f "${SRC_C}" ]; then
    echo "  source_path: ${SRC_C}"
    echo "  source_cmd:  ${CC_BIN} -std=c11 -O3 -march=native -fopenmp -Wall -Wextra -Werror src/engram.c -lm -pthread -o ${PREFIX}/bin/engram"
  fi
  echo "  mode:        $([ "${FROM_SOURCE}" -eq 1 ] && echo "from-source" || echo "release-binary-with-source-fallback")"
  exit 0
fi

mkdir -p "${PREFIX}/bin"
TMP_BIN="${PREFIX}/bin/.engram.install.$$"
TMP_SHA="${PREFIX}/bin/.engram.sha256.$$"
trap 'rm -f "${TMP_BIN}" "${TMP_SHA}"' EXIT

INSTALLED_VIA=""

if [ "${FROM_SOURCE}" -eq 0 ] && [ "${OS_NAME}" != "unsupported" ] && [ "${ARCH_NAME}" != "unsupported" ]; then
  echo "Fetching ${ASSET_NAME} from https://github.com/${REPO}..."
  if download_file "${BIN_URL}" "${TMP_BIN}" 2>/dev/null && download_file "${SHA_URL}" "${TMP_SHA}" 2>/dev/null; then
    EXPECTED_SHA="$(awk '{print $1}' "${TMP_SHA}" | head -n 1)"
    ACTUAL_SHA="$(sha256_file "${TMP_BIN}")"
    if [ -n "${EXPECTED_SHA}" ] && [ -n "${ACTUAL_SHA}" ] && [ "${EXPECTED_SHA}" = "${ACTUAL_SHA}" ]; then
      echo "SHA-256 verified (${ACTUAL_SHA})"
      INSTALLED_VIA="release"
    else
      echo "install.sh: SHA-256 mismatch or checksum tool missing; rejecting downloaded binary" >&2
      rm -f "${TMP_BIN}" "${TMP_SHA}"
      if [ ! -f "${SRC_C}" ]; then
        exit 1
      fi
    fi
  else
    rm -f "${TMP_BIN}" "${TMP_SHA}"
    if [ -f "${SRC_C}" ]; then
      echo "Prebuilt release not reachable; compiling cleanly from local C11 source..."
    else
      echo "install.sh: failed to download ${BIN_URL} and no local src/engram.c found" >&2
      exit 1
    fi
  fi
fi

if [ -z "${INSTALLED_VIA}" ]; then
  if [ ! -f "${SRC_C}" ]; then
    echo "install.sh: cannot find ${SRC_C} for --from-source build" >&2
    exit 1
  fi
  echo "Building zero-dependency C11 engram with ${CC_BIN}..."
  if "${CC_BIN}" -std=c11 -O3 -march=native -fopenmp -Wall -Wextra -Werror "${SRC_C}" -lm -pthread -o "${TMP_BIN}" 2>/dev/null; then
    echo "Built SIMD + OpenMP native binary"
  else
    "${CC_BIN}" -std=c11 -O3 -DNO_AVX2 -Wpedantic -Wall -Wextra -Werror "${SRC_C}" -lm -pthread -o "${TMP_BIN}"
    echo "Built portable scalar C11 binary"
  fi
  INSTALLED_VIA="source"
fi

chmod 755 "${TMP_BIN}"
"${TMP_BIN}" security-selftest >/dev/null
mv -f "${TMP_BIN}" "${PREFIX}/bin/engram"
rm -f "${TMP_SHA}"
trap - EXIT
echo "Installed engram (${INSTALLED_VIA}) to ${PREFIX}/bin/engram"
"${PREFIX}/bin/engram" --version
