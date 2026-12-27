#!/usr/bin/env bash
# Install the local open-source security tools used by security/run_gates.py.
# Binaries land in security/.tools/ (gitignored). Versions are pinned.
#
#   bash security/tools/ensure_local_tools.sh
#   bash security/tools/ensure_local_tools.sh --semgrep
#   bash security/tools/ensure_local_tools.sh --trivy
#   bash security/tools/ensure_local_tools.sh --db
#   bash security/tools/ensure_local_tools.sh --check
#
# Semgrep needs the Python venv module (python3-venv). Trivy is the upstream
# release binary. Re-running the script does not reinstall a tool that is
# already present at the pinned version. --db downloads the Trivy vulnerability
# DB and Java DB into security/.tools/trivy-cache (needs the network).
# --check reports whether the pinned scanners are in place and downloads nothing.
set -euo pipefail

# The script lives at <security-repo>/tools/. Tools install next to it, whether
# this tree is the standalone fleet repo or the notaire submodule at security/.
SECURITY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLS="$SECURITY_DIR/.tools"
SEMGREP_VERSION="1.180.0"
TRIVY_VERSION="0.75.0"
WANT_SEMGREP=1
WANT_TRIVY=1
WANT_DB=0
WANT_CHECK=0

# Archive and binary SHA-256 values for Trivy 0.75.0, and the Semgrep 1.180.0 wheels.
TRIVY_ARCHIVE_LINUX_64="c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f"
TRIVY_BINARY_LINUX_64="93f9da8e4ba5e0c1c76d8234ed2494cf9afb0a96fd21953e424bb795f3299b8e"
TRIVY_ARCHIVE_LINUX_ARM="a1ee9f6ffb7d112b64ff726a2a0717c21175c1114361391f4a132956751a13b3"
TRIVY_BINARY_LINUX_ARM="869e310e208f0f2e3e90e4f842cc6adaa2b2c046fecbaade481e6b23fcc8f2a9"
TRIVY_ARCHIVE_MACOS_64="291edaa9778acbe4693d067b5ad60ee11570e5ac68296e85595417528ca641e4"
TRIVY_BINARY_MACOS_64="484287e06ab2e4038c42ba396da8637aaaca0967e3e65840563706a0284169b4"
TRIVY_ARCHIVE_MACOS_ARM="4a77108cccf8e55c8d6823e1e759939a622277e66cd0daa3c1fc621ed69e4568"
TRIVY_BINARY_MACOS_ARM="32b84c068e11e5381fc85d3fe2e8ac238659ab22524ce1b2b9dfcbd0b1f7331a"
SEMGREP_WHEEL_LINUX_64="16db2e2706ab814a975eeec25debfad49abba846b7c513d88e041447152f8447"
SEMGREP_WHEEL_LINUX_ARM="cba06f64b10e5ec86a0b3a9757cfdfdf3ce6c2bbdb5e98762aa2a4b0a296f8ca"
SEMGREP_WHEEL_MACOS_64="f074dcfd6a56095fde32c354af27ef0cce6d15607bef42fa50964dd7042b667d"
SEMGREP_WHEEL_MACOS_ARM="9c61070eaa7de785a8318e1d00de6c9151efa660cc3e58c3e2ffd6f5e6180af7"

if [ "${1:-}" = "--semgrep" ]; then
  WANT_TRIVY=0
elif [ "${1:-}" = "--trivy" ]; then
  WANT_SEMGREP=0
elif [ "${1:-}" = "--db" ]; then
  WANT_SEMGREP=0
  WANT_TRIVY=1
  WANT_DB=1
elif [ "${1:-}" = "--check" ]; then
  WANT_CHECK=1
elif [ -n "${1:-}" ]; then
  echo "usage: bash security/tools/ensure_local_tools.sh [--semgrep|--trivy|--db|--check]" >&2
  exit 2
fi

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

redact() {
  printf '%s\n' "$1" | sed -e 's#://[^/@]*@#://#g' -e 's/?[^[:space:]]*//g' -e 's/[Tt]oken=[^[:space:]]*//g'
}

select_platform() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  TRIVY_ASSET=""
  TRIVY_ARCHIVE_SHA=""
  TRIVY_BINARY_SHA=""
  SEMGREP_WHEEL_NAME=""
  SEMGREP_WHEEL_SHA=""
  SEMGREP_WHEEL_URL=""
  case "$os-$arch" in
    Linux-x86_64|Linux-amd64)
      TRIVY_ASSET="Linux-64bit"
      TRIVY_ARCHIVE_SHA="$TRIVY_ARCHIVE_LINUX_64"
      TRIVY_BINARY_SHA="$TRIVY_BINARY_LINUX_64"
      SEMGREP_WHEEL_SHA="$SEMGREP_WHEEL_LINUX_64"
      SEMGREP_WHEEL_NAME="semgrep-${SEMGREP_VERSION}-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_x86_64.whl"
      SEMGREP_WHEEL_URL="https://files.pythonhosted.org/packages/7c/1f/f4af9cc92651f04ab973eac214a62ed23260da9e0696c105b4b9734da453/${SEMGREP_WHEEL_NAME}"
      ;;
    Linux-aarch64|Linux-arm64)
      TRIVY_ASSET="Linux-ARM64"
      TRIVY_ARCHIVE_SHA="$TRIVY_ARCHIVE_LINUX_ARM"
      TRIVY_BINARY_SHA="$TRIVY_BINARY_LINUX_ARM"
      SEMGREP_WHEEL_SHA="$SEMGREP_WHEEL_LINUX_ARM"
      SEMGREP_WHEEL_NAME="semgrep-${SEMGREP_VERSION}-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_aarch64.whl"
      SEMGREP_WHEEL_URL="https://files.pythonhosted.org/packages/38/60/66135de6020e792491b0973d95efc89ef729a38c58106394b2798bf58dda/${SEMGREP_WHEEL_NAME}"
      ;;
    Darwin-x86_64)
      TRIVY_ASSET="macOS-64bit"
      TRIVY_ARCHIVE_SHA="$TRIVY_ARCHIVE_MACOS_64"
      TRIVY_BINARY_SHA="$TRIVY_BINARY_MACOS_64"
      SEMGREP_WHEEL_SHA="$SEMGREP_WHEEL_MACOS_64"
      SEMGREP_WHEEL_NAME="semgrep-${SEMGREP_VERSION}-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-macosx_10_14_x86_64.whl"
      SEMGREP_WHEEL_URL="https://files.pythonhosted.org/packages/6e/94/8ca81606f09f2c33630409f7e1f2ad89c5841f5da062eec8452cee6d51d7/${SEMGREP_WHEEL_NAME}"
      ;;
    Darwin-arm64)
      TRIVY_ASSET="macOS-ARM64"
      TRIVY_ARCHIVE_SHA="$TRIVY_ARCHIVE_MACOS_ARM"
      TRIVY_BINARY_SHA="$TRIVY_BINARY_MACOS_ARM"
      SEMGREP_WHEEL_SHA="$SEMGREP_WHEEL_MACOS_ARM"
      SEMGREP_WHEEL_NAME="semgrep-${SEMGREP_VERSION}-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-macosx_11_0_arm64.whl"
      SEMGREP_WHEEL_URL="https://files.pythonhosted.org/packages/c1/a1/e29003080506e7666ba8225df63632f1ac6417764d4ee991e5dae04f2c0c/${SEMGREP_WHEEL_NAME}"
      ;;
    *)
      echo "unsupported platform ${os} ${arch}" >&2
      exit 1
      ;;
  esac
}

# Semgrep --version needs a trust store and a writable log. Closed in, macOS
# refuses `security find-certificate` and writes under ~/.semgrep.
prepare_semgrep_env() {
  local root="${TMPDIR:-/tmp}"
  mkdir -p "$root"
  export SEMGREP_SEND_METRICS=off
  export SEMGREP_ENABLE_VERSION_CHECK=0
  export SEMGREP_SETTINGS_FILE="${SEMGREP_SETTINGS_FILE:-$root/semgrep-settings.yml}"
  export SEMGREP_LOG_FILE="${SEMGREP_LOG_FILE:-$root/semgrep.log}"
  export SEMGREP_VERSION_CACHE_PATH="${SEMGREP_VERSION_CACHE_PATH:-$root/semgrep-version-cache}"
  if [ ! -f "$SEMGREP_SETTINGS_FILE" ]; then
    printf '{}\n' > "$SEMGREP_SETTINGS_FILE"
  fi
  if [ -z "${SSL_CERT_FILE:-}" ]; then
    local pem
    for pem in "$TOOLS"/venv/lib/python*/site-packages/certifi/cacert.pem; do
      if [ -f "$pem" ]; then
        export SSL_CERT_FILE="$pem"
        export REQUESTS_CA_BUNDLE="$pem"
        break
      fi
    done
  fi
}

download_with_retry() {
  local item="$1"
  local url="$2"
  local dest="$3"
  local limit="$4"
  local attempt=1
  local last_cause=""
  local errf="$TOOLS/${item}.download.err"
  mkdir -p "$TOOLS"
  while [ "$attempt" -le 3 ]; do
    echo "$item attempt $attempt"
    if curl -fL --max-time "$limit" -o "$dest" "$url" 2>"$errf"; then
      echo "$item attempt $attempt succeeded"
      rm -f "$errf"
      return 0
    fi
    last_cause="$(cat "$errf" 2>/dev/null || true)"
    echo "$item attempt $attempt failed"
    if [ "$attempt" -lt 3 ]; then
      if [ "$attempt" -eq 1 ]; then
        sleep 5
      else
        sleep 15
      fi
    fi
    attempt=$((attempt + 1))
  done
  echo "$item failed after 3 attempts: $(redact "$last_cause")" >&2
  rm -f "$dest" "$errf"
  return 1
}

retry_command() {
  local item="$1"
  shift
  local attempt=1
  local last_cause=""
  local errf="$TOOLS/${item}.download.err"
  mkdir -p "$TOOLS"
  while [ "$attempt" -le 3 ]; do
    echo "$item attempt $attempt"
    if "$@" 2>"$errf"; then
      echo "$item attempt $attempt succeeded"
      rm -f "$errf"
      return 0
    fi
    last_cause="$(cat "$errf" 2>/dev/null || true)"
    echo "$item attempt $attempt failed"
    if [ "$attempt" -lt 3 ]; then
      if [ "$attempt" -eq 1 ]; then
        sleep 5
      else
        sleep 15
      fi
    fi
    attempt=$((attempt + 1))
  done
  echo "$item failed after 3 attempts: $(redact "$last_cause")" >&2
  rm -f "$errf"
  return 1
}

require_checksum() {
  local item="$1"
  local path="$2"
  local want="$3"
  local got
  got="$(sha256_of "$path")"
  if [ "$got" != "$want" ]; then
    echo "$item checksum mismatch" >&2
    rm -f "$path"
    exit 1
  fi
}

trivy_ready() {
  local bin="$TOOLS/bin/trivy"
  if [ ! -f "$bin" ]; then
    return 1
  fi
  if [ "$(sha256_of "$bin")" != "$TRIVY_BINARY_SHA" ]; then
    return 1
  fi
  if ! grep -a -F -q "$TRIVY_VERSION" "$bin"; then
    return 1
  fi
  return 0
}

semgrep_ready() {
  local meta
  for meta in "$TOOLS"/venv/lib/python*/site-packages/semgrep-"${SEMGREP_VERSION}".dist-info/METADATA; do
    if [ -f "$meta" ] && grep -q "^Version: ${SEMGREP_VERSION}$" "$meta"; then
      return 0
    fi
  done
  return 1
}

install_trivy() {
  local archive extract url
  mkdir -p "$TOOLS/bin" "$TOOLS/download"
  if trivy_ready; then
    return 0
  fi
  archive="$TOOLS/download/trivy_${TRIVY_VERSION}_${TRIVY_ASSET}.tar.gz"
  url="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${TRIVY_ASSET}.tar.gz"
  download_with_retry "trivy" "$url" "$archive" 120
  require_checksum "trivy" "$archive" "$TRIVY_ARCHIVE_SHA"
  extract="$TOOLS/download/trivy-extract"
  rm -rf "$extract"
  mkdir -p "$extract"
  tar -xzf "$archive" -C "$extract" trivy
  require_checksum "trivy" "$extract/trivy" "$TRIVY_BINARY_SHA"
  if ! grep -a -F -q "$TRIVY_VERSION" "$extract/trivy"; then
    echo "trivy version is not ${TRIVY_VERSION}" >&2
    rm -f "$extract/trivy" "$archive"
    exit 1
  fi
  mv "$extract/trivy" "$TOOLS/bin/trivy"
  chmod +x "$TOOLS/bin/trivy"
  rm -rf "$extract" "$archive"
}

install_semgrep() {
  local wheel pip_bin
  prepare_semgrep_env
  if semgrep_ready; then
    return 0
  fi
  if ! python3 -m venv "$TOOLS/venv"; then
    echo "python3 -m venv failed. Install python3-venv and run this script again." >&2
    exit 1
  fi
  pip_bin="$TOOLS/venv/bin/pip"
  if [ ! -x "$pip_bin" ]; then
    pip_bin="pip"
  fi
  mkdir -p "$TOOLS/download"
  wheel="$TOOLS/download/${SEMGREP_WHEEL_NAME}"
  download_with_retry "semgrep" "$SEMGREP_WHEEL_URL" "$wheel" 120
  require_checksum "semgrep" "$wheel" "$SEMGREP_WHEEL_SHA"
  if ! retry_command "semgrep-install" "$pip_bin" install --disable-pip-version-check "$wheel"; then
    echo "semgrep is missing; run tools/ensure_local_tools.sh (or bash workspace/sdlc/prepare-gate.sh)" >&2
    exit 1
  fi
  prepare_semgrep_env
  if ! semgrep_ready; then
    if [ ! -x "$TOOLS/venv/bin/semgrep" ]; then
      echo "semgrep is missing; run tools/ensure_local_tools.sh (or bash workspace/sdlc/prepare-gate.sh)" >&2
      exit 1
    fi
  fi
  rm -f "$wheel"
}

download_db() {
  local trivy_bin="$TOOLS/bin/trivy"
  mkdir -p "$TOOLS/trivy-cache"
  retry_command "db" "$trivy_bin" --cache-dir "$TOOLS/trivy-cache" image --download-db-only
  retry_command "java-db" "$trivy_bin" --cache-dir "$TOOLS/trivy-cache" image --download-java-db-only
}

select_platform

if [ "$WANT_CHECK" -eq 1 ]; then
  missing=0
  if trivy_ready; then
    echo "trivy ${TRIVY_VERSION} ready"
  else
    echo "trivy is missing; run tools/ensure_local_tools.sh" >&2
    missing=1
  fi
  if semgrep_ready; then
    echo "semgrep ${SEMGREP_VERSION} ready"
  else
    echo "semgrep is missing; run tools/ensure_local_tools.sh" >&2
    missing=1
  fi
  exit "$missing"
fi

mkdir -p "$TOOLS/bin"

if [ "$WANT_SEMGREP" -eq 1 ]; then
  install_semgrep
  echo "$TOOLS/venv/bin/semgrep"
fi

if [ "$WANT_TRIVY" -eq 1 ]; then
  install_trivy
  if [ "$WANT_DB" -eq 0 ]; then
    echo "$TOOLS/bin/trivy"
  fi
fi

if [ "$WANT_DB" -eq 1 ]; then
  download_db
  echo "$TOOLS/trivy-cache"
fi
