#!/usr/bin/env bash
set -euo pipefail

# Build/install qdx-blood locally and sign it with a stable code-signing identity on macOS
# so the login Keychain ACL survives rebuilds without re-prompting.
#
# Usage:
#   ./scripts/install-local.sh [--sign-only] [-- <extra blood build args>]
#
# Environment variables:
#   QDX_CODESIGN_IDENTITY    Signing identity name (default: qdx-local)
#   QDX_CODESIGN_IDENTIFIER  Code-signing identifier (default: com.qdx.blood)
#   QDX_BIN_PATH             Override install path (default: ~/.local/bin/qdx-blood)
#   BLOOD_BIN                Override blood binary (default: blood in PATH or ~/.blood/bin/blood)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

SIGN_ONLY=false
BLOOD_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sign-only)
      SIGN_ONLY=true
      shift
      ;;
    -h|--help)
      sed -n '4,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    --)
      shift
      BLOOD_ARGS+=("$@")
      break
      ;;
    *)
      BLOOD_ARGS+=("$1")
      shift
      ;;
  esac
done

BIN_PATH="${QDX_BIN_PATH:-${HOME}/.local/bin/qdx-blood}"
IDENTITY="${QDX_CODESIGN_IDENTITY:-qdx-local}"
IDENTIFIER="${QDX_CODESIGN_IDENTIFIER:-com.qdx.blood}"
BLOOD_BIN="${BLOOD_BIN:-}"

if [[ -z "${BLOOD_BIN}" ]]; then
  if command -v blood >/dev/null 2>&1; then
    BLOOD_BIN="$(command -v blood)"
  else
    BLOOD_BIN="${HOME}/.blood/bin/blood"
  fi
fi

verify_identity() {
  if [[ "$(uname -s)" != "Darwin" ]]; then
    return 0
  fi
  if ! security find-identity -v -p codesigning 2>/dev/null | grep -Fq "\"${IDENTITY}\""; then
    cat >&2 <<EOF
error: valid code-signing identity "${IDENTITY}" not found.

Sign with an existing identity via QDX_CODESIGN_IDENTITY or create "${IDENTITY}" in
the login keychain and mark it trusted for Code Signing, then re-run:
  ${0} --sign-only
EOF
    exit 1
  fi
}

sign_binary() {
  local target="$1"
  local sign_args=(--force --sign "${IDENTITY}" --identifier "${IDENTIFIER}")
  if [[ "${IDENTITY}" == "Developer ID Application:"* ]]; then
    sign_args+=(--options runtime)
  fi
  codesign "${sign_args[@]}" "${target}"
  codesign --verify --strict "${target}"
}

if [[ "${SIGN_ONLY}" == false ]]; then
  if [[ ! -x "${BLOOD_BIN}" ]]; then
    echo "error: blood binary not found or not executable: ${BLOOD_BIN}" >&2
    exit 1
  fi
  verify_identity
  mkdir -p "$(dirname "${BIN_PATH}")"
  TMP_BIN="$(mktemp "$(dirname "${BIN_PATH}")/.qdx-blood.tmp.XXXXXX")"
  trap 'rm -f "${TMP_BIN}"' EXIT

  (
    cd "${REPO_ROOT}"
    if ((${#BLOOD_ARGS[@]} > 0)); then
      "${BLOOD_BIN}" build qdx.main --release -o "${TMP_BIN}" "${BLOOD_ARGS[@]}"
    else
      "${BLOOD_BIN}" build qdx.main --release -o "${TMP_BIN}"
    fi
  )
  chmod 755 "${TMP_BIN}"
  if [[ "$(uname -s)" == "Darwin" ]]; then
    sign_binary "${TMP_BIN}"
  fi
  mv -f "${TMP_BIN}" "${BIN_PATH}"
  trap - EXIT
else
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "Skipping macOS code signing on $(uname -s)."
    exit 0
  fi
  if [[ ! -x "${BIN_PATH}" ]]; then
    echo "error: binary not found or not executable: ${BIN_PATH}" >&2
    exit 1
  fi
  verify_identity
  sign_binary "${BIN_PATH}"
fi

if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "Signed ${BIN_PATH} with \"${IDENTITY}\" (identifier: ${IDENTIFIER})."
  codesign -dv "${BIN_PATH}" 2>&1 | grep -E '^(Identifier|CodeDirectory|Signature|TeamIdentifier)' || true
else
  echo "Installed ${BIN_PATH}."
fi
