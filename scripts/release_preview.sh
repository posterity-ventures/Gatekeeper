#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

RELEASE_TAG="${GITHUB_REF_NAME:-}"
OUT_DIR="${ROOT_DIR}/dist/release-preview"
SKIP_TESTS=0

usage() {
  cat <<'EOF'
Usage: scripts/release_preview.sh [options]

Options:
  --tag TAG         Release tag to package (default: $GITHUB_REF_NAME)
  --out-dir PATH    Output directory for release artifacts (default: dist/release-preview)
  --skip-tests      Skip packaging gate tests
  -h, --help        Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag)
      RELEASE_TAG="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --skip-tests)
      SKIP_TESTS=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ -z "${RELEASE_TAG}" ]]; then
  RELEASE_TAG="$(git tag --points-at HEAD | grep '^preview/v' | head -n 1 || true)"
fi
if [[ -z "${RELEASE_TAG}" ]]; then
  echo "Release tag is required (expected preview/v*)." >&2
  exit 1
fi
if [[ ! "${RELEASE_TAG}" =~ ^preview/v ]]; then
  echo "Invalid release tag: ${RELEASE_TAG} (expected preview/v*)" >&2
  exit 1
fi

if [[ ${SKIP_TESTS} -eq 0 ]]; then
  scripts/test_sdk_js_packaging.sh
fi

mkdir -p "${OUT_DIR}"
rm -f "${OUT_DIR}"/*

PACK_JSON="$(cd sdk/js && npm pack --json)"
PACK_FILE="$(echo "${PACK_JSON}" | jq -r '.[0].filename')"
PACK_NAME="$(echo "${PACK_JSON}" | jq -r '.[0].name')"
PACK_VERSION="$(echo "${PACK_JSON}" | jq -r '.[0].version')"
PACK_SHASUM="$(echo "${PACK_JSON}" | jq -r '.[0].shasum // ""')"
PACK_INTEGRITY="$(echo "${PACK_JSON}" | jq -r '.[0].integrity // ""')"
if [[ -z "${PACK_FILE}" || "${PACK_FILE}" == "null" ]]; then
  echo "Failed to resolve packed filename." >&2
  exit 1
fi

if [[ ! -f "${ROOT_DIR}/sdk/js/${PACK_FILE}" ]]; then
  echo "Expected packed file not found: sdk/js/${PACK_FILE}" >&2
  exit 1
fi

mv "${ROOT_DIR}/sdk/js/${PACK_FILE}" "${OUT_DIR}/${PACK_FILE}"
(cd "${OUT_DIR}" && shasum -a 256 "${PACK_FILE}" > SHA256SUMS)
PACK_SHA256="$(awk '{print $1}' "${OUT_DIR}/SHA256SUMS")"

CREATED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
jq -n \
  --arg release_tag "${RELEASE_TAG}" \
  --arg created_at "${CREATED_AT}" \
  --arg package_name "${PACK_NAME}" \
  --arg package_version "${PACK_VERSION}" \
  --arg npm_shasum "${PACK_SHASUM}" \
  --arg npm_integrity "${PACK_INTEGRITY}" \
  --arg artifact "${PACK_FILE}" \
  --arg artifact_sha256 "${PACK_SHA256}" \
  '{
    release_tag: $release_tag,
    created_at: $created_at,
    package: {
      name: $package_name,
      version: $package_version,
      npm_shasum: $npm_shasum,
      npm_integrity: $npm_integrity
    },
    files: {
      tarball: $artifact,
      checksums: "SHA256SUMS",
      manifest: "release-preview.json"
    },
    artifacts: [
      {
        file: $artifact,
        checksum_file: "SHA256SUMS",
        sha256: $artifact_sha256
      }
    ],
    install: {
      package_name: $package_name,
      tarball: $artifact,
      verify_checksum_by_default: true
    }
  }' > "${OUT_DIR}/release-preview.json"

echo "Release preview artifacts created:"
echo "  ${OUT_DIR}/${PACK_FILE}"
echo "  ${OUT_DIR}/SHA256SUMS"
echo "  ${OUT_DIR}/release-preview.json"
