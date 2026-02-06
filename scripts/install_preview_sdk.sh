#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

REPO="posterity-ventures/Gatekeeper"
TAG=""
OUT_DIR="${ROOT_DIR}/dist/preview-install"
ARTIFACT_DIR=""
VERIFY_CHECKSUM=1

usage() {
  cat <<'USAGE'
Usage: scripts/install_preview_sdk.sh [options]

Options:
  --tag TAG             Preview release tag (required, format: preview/v*)
  --repo OWNER/REPO     GitHub repository (default: posterity-ventures/Gatekeeper)
  --out-dir PATH        Output directory for downloaded/installed artifacts
  --artifact-dir PATH   Local artifact directory (skip GitHub download)
  --no-verify-checksum  Skip SHA256 verification (not recommended)
  -h, --help            Show help
USAGE
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag)
      TAG="$2"
      shift 2
      ;;
    --repo)
      REPO="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --artifact-dir)
      ARTIFACT_DIR="$2"
      shift 2
      ;;
    --no-verify-checksum)
      VERIFY_CHECKSUM=0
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

if [[ -z "${TAG}" ]]; then
  echo "--tag is required (expected preview/v*)." >&2
  exit 1
fi

if [[ ! "${TAG}" =~ ^preview/v ]]; then
  echo "Invalid tag: ${TAG} (expected preview/v*)" >&2
  exit 1
fi

require_cmd jq
require_cmd npm

WORK_DIR="${OUT_DIR}/${TAG}"
DOWNLOAD_DIR="${WORK_DIR}/download"
CONSUMER_DIR="${WORK_DIR}/consumer"

rm -rf "${WORK_DIR}"
mkdir -p "${DOWNLOAD_DIR}" "${CONSUMER_DIR}"

if [[ -n "${ARTIFACT_DIR}" ]]; then
  cp "${ARTIFACT_DIR}"/*.tgz "${DOWNLOAD_DIR}/"
  cp "${ARTIFACT_DIR}"/SHA256SUMS "${DOWNLOAD_DIR}/"
  if [[ -f "${ARTIFACT_DIR}/release-preview.json" ]]; then
    cp "${ARTIFACT_DIR}/release-preview.json" "${DOWNLOAD_DIR}/"
  fi
else
  require_cmd gh
  GH_ARGS=(--repo "${REPO}" --pattern "*.tgz" --pattern "SHA256SUMS" --dir "${DOWNLOAD_DIR}" --clobber)
  gh release download "${TAG}" "${GH_ARGS[@]}"
  gh release download "${TAG}" --repo "${REPO}" --pattern "release-preview.json" --dir "${DOWNLOAD_DIR}" --clobber >/dev/null 2>&1 || true
fi

TARBALL=""
if [[ -f "${DOWNLOAD_DIR}/release-preview.json" ]]; then
  TARBALL="$(jq -r '.files.tarball // .artifacts[0].file // empty' "${DOWNLOAD_DIR}/release-preview.json")"
fi

if [[ -z "${TARBALL}" ]]; then
  TARBALL="$(find "${DOWNLOAD_DIR}" -maxdepth 1 -name '*.tgz' -print | head -n 1 | xargs -n1 basename 2>/dev/null || true)"
fi

if [[ -z "${TARBALL}" || ! -f "${DOWNLOAD_DIR}/${TARBALL}" ]]; then
  echo "Unable to locate SDK tarball in ${DOWNLOAD_DIR}" >&2
  exit 1
fi

if [[ ${VERIFY_CHECKSUM} -eq 1 ]]; then
  if [[ ! -f "${DOWNLOAD_DIR}/SHA256SUMS" ]]; then
    echo "SHA256SUMS not found for checksum verification." >&2
    exit 1
  fi
  (
    cd "${DOWNLOAD_DIR}"
    shasum -a 256 -c SHA256SUMS
  )
fi

(
  cd "${CONSUMER_DIR}"
  npm init -y >/dev/null
  npm install "${DOWNLOAD_DIR}/${TARBALL}" >/dev/null
)

cat <<DONE
Preview SDK install complete.

Tag: ${TAG}
Tarball: ${DOWNLOAD_DIR}/${TARBALL}
Consumer project: ${CONSUMER_DIR}

To inspect installed package:
  ls -la "${CONSUMER_DIR}/node_modules/@gatekeeper/sdk-js"
DONE
