#!/usr/bin/env bash
# build_release.sh — Build a release artifact without masking version errors.
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VERSION="${VERSION:-}"
if [[ -z "$VERSION" ]]; then
  if VERSION="$(python3 -c "import importlib.metadata; print(importlib.metadata.version('sovereignty-ai-gate'))")"; then
    :
  else
    status=$?
    printf '%s\n' 'status=FAIL_RECOVERABLE' >&2
    printf '%s\n' 'reason=Installed sovereignty-ai-gate package metadata is unavailable.' >&2
    printf '%s\n' 'next=Run scripts/bootstrap.sh in the intended environment or supply VERSION explicitly.' >&2
    exit "$status"
  fi
fi

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]]; then
  printf 'status=FAIL_RECOVERABLE\n' >&2
  printf 'reason=Invalid release version: %s\n' "$VERSION" >&2
  printf '%s\n' 'next=Supply a valid semantic version in VERSION; no release artifacts were written.' >&2
  exit 2
fi

echo "==> Building Sovereignty AI Gate release v${VERSION}"

cd "$ROOT"

if [[ -f ".venv/bin/activate" ]]; then
  source .venv/bin/activate
fi

echo "--- Pre-release tests ---"
pytest --tb=short -q

echo "--- Building Python distribution ---"
python -m pip install --upgrade build

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUTPUT_DIR="${OUTPUT_DIR:-${ROOT}/dist/${VERSION}-${TIMESTAMP}}"
if [[ -e "$OUTPUT_DIR" ]]; then
  printf 'status=REQUIRE_CONFIRMATION\n' >&2
  printf 'reason=Release output path already exists: %s\n' "$OUTPUT_DIR" >&2
  printf '%s\n' 'next=Choose a new OUTPUT_DIR; existing release artifacts were not overwritten.' >&2
  exit 5
fi
mkdir -p "$OUTPUT_DIR"
python -m build --outdir "$OUTPUT_DIR"

printf '\n==> Release artifacts: %s\n' "$OUTPUT_DIR"
ls -lah "$OUTPUT_DIR"
printf '\n==> Build complete: v%s\n' "$VERSION"
