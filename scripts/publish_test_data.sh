#!/usr/bin/env bash
# Publish the local test data sets (DataUnprocessed/wp4_grafana_data/<set>/) to the
# GitLab generic package registry, one package per set:
#   package  test-data-<set>          e.g. test-data-use_case_1_sqli
#   files    <set>.tar.gz, <set>.tar.gz.sha256
#
# Usage (Git Bash, from the repo root):
#   GITLAB_TOKEN=glpat-... ./scripts/publish_test_data.sh <version> [set ...]
#
#   <version>  package version, e.g. 1.0.0. A set that already has this version is
#              skipped (never overwritten); the others are still published.
#   [set ...]  folder names inside DATA_ROOT, default: every folder there
#
# Env:
#   GITLAB_TOKEN    (required unless DRY_RUN=1) token with `api` scope (PAT) or
#                   `write_package_registry` (deploy/project token)
#   GITLAB_URL      default https://gitlab.pdmfc.com
#   GITLAB_PROJECT  default it6/ntua/forensic-analyser-apps
#   DATA_ROOT       default ./DataUnprocessed/wp4_grafana_data
#   PACKAGE_PREFIX  default test-data-
#   DRY_RUN=1       only pack each set and print its compressed size; no upload
#
# Also publishes the benign-filter model (package model-distilbert_attack_filter_prepared):
#   DATA_ROOT=./DataOutputTesting/attack_filter_models PACKAGE_PREFIX=model- \
#     ./scripts/publish_test_data.sh <version> distilbert_attack_filter_prepared
#
# One tar.gz is built at a time in a temp folder and deleted after its upload, so the
# free space needed is about the size of the largest compressed set (~1 GB at most).
#
# Download side: the backend (utils/utils_communication/test_data_fetch.py) fetches these
# packages into /app/DataUnprocessed at startup (TEST_DATA_SETS, TEST_DATA_VERSION) or via
# POST /testing/test-data/download. See README.md -> "Test data in prod".
set -euo pipefail

VERSION="${1:-}"
[[ $# -gt 0 ]] && shift
GITLAB_URL="${GITLAB_URL:-https://gitlab.pdmfc.com}"
GITLAB_PROJECT="${GITLAB_PROJECT:-it6/ntua/forensic-analyser-apps}"
DATA_ROOT="${DATA_ROOT:-./DataUnprocessed/wp4_grafana_data}"
PACKAGE_PREFIX="${PACKAGE_PREFIX:-test-data-}"
DRY_RUN="${DRY_RUN:-0}"

die() { echo "x $*" >&2; exit 1; }

[[ -n "$VERSION" ]] || die "usage: GITLAB_TOKEN=... $0 <version> [set ...]"
[[ -d "$DATA_ROOT" ]] || die "data root not found: $DATA_ROOT"
[[ "$DRY_RUN" == "1" || -n "${GITLAB_TOKEN:-}" ]] || die "GITLAB_TOKEN is not set"

# Sets to publish: the arguments, or every folder in DATA_ROOT.
if [[ $# -gt 0 ]]; then
  SETS=("$@")
else
  SETS=()
  for d in "$DATA_ROOT"/*/; do SETS+=("$(basename "$d")"); done
fi
[[ ${#SETS[@]} -gt 0 ]] || die "no folders in $DATA_ROOT"
for s in "${SETS[@]}"; do
  [[ -d "$DATA_ROOT/$s" ]] || die "not a folder: $DATA_ROOT/$s"
done

API="${GITLAB_URL%/}/api/v4"
AUTH=(--header "PRIVATE-TOKEN: ${GITLAB_TOKEN:-}")

if [[ "$DRY_RUN" != "1" ]]; then
  # Resolve the numeric project id (also checks the token works).
  PROJECT_ENC="${GITLAB_PROJECT//\//%2F}"
  PROJECT_ID="$(curl -sS --fail "${AUTH[@]}" "$API/projects/$PROJECT_ENC" \
    | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)"
  [[ -n "$PROJECT_ID" ]] || die "could not resolve project $GITLAB_PROJECT"
  echo "Project $GITLAB_PROJECT -> id $PROJECT_ID"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

published=() skipped=() failed=()
for SET in "${SETS[@]}"; do
  PACKAGE="${PACKAGE_PREFIX}${SET}"
  TAR="${SET}.tar.gz"
  echo
  echo "== $SET -> $PACKAGE $VERSION ($(du -sh "$DATA_ROOT/$SET" | cut -f1) raw)"

  if [[ "$DRY_RUN" != "1" ]]; then
    EXISTING="$(curl -sS --fail "${AUTH[@]}" \
      "$API/projects/$PROJECT_ID/packages?package_type=generic&package_name=$PACKAGE&per_page=100")"
    if grep -q "\"name\":\"$PACKAGE\",\"version\":\"$VERSION\"" <<<"$EXISTING"; then
      echo "- $PACKAGE $VERSION already exists, skipped"
      skipped+=("$SET"); continue
    fi
  fi

  # The archive holds the folder itself, so it unpacks to <set>/...
  tar -czf "$WORK/$TAR" -C "$DATA_ROOT" "$SET"
  (cd "$WORK" && sha256sum "$TAR" > "$TAR.sha256")
  echo "packed: $(du -h "$WORK/$TAR" | cut -f1), sha256 $(cut -d' ' -f1 "$WORK/$TAR.sha256")"

  if [[ "$DRY_RUN" == "1" ]]; then
    published+=("$SET"); rm -f "$WORK/$TAR" "$WORK/$TAR.sha256"; continue
  fi

  BASE="$API/projects/$PROJECT_ID/packages/generic/$PACKAGE/$VERSION"
  ok=1
  for f in "$TAR" "$TAR.sha256"; do
    echo "uploading $f ..."
    if ! curl --fail-with-body --progress-bar "${AUTH[@]}" \
         --upload-file "$WORK/$f" "$BASE/$f" -o "$WORK/response.txt"; then
      echo "x upload of $f failed: $(head -c 300 "$WORK/response.txt" 2>/dev/null)" >&2
      ok=0; break
    fi
  done
  rm -f "$WORK/$TAR" "$WORK/$TAR.sha256"
  if [[ $ok == 1 ]]; then
    published+=("$SET"); echo "v $PACKAGE $VERSION -> $BASE/$TAR"
  else
    failed+=("$SET")
  fi
done

echo
if [[ "$DRY_RUN" == "1" ]]; then
  echo "Dry run: nothing uploaded."
  echo "packed:    ${published[*]:-none}"
else
  echo "published: ${published[*]:-none}"
fi
echo "skipped:   ${skipped[*]:-none}"
echo "failed:    ${failed[*]:-none}"
[[ ${#failed[@]} -eq 0 ]]
