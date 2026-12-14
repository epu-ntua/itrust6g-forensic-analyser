#!/usr/bin/env bash
# Publish the local sigmagen model weights to the GitLab generic package registry.
#
# Usage:
#   GITLAB_TOKEN=glpat-... ./scripts/publish_model.sh <version> [model_dir]
#
#   <version>    package version, e.g. 1.0.0 — must not exist yet (never overwrite)
#   [model_dir]  weights folder, default ./models/Qwen3-1.7B-SigmaRL
#
# Env:
#   GITLAB_TOKEN    (required) token with `api` scope (PAT) or `write_package_registry` (deploy/project token)
#   GITLAB_URL      default https://gitlab.epu.ntua.gr
#   GITLAB_PROJECT  default itrust6g/forensics-backend
#   PACKAGE_NAME    default sigmagen-model
#
# Uploads <model_name>.tar and <model_name>.tar.sha256. See docs/model-registry.md.
set -euo pipefail

VERSION="${1:-}"
MODEL_DIR="${2:-./models/Qwen3-1.7B-SigmaRL}"
GITLAB_URL="${GITLAB_URL:-https://gitlab.pdmfc.com}"
GITLAB_PROJECT="${GITLAB_PROJECT:-it6/ntua/forensic-analyser-apps}"
PACKAGE_NAME="${PACKAGE_NAME:-sigmagen-model}"

die() { echo "x $*" >&2; exit 1; }

[[ -n "$VERSION" ]] || die "usage: GITLAB_TOKEN=... $0 <version> [model_dir]"
[[ -n "${GITLAB_TOKEN:-}" ]] || die "GITLAB_TOKEN is not set"
[[ -f "$MODEL_DIR/config.json" ]] || die "no config.json in $MODEL_DIR — not a model folder"
ls "$MODEL_DIR"/*.safetensors >/dev/null 2>&1 || die "no *.safetensors in $MODEL_DIR"

MODEL_NAME="$(basename "$MODEL_DIR")"
TAR_NAME="${MODEL_NAME}.tar"
API="${GITLAB_URL%/}/api/v4"
PROJECT_ENC="${GITLAB_PROJECT//\//%2F}"
AUTH=(--header "PRIVATE-TOKEN: ${GITLAB_TOKEN}")

# Resolve the numeric project id (also checks the token works).
PROJECT_ID="$(curl -sS --fail "${AUTH[@]}" "$API/projects/$PROJECT_ENC" \
  | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)"
[[ -n "$PROJECT_ID" ]] || die "could not resolve project $GITLAB_PROJECT"
echo "Project $GITLAB_PROJECT -> id $PROJECT_ID"

# Refuse to publish over an existing version.
EXISTING="$(curl -sS --fail "${AUTH[@]}" \
  "$API/projects/$PROJECT_ID/packages?package_type=generic&package_name=$PACKAGE_NAME&per_page=100")"
if grep -q "\"name\":\"$PACKAGE_NAME\",\"version\":\"$VERSION\"" <<<"$EXISTING"; then
  die "$PACKAGE_NAME $VERSION already exists — pick a new version"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "Packing $MODEL_DIR -> $TAR_NAME (uncompressed; safetensors don't compress)"
tar --exclude='.cache' -cf "$WORK/$TAR_NAME" -C "$(dirname "$MODEL_DIR")" "$MODEL_NAME"
(cd "$WORK" && sha256sum "$TAR_NAME" > "$TAR_NAME.sha256")
echo "sha256: $(cut -d' ' -f1 "$WORK/$TAR_NAME.sha256")"

BASE="$API/projects/$PROJECT_ID/packages/generic/$PACKAGE_NAME/$VERSION"
for f in "$TAR_NAME" "$TAR_NAME.sha256"; do
  echo "Uploading $f ..."
  curl --fail-with-body --progress-bar "${AUTH[@]}" \
    --upload-file "$WORK/$f" "$BASE/$f" -o /dev/null
done

echo
echo "v Published $PACKAGE_NAME $VERSION"
echo "  Download: $BASE/$TAR_NAME"
