#!/usr/bin/env bash
# Run on a disposable local Docker daemon with Trivy installed.
# Never pushes, tags a remote registry, or deploys to a cloud.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
: "${FORGE_SIGNING_KEY:?Provide a trusted local Ed25519 private key path}"
: "${FORGE_VERIFICATION_KEY:?Provide the corresponding independently trusted public key path}"
OUT="${1:?Supply a new private candidate directory}"
mkdir -m 700 "$OUT"
OUT="$(cd "$OUT" && pwd)"
COMMIT="$(git rev-parse HEAD)"
test -z "$(git status --porcelain --untracked-files=no)"
TAG="forge-candidate:${COMMIT}"
START="$(date +%s)"
docker build --pull --tag "$TAG" .
IMAGE="$(docker image inspect --format '{{.Id}}' "$TAG")"
FINISH="$(date +%s)"
CONTAINER="$(docker run --detach --rm --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,size=32m --publish 127.0.0.1::8000 "$IMAGE")"
trap 'docker stop "$CONTAINER" >/dev/null 2>&1 || true' EXIT
PORT="$(docker port "$CONTAINER" 8000/tcp | head -1 | cut -d: -f2)"
for attempt in $(seq 1 30); do
  if curl --fail --silent --max-time 2 "http://127.0.0.1:$PORT/health"; then break; fi
  sleep 1
done
curl --fail --silent --max-time 2 "http://127.0.0.1:$PORT/health" > "$OUT/smoke.json"
test "$(docker inspect --format '{{.Image}}' "$CONTAINER")" = "$IMAGE"
docker image save "$IMAGE" --output "$OUT/image.tar"
trivy image --scanners vuln --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --ignore-unfixed=false --format json --output "$OUT/scan.json" "$IMAGE"
python scripts/check_trivy.py "$OUT/scan.json" "$IMAGE"
trivy image --format cyclonedx --output "$OUT/sbom.json" "$IMAGE"
python - "$OUT" "$COMMIT" "$IMAGE" "$START" "$FINISH" <<'PY'
import json,sys
from pathlib import Path
out,commit,image,start,end=sys.argv[1:]
(Path(out)/"provenance.json").write_text(json.dumps({"commit":commit,"image_id":image,"builder":"local-docker","build_started":int(start),"build_finished":int(end)}))
PY
python scripts/release_bundle.py sign "$OUT" --key "$FORGE_SIGNING_KEY"
python scripts/release_bundle.py verify "$OUT" --key "$FORGE_VERIFICATION_KEY" --commit "$COMMIT"
