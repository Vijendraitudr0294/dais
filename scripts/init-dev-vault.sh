#!/usr/bin/env bash
set -euo pipefail

BUCKET="${DAIS_VAULT_BUCKET:-dais-vault-dev}"
MINIO_USER="${DAIS_MINIO_USER:-dais_minio_dev}"
MINIO_PASSWORD="${DAIS_MINIO_PASSWORD:-dais_minio_local_dev_only}"
MINIO_HOST="${DAIS_MINIO_HOST:-minio:9000}"
RETENTION_DAYS="${DAIS_OBJECT_LOCK_DAYS:-7}"
MC_IMAGE="cgr.dev/chainguard/minio-client:latest"

NETWORK=$(docker inspect dais-minio --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}' | head -n1)
if [ -z "$NETWORK" ]; then
  echo "Error: dais-minio container is not running. Run 'docker compose up -d' first." >&2
  exit 1
fi

MC_HOST="http://${MINIO_USER}:${MINIO_PASSWORD}@${MINIO_HOST}"

if docker run --rm --network "$NETWORK" -e "MC_HOST_local=$MC_HOST" "$MC_IMAGE" ls "local/$BUCKET" >/dev/null 2>&1; then
  echo "Bucket $BUCKET already exists"
else
  docker run --rm --network "$NETWORK" -e "MC_HOST_local=$MC_HOST" "$MC_IMAGE" mb --with-lock "local/$BUCKET"
  docker run --rm --network "$NETWORK" -e "MC_HOST_local=$MC_HOST" "$MC_IMAGE" retention set --default governance "${RETENTION_DAYS}d" "local/$BUCKET"
  echo "Created object-lock bucket $BUCKET (${RETENTION_DAYS}d governance retention)"
fi
