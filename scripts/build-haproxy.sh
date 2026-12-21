#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

HAPROXY_VERSION="${HAPROXY_VERSION:-3.5.1}"
HAPROXY_IMAGE="${HAPROXY_IMAGE:-dokploy-haproxy}"

echo "Building ${HAPROXY_IMAGE}:${HAPROXY_VERSION}..."
DOCKER_BUILDKIT=1 docker build \
  -f Dockerfile.haproxy \
  --build-arg "HAPROXY_VERSION=${HAPROXY_VERSION}" \
  -t "${HAPROXY_IMAGE}:${HAPROXY_VERSION}" \
  -t "${HAPROXY_IMAGE}:latest" \
  .

echo "Image built successfully:"
docker images "${HAPROXY_IMAGE}" --format 'table {{.Repository}}:{{.Tag}}\t{{.Size}}'
