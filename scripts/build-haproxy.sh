#!/usr/bin/env bash
set -euo pipefail

HAPROXY_VERSION="${HAPROXY_VERSION:-3.4.7}"
HAPROXY_IMAGE="${HAPROXY_IMAGE:-dokploy-haproxy}"

echo "Building ${HAPROXY_IMAGE}:${HAPROXY_VERSION}..."
docker build \
  -f Dockerfile.haproxy \
  -t "${HAPROXY_IMAGE}:${HAPROXY_VERSION}" \
  -t "${HAPROXY_IMAGE}:latest" \
  .

echo "Image built successfully:"
docker images "${HAPROXY_IMAGE}" --format 'table {{.Repository}}:{{.Tag}}\t{{.Size}}'
