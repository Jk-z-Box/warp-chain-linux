#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${VERSION:-v1.0.0}"
OUT_DIR="${ROOT_DIR}/dist"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

echo "==> Building Vue 3 Web UI..."
(cd "${ROOT_DIR}/web" && npm ci && npm run build)
touch "${ROOT_DIR}/webembed/dist/.gitkeep"

for ARCH in amd64 arm64; do
  echo "==> Building warp-chain-d for linux/${ARCH}..."
  PKG_DIR="${OUT_DIR}/pkg-${ARCH}"
  mkdir -p "${PKG_DIR}/scripts"
  (
    cd "$ROOT_DIR"
    CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" \
      go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o "${PKG_DIR}/warp-chain-d" ./cmd/warp-chain-d
  )
  cp "${ROOT_DIR}/scripts/install.sh" "${PKG_DIR}/scripts/install.sh"
  cp "${ROOT_DIR}/scripts/warpctl" "${PKG_DIR}/scripts/warpctl"
  chmod +x "${PKG_DIR}/scripts/install.sh" "${PKG_DIR}/scripts/warpctl" "${PKG_DIR}/warp-chain-d"
  tar -czf "${OUT_DIR}/warp-chain-linux-${ARCH}.tar.gz" -C "${PKG_DIR}" .
done

echo "==> Packaging universal bundle warp-chain-linux-latest.tar.gz..."
UNI_DIR="${OUT_DIR}/warp-chain-linux"
mkdir -p "${UNI_DIR}/scripts"
cp "${OUT_DIR}/pkg-amd64/warp-chain-d" "${UNI_DIR}/warp-chain-d-linux-amd64"
cp "${OUT_DIR}/pkg-arm64/warp-chain-d" "${UNI_DIR}/warp-chain-d-linux-arm64"
cp "${ROOT_DIR}/scripts/install.sh" "${UNI_DIR}/scripts/install.sh"
cp "${ROOT_DIR}/scripts/warpctl" "${UNI_DIR}/scripts/warpctl"
chmod +x "${UNI_DIR}/scripts/"* "${UNI_DIR}/warp-chain-d-linux-"*
tar -czf "${OUT_DIR}/warp-chain-linux-latest.tar.gz" -C "${OUT_DIR}" "warp-chain-linux"

rm -rf "${OUT_DIR}/pkg-amd64" "${OUT_DIR}/pkg-arm64" "${UNI_DIR}"

echo "==> Generating checksums.txt..."
(cd "$OUT_DIR" && shasum -a 256 warp-chain-linux-*.tar.gz > checksums.txt 2>/dev/null || sha256sum warp-chain-linux-*.tar.gz > checksums.txt)
ls -lh "$OUT_DIR"
cat "${OUT_DIR}/checksums.txt"
