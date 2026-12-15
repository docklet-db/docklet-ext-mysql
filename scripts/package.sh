#!/bin/sh
# Builds the driver and lays it out as Docklet installs it:
#   dist/mysql/manifest.json + dist/mysql/docklet-driver-mysql(.exe)
# Optional arguments: GOOS GOARCH, else this machine.
set -eu
cd "$(dirname "$0")/.."
os="${1:-$(go env GOOS)}"
arch="${2:-$(go env GOARCH)}"
exe=docklet-driver-mysql
[ "$os" = windows ] && exe="$exe.exe"
rm -rf dist/mysql
mkdir -p dist/mysql
CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "dist/mysql/$exe" .
cp manifest.json dist/mysql/
echo "$(pwd)/dist/mysql"
