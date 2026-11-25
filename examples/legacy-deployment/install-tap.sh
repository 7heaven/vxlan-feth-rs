#!/bin/sh
set -eu
tap=/opt/homebrew/Library/Taps/example/homebrew-local
if [ -e "$tap/Formula/vxlan-feth.rb" ]; then
  echo "Formula already exists; refusing to overwrite" >&2
  exit 1
fi
mkdir -p "$tap/Formula" "$tap/dist"
cp /path/to/vxlan-feth-rs/homebrew/vxlan-feth.rb "$tap/Formula/"
cp /path/to/vxlan-feth-rs/homebrew/vxlan-feth-0.1.0-a84b2a4-arm64.tar.gz "$tap/dist/"
git init -q "$tap"
HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 /opt/homebrew/bin/brew install example/local/vxlan-feth
