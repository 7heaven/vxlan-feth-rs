#!/bin/sh
set -eu
tap=/opt/homebrew/Library/Taps/example/homebrew-local
cp "$tap/Formula/vxlan-feth.rb" /path/to/vxlan-feth-rs/homebrew/vxlan-feth-original.rb
cp /path/to/vxlan-feth-rs/homebrew/vxlan-feth-0.1.0-batch1-arm64.tar.gz "$tap/dist/"
cp /path/to/vxlan-feth-rs/homebrew/vxlan-feth.rb "$tap/Formula/"
HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 /opt/homebrew/bin/brew upgrade example/local/vxlan-feth
