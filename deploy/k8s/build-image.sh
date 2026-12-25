#!/usr/bin/env bash
# Build the image for daemonset.yaml: ./build-image.sh <name:tag> [options of `docker build`...]
# Needs Rust with the target x86_64-unknown-linux-musl, and Docker (or DOCKER=podman). With
# `--build-arg BASE=<image@digest>` the base image comes from a registry of your own.
set -euo pipefail
image=${1:?usage: build-image.sh <name:tag> [options of docker build...]}
shift
cd "$(dirname "$0")/../.."
target=x86_64-unknown-linux-musl
cargo build --locked --release --target "$target" \
  -p agentd -p aos-cli -p aos-guest -p aos-gw-worker -p aos-unpack
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
out=${CARGO_TARGET_DIR:-target}/$target/release
cp deploy/k8s/Dockerfile "$context"
# Not only for root, whatever the umask is.
install -m 755 "$out"/{agentd,aos,aos-guest,aos-gw-worker,aos-unpack} "$context"
"${DOCKER:-docker}" build -t "$image" "$@" "$context"
