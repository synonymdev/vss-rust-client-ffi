#!/usr/bin/env bash
# Writes src/ldk_onchain/vectors.json with ldk-node's own code at the tag the Bitkit apps pin.
#
#   scripts/ldk_onchain_vectors/generate.sh <path to a clone of synonymdev/ldk-node> [work dir]
#
# The clone is only read (git archive). The export, with vss_vector_gen.rs added as a test
# module, is built in the work dir (default: a new temporary folder), which needs about 3 GB.
# Stored values are encrypted with a random nonce, so the file differs on every run; the
# plaintexts, keys and expected indexes do not. To check that, write a second file with
# VSS_VECTORS_OUT=/some/other.json and compare the two after decryption:
#   VSS_VECTORS_COMPARE=/some/other.json cargo test --lib a_fresh_run_of_the_generator -- --ignored
set -euo pipefail

LDK_NODE_TAG="v0.7.0-rc.94"
LDK_NODE_COMMIT="54d4435b0a66c130464e17487597b55747659377"

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
clone="${1:?usage: generate.sh <ldk-node clone> [work dir]}"
work="${2:-$(mktemp -d)}"
out="${VSS_VECTORS_OUT:-$repo/src/ldk_onchain/vectors.json}"

commit="$(git -C "$clone" rev-parse "$LDK_NODE_TAG^{commit}")"
if [ "$commit" != "$LDK_NODE_COMMIT" ]; then
  echo "tag $LDK_NODE_TAG is $commit, expected $LDK_NODE_COMMIT" >&2
  exit 1
fi

src="$work/ldk-node"
rm -rf "$src"
mkdir -p "$src"
git -C "$clone" archive "$LDK_NODE_COMMIT" | tar -x -C "$src"
cp "$here/vss_vector_gen.rs" "$src/src/vss_vector_gen.rs"
printf '\n#[cfg(test)]\n#[path = "vss_vector_gen.rs"]\nmod vss_vector_gen;\n' >> "$src/src/builder.rs"

cd "$src"
VSS_VECTORS_OUT="$out" VSS_VECTORS_LDK_NODE_COMMIT="$LDK_NODE_COMMIT" \
  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$work/target}" \
  cargo test --locked --lib -- --exact --nocapture \
  builder::vss_vector_gen::generate_vss_onchain_vectors
echo "wrote $out"
