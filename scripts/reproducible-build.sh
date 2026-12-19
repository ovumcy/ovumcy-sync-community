#!/usr/bin/env bash
# Build the server image as an OCI layout with every input that could vary
# between two builds of the same commit pinned, and write its digests.
#
# Usage: scripts/reproducible-build.sh OUT_DIR [PLATFORMS]
# Variables: VERSION            the image version label; a leading v is
#                               dropped (v0.4.8 labels 0.4.8). Required.
#            SOURCE_DATE_EPOCH  default: the HEAD commit time
#            BUILDER            buildx builder (a docker-container driver; the
#                               docker driver cannot export a multi-platform
#                               OCI layout)
#
# Writes OUT_DIR/digests.txt: one line "index DIGEST", then one line
# "OS/ARCH DIGEST" per platform manifest. docker-image.yml publishes only
# when its own run of this script and a run on a separate runner agree, and
# docs/self-hosting.md tells a self-hoster how to rerun it.
set -euo pipefail

out="${1:?usage: reproducible-build.sh OUT_DIR [PLATFORMS]}"
platforms="${2:-linux/amd64,linux/arm64}"
version="${VERSION:?VERSION is required (a release tag, or a branch name)}"
version="${version#v}"

: "${SOURCE_DATE_EPOCH:=$(git log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH

# Every label is a function of the commit: a label read from anywhere else
# (the repository description, the build time) would make a later rebuild
# of the same commit differ.
repo_url="https://github.com/ovumcy/ovumcy-sync-community"
# GNU date takes -d @EPOCH, BSD/macOS date -r EPOCH.
created=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null \
  || date -u -r "$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ)
labels=(
  --label "org.opencontainers.image.created=$created"
  --label "org.opencontainers.image.description=Self-hosted zero-knowledge sync backend for Ovumcy. Stores auth metadata, device metadata, and encrypted sync blobs, not plaintext health data."
  --label "org.opencontainers.image.licenses=NOASSERTION"
  --label "org.opencontainers.image.revision=$(git rev-parse HEAD)"
  --label "org.opencontainers.image.source=$repo_url"
  --label "org.opencontainers.image.title=ovumcy-sync-community"
  --label "org.opencontainers.image.url=$repo_url"
  --label "org.opencontainers.image.version=$version"
)

mkdir -p "$out"

# --provenance/--sbom off: BuildKit's own attestation manifests embed build
# timestamps and invocation ids, so they would make the index digest differ
# on every build. Provenance and SBOMs are attested separately on the digest.
docker buildx build ${BUILDER:+--builder "$BUILDER"} \
  --platform "$platforms" \
  --provenance=false --sbom=false --no-cache --pull \
  "${labels[@]}" \
  --metadata-file "$out/metadata.json" \
  --output "type=oci,dest=$out/image.tar,oci-mediatypes=true,rewrite-timestamp=true" \
  .

index=$(jq -er '."containerimage.digest"' "$out/metadata.json")
{
  echo "index $index"
  tar -xOf "$out/image.tar" "blobs/sha256/${index#sha256:}" \
    | jq -r --arg d "$index" 'if .manifests then .manifests[] | select(.platform.os != "unknown") | "\(.platform.os)/\(.platform.architecture) \(.digest)" else "single \($d)" end'
} | tee "$out/digests.txt"
