#!/usr/bin/env bash
# Run the verification commands docs/self-hosting.md gives a self-hoster,
# exactly as written there, against one published image tag. CI runs this
# after every publish so the documented commands cannot rot.
#
# Usage: scripts/verify-release-docs.sh TAG
# Runs every `cosign verify` and `gh attestation verify` command in the
# bash blocks of the "Verifying Release Integrity" section, with the TAG
# placeholder replaced. Fails when any command fails or when fewer than
# MIN_COMMANDS (default 4: one signature, three attestations) are found.
set -euo pipefail

tag="${1:?usage: verify-release-docs.sh TAG}"
doc="${DOC:-docs/self-hosting.md}"
min="${MIN_COMMANDS:-4}"
placeholder=$'\x3ctag\x3e'

mapfile -t commands < <(awk '
  /^## / { in_section = ($0 == "## Verifying Release Integrity") }
  in_section && /^```bash$/ { in_block = 1; next }
  in_block && /^```$/ { in_block = 0; next }
  in_block {
    line = $0
    if (line ~ /^#/) next
    if (sub(/\\$/, "", line)) { cmd = cmd line; next }
    cmd = cmd line
    if (cmd ~ /^(cosign verify|gh attestation verify) /) print cmd
    cmd = ""
  }
' "$doc")

if [ "${#commands[@]}" -lt "$min" ]; then
  echo "::error::found ${#commands[@]} verification commands in $doc, expected at least $min"
  exit 1
fi

workdir=$(mktemp -d)
for cmd in "${commands[@]}"; do
  cmd="${cmd//"$placeholder"/$tag}"
  echo "+ $cmd"
  (cd "$workdir" && bash -euo pipefail -c "$cmd")
done
echo "all ${#commands[@]} documented verification commands passed for $tag"
