#!/usr/bin/env bash
# Eligibility decisions of the Dependabot queue workflow, kept here so a fixture
# test can pin them (scripts/dependabot-eligible_test.sh).
#
#   dependabot-eligible.sh body <title>   PR body on stdin; exit 0 = eligible
#   dependabot-eligible.sh authors        one commit-author login per line on
#                                         stdin; exit 0 = every one is the bot
#
# A body is eligible only when every "Bumps|Updates <dep> from A to B" line keeps
# the compatibility line: the major, and for a 0.x version the minor too (semver
# gives 0.x no stability inside a minor). The `golang` image never qualifies: its
# minor is the Go toolchain, which moves with the go directive and the analyser
# pins in one pull request. A digest bump or an unparsed body is not eligible.
set -euo pipefail

reason() { echo "$*" >&2; }

judge_body() {
  local title=$1 body pairs seen lines
  body=$(tr -d '\r')
  pairs=$(grep -E '^(Bumps|Updates) .* from `?v?[0-9]+\.[0-9][^ `]* to `?v?[0-9]+\.' <<<"$body" || true)
  if [ -n "$pairs" ]; then
    # A member line the version pattern cannot read (a dotless "from 6 to 7") must
    # not vanish from the verdict: every "from" line has to parse.
    seen=$(grep -cE '^(Bumps|Updates) .* from ' <<<"$body" || true)
    if [ "$seen" != "$(wc -l <<<"$pairs" | tr -d ' ')" ]; then
      reason "unparsed member line"
      return 1
    fi
  else
    pairs=$title
  fi
  # Dependabot links the name in a PR body: "Bumps [golang](https://...) from".
  if grep -qE '(^|[ `[])golang(`|\]\([^)]*\))? from ' <<<"$pairs"; then
    reason "golang image: toolchain bump moves go directive and analyser pins together"
    return 1
  fi
  lines=$(sed -nE 's/.* from `?v?([0-9]+)\.([0-9]+)[^ `]* to `?v?([0-9]+)\.([0-9]+).*/\1 \2 \3 \4/p' <<<"$pairs")
  if [ -z "$lines" ]; then
    reason "no parsable version pair"
    return 1
  fi
  # Compare majors; when the old major is 0 the minor is the compatibility line.
  if ! awk '{ if ($1 != $3 || ($1 == 0 && $2 != $4)) bad = 1 } END { exit bad }' <<<"$lines"; then
    reason "major, or 0.x minor, change"
    return 1
  fi
}

judge_authors() {
  local seen=0 login
  while IFS= read -r login; do
    login=${login%$'\r'}
    [ -n "$login" ] || continue
    seen=1
    if [ "$login" != "dependabot[bot]" ]; then
      reason "commit author $login is not dependabot[bot]"
      return 1
    fi
  done
  if [ "$seen" = 0 ]; then
    reason "no commit authors"
    return 1
  fi
}

case "${1:-}" in
  body) judge_body "${2:-}" ;;
  authors) judge_authors ;;
  *) echo "usage: $0 body <title> | authors" >&2; exit 2 ;;
esac
