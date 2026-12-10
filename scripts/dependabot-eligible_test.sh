#!/usr/bin/env bash
# Fixture test for scripts/dependabot-eligible.sh. Run from anywhere.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
sut="$here/dependabot-eligible.sh"
fail=0

# expect <eligible|refused> <name> <title> <body>
expect() {
  local want=$1 name=$2 title=$3 body=$4 got
  if "$sut" body "$title" <<<"$body" 2>/dev/null; then got=eligible; else got=refused; fi
  if [ "$got" != "$want" ]; then echo "FAIL $name: want $want, got $got"; fail=1; else echo "ok   $name"; fi
}

expect_authors() {
  local want=$1 name=$2 logins=$3 got
  if "$sut" authors <<<"$logins" 2>/dev/null; then got=eligible; else got=refused; fi
  if [ "$got" != "$want" ]; then echo "FAIL $name: want $want, got $got"; fail=1; else echo "ok   $name"; fi
}

# Real inputs: #291 (grouped Go minor) and #290 (digest-only base image).
expect eligible "sqlite 1.63->1.64 (#291)" \
  "chore(deps): bump modernc.org/sqlite from 1.63.0 to 1.64.0 in the go-minor-patch group" \
  $'Bumps the go-minor-patch group with 1 update: [modernc.org/sqlite](https://gitlab.com/cznic/sqlite).\n\nUpdates `modernc.org/sqlite` from 1.63.0 to 1.64.0\n<details>'
expect refused "digest bump (#290)" \
  "chore(deps): bump oss-fuzz-base/base-builder-go from \`91f4811\` to \`4b2678c\` in /.clusterfuzzlite" \
  $'> [!WARNING]\n> Cooldown could not be applied.\n\nBumps oss-fuzz-base/base-builder-go from `91f4811` to `4b2678c`.\n'

expect eligible "patch bump" "bump x" $'Updates `github.com/a/b` from 1.2.3 to 1.2.4'
expect refused "major bump" "bump x" $'Updates `github.com/a/b` from 1.9.0 to 2.0.0'
expect refused "0.x minor (x/crypto)" "bump x" $'Updates `golang.org/x/crypto` from 0.59.0 to 0.60.0'
expect eligible "0.x patch" "bump x" $'Updates `golang.org/x/crypto` from 0.59.0 to 0.59.1'
expect refused "golang image minor" \
  "chore(deps): bump golang from 1.27-bookworm to 1.28-bookworm" \
  $'Bumps golang from 1.27-bookworm to 1.28-bookworm.\n'
expect refused "golang image patch (body)" "bump golang" $'Bumps golang from 1.27.3-bookworm to 1.27.4-bookworm.'
expect refused "golang image in a group" "bump" \
  $'Updates `modernc.org/sqlite` from 1.63.0 to 1.64.0\nUpdates `golang` from 1.27-bookworm to 1.28-bookworm'
expect eligible "golang.org module is not the image" "bump" $'Updates `golang.org/x/net` from 1.2.0 to 1.3.0'
expect refused "golang image, linked name (#293)" "bump golang" \
  $'Bumps [golang](https://github.com/docker-library/golang) from 1.27-bookworm to 1.28-bookworm.\n'
expect refused "golang image in a group, linked name" "bump" \
  $'Updates `modernc.org/sqlite` from 1.63.0 to 1.64.0\nUpdates [golang](https://github.com/docker-library/golang) from 1.27-bookworm to 1.28-bookworm'
expect eligible "linked golang.org module is not the image" "bump" \
  $'Updates [golang.org/x/net](https://github.com/golang/net) from 1.2.0 to 1.3.0'
expect refused "one major among members" "bump" \
  $'Updates `a` from 1.2.0 to 1.3.0\nUpdates `b` from 3.0.0 to 4.0.0'
expect refused "dotless member line" "bump" $'Updates `a` from 1.2.0 to 1.3.0\nUpdates `b` from 6 to 7'
expect refused "empty body, unparsable title" "chore: something" ""
expect eligible "title fallback" "chore(deps): bump c from 1.1.0 to 1.2.0" ""

expect_authors eligible "bot only" $'dependabot[bot]\ndependabot[bot]'
expect_authors refused "a human commit added" $'dependabot[bot]\nsomeone'
expect_authors refused "no authors" ""

exit $fail
