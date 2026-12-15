#!/usr/bin/env bash
# Publish zonelint 0.1.0 to github.com/davidpluharik-wq/zonelint.
#
# Safe to run twice: each step checks whether it already happened. It never
# force-pushes and never touches any other repository.

set -euo pipefail

cd "$(dirname "$0")"

REPO="davidpluharik-wq/zonelint"
DESCRIPTION="Lint DNS master zone files offline: syntax, glue, CNAME conflicts and mail hazards."
TOPICS='{"names":["dns","zonefile","linux","networking","linter","sysadmin","cli","infrastructure"]}'
TAG="v0.1.0"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()  { printf '  ok  %s\n' "$*"; }
skip() { printf '  --  %s\n' "$*"; }

say "Checking local repository"
if [ "$(git branch --show-current)" != "main" ] || [ -n "$(git status --porcelain)" ]; then
  echo "  Publish requires main with all changes committed." >&2
  exit 1
fi
EXPECTED_REMOTE="https://github.com/$REPO.git"
if [ "$(git remote get-url --push origin)" != "$EXPECTED_REMOTE" ]; then
  echo "  Expected origin push URL: $EXPECTED_REMOTE" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  if [ "$(git rev-parse "$TAG^{commit}")" != "$(git rev-parse HEAD)" ]; then
    echo "  $TAG points to a different commit; review the release version before publishing." >&2
    exit 1
  fi
fi

say "Checking authentication"
LOGIN=$(gh api user --jq .login)
if [ "$LOGIN" != "davidpluharik-wq" ]; then
  echo "  Logged in as $LOGIN, expected davidpluharik-wq." >&2
  echo "  Run: gh auth login -h github.com" >&2
  exit 1
fi
ok "authenticated as $LOGIN"

say "Checking the repository exists"
if gh repo view "$REPO" >/dev/null 2>&1; then
  ok "repository exists"
else
  gh repo create "$REPO" --public --description "$DESCRIPTION"
  ok "created public repository $REPO"
fi

say "Pushing main"
git push -u origin main
ok "main pushed"

say "Setting repository metadata"
gh api -X PATCH "repos/$REPO" -f description="$DESCRIPTION" >/dev/null
ok "description set"
gh api -X PUT "repos/$REPO/topics" --input - <<<"$TOPICS" >/dev/null
ok "8 topics set"

say "Tagging $TAG"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  skip "tag $TAG already exists locally"
else
  git tag -a "$TAG" -m "zonelint 0.1.0"
  ok "tagged $TAG"
fi
git push origin "$TAG"
ok "tag pushed"

say "Creating the release"
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  skip "release $TAG already exists"
else
  gh release create "$TAG" --verify-tag -R "$REPO" --title "zonelint 0.1.0" --notes-file - <<'NOTES'
First release. Offline linter for DNS master zone files.

### What it does

- Parses RFC 1035-style zones: comments, multi-line parentheses, quoted strings with
  escapes, owner inheritance, `@`/relative/absolute names, unit-suffixed TTLs, `$ORIGIN`,
  `$TTL` and `$INCLUDE` (relative paths, origin override, cycle and depth detection).
- Validates RDATA for `SOA`, `NS`, `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `PTR`, `SRV`,
  `CAA`, `DS` and `DNSKEY`; unknown types are kept with a warning and invalid records
  are reported and excluded from relationship checks.
- Lint rules: SOA presence/order/apex/timers, missing NS, CNAME exclusivity, loops and
  chains, NS glue at apex and delegations, stray delegation data, MX/SRV targets pointing
  at CNAMEs, dangling MX targets, duplicate records and TTL mismatches.
- Commands: `lint FILE` (default for a bare file argument) and `records FILE`.
- Global options `--origin`, `--json`, `--no-color`, `--fail-on findings|errors|never`,
  `--version`; exit codes 0/1/2; stable JSON output.
- Reproducible synthetic demo zones (`tools/make_demo.py --check`) and README drift check.

### Notes

- Python 3.9+, zero runtime dependencies, 129 tests, MIT licensed.
- DNSSEC records are treated as unknown types; only the `IN` class is supported and
  `$GENERATE` is rejected as an unknown directive (documented in the README).
NOTES
  ok "release published"
fi

say "Done"
printf '  repo     https://github.com/%s\n' "$REPO"
printf '  release  https://github.com/%s/releases/tag/%s\n' "$REPO" "$TAG"
printf '  actions  https://github.com/%s/actions\n' "$REPO"
cat <<'NEXT'

Next: wait for CI to finish on Python 3.9, 3.11, 3.13 and 3.14. Once it is green,
add this line under the first heading in README.md and commit:

  [![CI](https://github.com/davidpluharik-wq/zonelint/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/zonelint/actions/workflows/ci.yml)

Only add the badge if the run passed.
NEXT
