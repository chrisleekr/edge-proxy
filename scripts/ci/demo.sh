#!/usr/bin/env bash
# Docs demo: the admin UI built in demo mode, replaying the real admin's
# answers recorded by the docs screenshot harness (web/admin/demo-data).
#   demo.sh build OUT   record, build into OUT, relative to the repo root (docs-deploy: site/demo), and replay it
#   demo.sh check       build into a temp dir and open every recorded page; fails on an unrecorded
#                       request, a link to an unrecorded page, a console error or an off-origin
#                       request, and on an address read that bypasses the router. Needs
#                       demo-data/api.json, which scripts/ci/screenshots.sh writes.
# Needs Docker, Go and web/admin's npm packages.
set -euo pipefail
cd "$(dirname "$0")/../.."

# shellcheck source=scripts/ci/node.sh
. scripts/ci/node.sh

build() {
  # The demo build serves demo-data as its public dir, so the icons must be copied in for Vite to link them.
  cp -R web/admin/public/. web/admin/demo-data/
  (cd web/admin && npx vite build --mode demo --base /edge-proxy/demo/ --outDir "$1" --emptyOutDir)
}

# replay opens every recorded page of the build in $1.
replay() {
  (cd web/admin && DEMO_DIR="$1" npx playwright test -c playwright.demo.config.ts)
}

case "${1:-}" in
build)
  [ -n "${2:-}" ] || { echo "usage: $0 build OUT" >&2; exit 2; }
  out="$PWD/$2"
  # The recording needs dist/app: TestDocScreenshots serves the normal build.
  (cd web/admin && npm ci && npm run build)
  DOC_SCREENSHOTS=demo go test -count=1 -timeout 25m -run '^TestDocScreenshots$' ./internal/admin
  build "$out"
  # The deploy records afresh, so what it publishes is replayed here, not only the PR's recording.
  (cd web/admin && npx playwright install --with-deps chromium)
  replay "$out"
  ;;
check)
  # The demo keeps the app's path and query in the hash, so a location read outside the router sees none of them.
  if grep -rnE '\blocation\.(pathname|search|hash)' web/admin/src --exclude=router.tsx; then
    echo "read the address through loc() from router.tsx, which the demo's hash routing also serves" >&2
    exit 1
  fi
  dir="$(mktemp -d)"
  trap 'rm -rf "$dir"' EXIT
  build "$dir"
  replay "$dir"
  ;;
*)
  echo "usage: $0 build OUT | check" >&2
  exit 2
  ;;
esac
