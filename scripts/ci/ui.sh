#!/usr/bin/env bash
# Builds and lints the admin UI, then runs its browser smoke tests against a
# real admin and Postgres, the edge's stream tests in Chromium, Firefox and
# WebKit, the docs screenshot check (which also records the docs demo) and the
# demo replay check. Needs Docker for testcontainers.
set -euo pipefail
cd "$(dirname "$0")/../.."

# shellcheck source=scripts/ci/node.sh
. scripts/ci/node.sh

(
  cd web/admin
  npm ci
  npx oxlint .
  npm run build
  npx playwright install --with-deps chromium firefox webkit
)

UI_SMOKE=1 go test -count=1 -run '^TestUISmoke$' ./internal/admin
BROWSER_SMOKE=1 go test -count=1 -run '^TestBrowserStreams$' ./internal/edge
./scripts/ci/screenshots.sh

# The demo code must stay out of the shipped bundle: Vite drops it when MODE is not demo.
if grep -rq "The demo is read-only" web/admin/dist/app; then
  echo "demo code found in web/admin/dist/app" >&2
  exit 1
fi
./scripts/ci/demo.sh check
