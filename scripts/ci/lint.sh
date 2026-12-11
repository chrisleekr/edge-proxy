#!/usr/bin/env bash
# Static checks. golangci-lint runs from its pinned image so no local install is needed.
set -euo pipefail

golangci_image="golangci/golangci-lint:v2.16.0@sha256:8e228091f8898f4c47250baee41ec2a45efe3a4e8d34872a3d041b05ce86ff93"

if [[ -z "$(go list ./... 2>/dev/null || true)" ]]; then
  echo "no Go packages yet; nothing to lint"
  exit 0
fi

"$(dirname "$0")/citations.sh"

go vet ./...

# GitHub runners and dev machines have shellcheck; the GitLab lint image does not.
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck scripts/*.sh scripts/ci/*.sh
else
  echo "shellcheck not installed; shell scripts not checked"
fi

if command -v golangci-lint >/dev/null 2>&1; then
  golangci-lint run ./...
else
  docker run --rm -v "$(pwd)":/app -w /app "${golangci_image}" golangci-lint run ./...
fi
