# shellcheck shell=bash
# Sourced by ui.sh and autopilot.sh: puts the pinned Node on PATH when the
# machine has none. Keep in step with node-version in
# .github/workflows/ci.yml and the Node stage of build/admin.Dockerfile and
# build/autopilot.Dockerfile.
node_version="26.15.1"

if ! command -v node >/dev/null; then
  # GitLab's Go image has no Node: install the pinned release, checked
  # against hashes recorded here rather than ones fetched alongside it.
  # .tar.gz because that image has no xz.
  case "$(uname -m)" in
    x86_64) arch=x64 sha=1866b4e5a0116e006cdffd40c32980429760613406df18fa5e8900efd0a662cd ;;
    aarch64) arch=arm64 sha=445cbe20f8dd106dabd470c81bcb0f7758684dac81dc2b68dffcb8af6de927b5 ;;
    *) echo "no pinned Node for $(uname -m)" >&2; exit 1 ;;
  esac
  tarball="node-v${node_version}-linux-${arch}.tar.gz"
  dir="$(mktemp -d)"
  curl -fsSL "https://nodejs.org/dist/v${node_version}/${tarball}" -o "${dir}/${tarball}"
  echo "${sha}  ${dir}/${tarball}" | sha256sum -c -
  tar -xzf "${dir}/${tarball}" -C "${dir}"
  export PATH="${dir}/node-v${node_version}-linux-${arch}/bin:${PATH}"
fi
