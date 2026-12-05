# shellcheck shell=bash
# Sourced by ui.sh and autopilot.sh: puts the pinned Node on PATH when the
# machine has none. Keep in step with node-version in
# .github/workflows/ci.yml and the Node stage of build/admin.Dockerfile and
# build/autopilot.Dockerfile.
node_version="26.14.0"

if ! command -v node >/dev/null; then
  # GitLab's Go image has no Node: install the pinned release, checked
  # against hashes recorded here rather than ones fetched alongside it.
  # .tar.gz because that image has no xz.
  case "$(uname -m)" in
    x86_64) arch=x64 sha=a7fa9204c3f21869de0e3e6658ad8fbd119ade99de373d5791c3b72a7f34341c ;;
    aarch64) arch=arm64 sha=206121672327663b8b41d73a3a72bd412f4e5d336aad55cbdb3abe4af06787c7 ;;
    *) echo "no pinned Node for $(uname -m)" >&2; exit 1 ;;
  esac
  tarball="node-v${node_version}-linux-${arch}.tar.gz"
  dir="$(mktemp -d)"
  curl -fsSL "https://nodejs.org/dist/v${node_version}/${tarball}" -o "${dir}/${tarball}"
  echo "${sha}  ${dir}/${tarball}" | sha256sum -c -
  tar -xzf "${dir}/${tarball}" -C "${dir}"
  export PATH="${dir}/node-v${node_version}-linux-${arch}/bin:${PATH}"
fi
