#!/bin/sh
# Installs `zwei` on Linux into ~/.local/bin, without sudo:
#   curl -fsSL https://github.com/aangwijaya/zweihander/releases/latest/download/install.sh | sh
# With `--host` it also installs `zwei-host` as /usr/local/bin/zwei-host (root:root, 0755),
# the only step that uses sudo:
#   curl -fsSL https://github.com/aangwijaya/zweihander/releases/latest/download/install.sh | sh -s -- --host
# Each Release has its own copy, which installs exactly that Release.
# It writes ~/.local/bin/zwei, with --host /usr/local/bin/zwei-host, and a temporary
# folder that it removes again, nothing else.

say() {
  printf '%s\n' "$*"
}

die() {
  printf 'zwei was not installed: %s\n' "$*" >&2
  exit 1
}

# The command is this script again: it checks the hash, and a failed download changes nothing.
host_fail() {
  printf 'zwei-host was not installed: %s\n' "$*" >&2
  printf 'Run this again as a user who may use sudo, or as root:\n' >&2
  printf '  curl -fsSL %s/releases/download/%s/install.sh | sh -s -- --host\n' "$repo" "$tag" >&2
  exit 1
}

fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl --proto '=https' -fsSL -o "$2" "$1" || die "cannot download $1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1" || die "cannot download $1"
  else
    die "curl or wget is needed"
  fi
}

# Everything runs from here, and the call is the last line: a script that was cut off does nothing.
main() {
  set -eu
  host=0
  for arg in "$@"; do
    case "$arg" in
      --host) host=1 ;;
      *) die "unknown option: $arg" ;;
    esac
  done
  # The release workflow writes the tag here.
  tag='@TAG@'
  repo='https://github.com/aangwijaya/zweihander'
  case "$tag" in
    v[0-9]*) ;;
    *) die "this copy has no version; use the one from $repo/releases" ;;
  esac

  os=$(uname -s)
  case "$os" in
    Linux) ;;
    Darwin) die "there is no macOS binary yet; use: cargo install --locked --git $repo --tag $tag zwei-tui" ;;
    *) die "$os is not supported; see $repo#readme" ;;
  esac
  arch=$(uname -m)
  case "$arch" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "there is no binary for $arch; use: cargo install --locked --git $repo --tag $tag zwei-tui" ;;
  esac
  [ -n "${HOME:-}" ] || die "HOME is not set"
  dir="$HOME/.local/bin"
  [ ! -d "$dir/zwei" ] || die "$dir/zwei is a folder"

  name="zwei-$tag-$arch-unknown-linux-musl"
  tmp=$(mktemp -d)
  new="$dir/.zwei.new.$$"
  trap 'rm -rf "${tmp:?}" "${new:?}"' EXIT
  trap 'exit 1' HUP INT TERM

  say "Downloading zwei $tag for Linux $arch"
  fetch "$repo/releases/download/$tag/$name.tar.gz" "$tmp/zwei.tar.gz"
  fetch "$repo/releases/download/$tag/SHA256SUMS" "$tmp/SHA256SUMS"

  # BusyBox `sha256sum -c` has no --ignore-missing, so compare here.
  want=$(awk -v file="$name.tar.gz" '$2 == file { print $1 }' "$tmp/SHA256SUMS")
  [ -n "$want" ] || die "SHA256SUMS has no hash for $name.tar.gz"
  got=$(sha256sum <"$tmp/zwei.tar.gz" | cut -d ' ' -f 1)
  [ "$got" = "$want" ] || die "the hash of $name.tar.gz does not match SHA256SUMS"

  if [ "$host" = 1 ]; then
    tar -xzf "$tmp/zwei.tar.gz" -C "$tmp" "$name/zwei" "$name/zwei-host" ||
      die "the archive does not contain zwei and zwei-host"
  else
    tar -xzf "$tmp/zwei.tar.gz" -C "$tmp" "$name/zwei"
  fi
  mkdir -p "$dir"
  cp "$tmp/$name/zwei" "$new"
  chmod 755 "$new"
  version=$("$new" --version) || die "the binary does not run on this system"
  mv -f "$new" "$dir/zwei"
  say "Installed $version as $dir/zwei (hash checked)"

  case ":$PATH:" in
    *":$dir:"*)
      first=$(command -v zwei || true)
      if [ "$first" != "$dir/zwei" ]; then
        say "Note: \`zwei\` still starts $first, which comes first in PATH."
      fi
      ;;
    *)
      say "$dir is not in PATH. Add this line to your shell profile:"
      # shellcheck disable=SC2016
      say '  export PATH="$HOME/.local/bin:$PATH"'
      ;;
  esac

  if [ "$host" = 1 ]; then
    if [ "$(id -u)" -eq 0 ]; then
      install -o root -g root -m 0755 "$tmp/$name/zwei-host" /usr/local/bin/zwei-host ||
        host_fail "the install command failed"
    elif ! command -v sudo >/dev/null 2>&1; then
      host_fail "sudo is not installed"
    else
      sudo install -o root -g root -m 0755 "$tmp/$name/zwei-host" /usr/local/bin/zwei-host ||
        host_fail "sudo was refused or failed"
    fi
    say "Installed the Host Scanner as /usr/local/bin/zwei-host (hash checked)"
  fi

  if [ "$host" = 1 ] || [ -x /usr/local/bin/zwei-host ] || [ -x /usr/bin/zwei-host ]; then
    say "Run \`zwei\` inside a repo."
  else
    say "Run \`zwei\` inside a repo. To install the Host Scanner too, run:"
    say "  curl -fsSL $repo/releases/latest/download/install.sh | sh -s -- --host"
  fi
}

main "$@"
