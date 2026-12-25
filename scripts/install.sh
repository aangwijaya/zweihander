#!/bin/sh
# Installs `zwei` on Linux into ~/.local/bin, without sudo:
#   curl -fsSL https://github.com/aangwijaya/zweihander/releases/latest/download/install.sh | sh
# Each Release has its own copy, which installs exactly that Release.
# It writes ~/.local/bin/zwei and a temporary folder that it removes again, nothing else.

say() {
  printf '%s\n' "$*"
}

die() {
  printf 'zwei was not installed: %s\n' "$*" >&2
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

  tar -xzf "$tmp/zwei.tar.gz" -C "$tmp" "$name/zwei"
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
  say "Run \`zwei\` inside a repo. The Host Scanner is a separate step: $repo#host"
}

main "$@"
