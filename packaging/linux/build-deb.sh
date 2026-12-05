#!/usr/bin/env bash
# Run on the native Debian/Ubuntu build host with dpkg-dev and desktop-file-utils.
set -euo pipefail
if [[ $# != 3 ]]; then
    echo 'Usage: build-deb.sh VERSION RELEASE_BIN_DIR OUTPUT_DIR' >&2
    exit 2
fi
version=${1#v}
# A Debian prerelease must sort before its corresponding stable version.
deb_version=${version/-/\~}
dpkg --validate-version "$deb_version"
bin=$(realpath "$2")
mkdir -p "$3"
out=$(realpath "$3")
packaging=$(cd -- "$(dirname -- "$0")" && pwd)
gui="$packaging/../../crates/vexor-gui"
arch=$(dpkg-architecture -qDEB_HOST_ARCH)
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
cd "$build"
root=debian/vexor
install -Dm755 "$bin/vexor" "$root/usr/bin/vexor"
install -Dm755 "$bin/vexor-gui" "$root/usr/bin/vexor-gui"
install -Dm644 "$gui/src/desktop/vexor.desktop" "$root/usr/share/applications/vexor.desktop"
install -Dm644 "$gui/assets/vexor.svg" "$root/usr/share/icons/hicolor/scalable/apps/vexor.svg"
install -Dm644 "$packaging/copyright" "$root/usr/share/doc/vexor/copyright"
desktop-file-validate "$root/usr/share/applications/vexor.desktop"
cp "$packaging/control" debian/control
cat > debian/changelog <<EOF
vexor ($deb_version) unstable; urgency=medium

  * Upstream release $version.

 -- Vexor maintainers <davi-1337@users.noreply.github.com>  $(date -R)
EOF
gzip -n -9 -c debian/changelog > "$root/usr/share/doc/vexor/changelog.gz"
# Compute versioned dependencies from BOTH native ELF binaries. The control
# file also declares libraries loaded dynamically by winit/glutin.
dpkg-shlibdeps "$root/usr/bin/vexor" "$root/usr/bin/vexor-gui"
mkdir -p "$root/DEBIAN"
dpkg-gencontrol -pvexor -P"$root"
dpkg-deb --build --root-owner-group "$root" "$out/vexor_${version}_${arch}.deb"
