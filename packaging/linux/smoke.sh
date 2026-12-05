#!/usr/bin/env bash
# Debian/Ubuntu, dpkg, desktop-file-utils, libglib2.0-bin; no display or sudo.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo 'Usage: smoke.sh RELEASE_BIN_DIR PACKAGE.deb' >&2
    exit 2
fi
bin=$(realpath "$1")
deb=$(realpath "$2")
tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/vexor-smoke.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
export HOME="$tmp/home" XDG_DATA_HOME="$tmp/user data" XDG_CONFIG_HOME="$tmp/config"
export XDG_CACHE_HOME="$tmp/cache" XDG_STATE_HOME="$tmp/state"
mkdir -p "$HOME"

root="$tmp/package"
dpkg-deb -x "$deb" "$root"
[[ $(dpkg-deb -f "$deb" Package) == vexor ]]
depends=$(dpkg-deb -f "$deb" Depends)
[[ $depends == *libc6* && $depends == *libegl1* && $depends == *libxkbcommon0* ]]
for name in vexor vexor-gui; do
    test -x "$root/usr/bin/$name"
    cmp "$root/usr/bin/$name" "$bin/$name"
done
system_entry="$root/usr/share/applications/vexor.desktop"
desktop-file-validate "$system_entry"
grep -Fxq 'Exec=/usr/bin/vexor-gui' "$system_entry"
grep -Fxq 'Icon=vexor' "$system_entry"
system_icon="$root/usr/share/icons/hicolor/scalable/apps/vexor.svg"
test -s "$system_icon"

# Exercise both quoted Exec paths and paths with field-code/metacharacter
# hazards. Re-register from a new Cargo root to verify updates replace the
# old target rather than depending on PATH or the original install location.
entry="$XDG_DATA_HOME/applications/vexor.desktop"
for dir in "$tmp/Cargo's \"root\" with \$ and \\ and \`" "$tmp/custom=%f; root"; do
    gui="$dir/vexor-gui"
    install -Dm755 "$bin/vexor-gui" "$gui"
    "$gui" --install-app
    "$gui" --install-app
    desktop-file-validate "$entry"
    grep -Fxq 'Icon=vexor' "$entry"
    cmp "$system_icon" "$XDG_DATA_HOME/icons/hicolor/scalable/apps/vexor.svg"

    # Let the desktop's actual Exec parser dispatch a harmless probe at the
    # registered GUI path. Never start the GUI, CLI, or any network services.
    export VEXOR_LAUNCH_MARKER="$dir/started"
    printf '%s\n' '#!/bin/sh' 'printf "%s" "$0" > "$VEXOR_LAUNCH_MARKER"' > "$gui"
    gio launch "$entry"
    for ((i=0; i<100; i++)); do
        [[ -s $VEXOR_LAUNCH_MARKER ]] && break
        sleep .05
    done
    [[ $(cat "$VEXOR_LAUNCH_MARKER") == "$gui" ]]
done
