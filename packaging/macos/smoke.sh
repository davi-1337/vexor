#!/bin/bash
# Inputs must be real built binaries runnable on this Mac (including Rosetta).
# The GUI's --install-app branch probes the selected executable without bringing
# up a window or starting any Vexor services.
set -euo pipefail
if [[ $# != 3 ]]; then
    echo "Usage: $0 GUI_BINARY CLI_BINARY VERSION" >&2
    exit 2
fi
dir=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/vexor smoke.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
bin="$work/Custom Cargo Root/bin"
export HOME="$work/Cargo Home"
mkdir -p "$bin" "$HOME"
cp "$1" "$bin/vexor-gui"
cp "$2" "$bin/vexor"

executable() {
    local name
    name=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$1/Contents/Info.plist")
    [[ $name == vexor-gui ]] || return 1
    printf '%s/Contents/MacOS/%s\n' "$1" "$name"
}

"$bin/vexor-gui" --install-app
"$bin/vexor-gui" --install-app
app="$HOME/Applications/Vexor.app"
launcher=$(executable "$app")
# Simulate Cargo replacing the installed files (not editing their inodes).
mv "$bin" "$bin.previous"
mkdir "$bin"
cp "$1" "$bin/vexor-gui"
cp "$2" "$bin/vexor"
[[ $launcher -ef $bin/vexor-gui && $app/Contents/MacOS/vexor -ef $bin/vexor ]]
"$app/Contents/MacOS/vexor" --version
HOME="$work/Cargo Probe" "$launcher" --install-app
[[ -d "$work/Cargo Probe/Applications/Vexor.app" ]]

bash "$dir/package.sh" "$bin/vexor-gui" "$bin/vexor" "$3" "$work/App Bundle.zip"
rm -r "$bin" "$bin.previous"
/usr/bin/ditto -x -k "$work/App Bundle.zip" "$work/Unpacked"
app="$work/Unpacked/Vexor.app"
launcher=$(executable "$app")
[[ ! -L $launcher && ! -L $app/Contents/MacOS/vexor && -s $app/Contents/Resources/vexor.icns ]]
/usr/bin/codesign --verify --strict --deep "$app"
"$app/Contents/MacOS/vexor" --version
HOME="$work/Release Probe" "$launcher" --install-app
[[ -d "$work/Release Probe/Applications/Vexor.app" ]]
printf '%s\n' 'macOS Cargo registration and standalone app archive passed.'
