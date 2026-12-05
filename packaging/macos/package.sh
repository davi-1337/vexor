#!/bin/bash
# Run on macOS: bash packaging/macos/package.sh GUI_BINARY CLI_BINARY VERSION OUTPUT_ZIP
set -euo pipefail

if [[ $# != 4 ]]; then
    echo "Usage: $0 GUI_BINARY CLI_BINARY VERSION OUTPUT_ZIP" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
gui=$1 cli=$2 version=$3 out=$4
[[ $gui = /* ]] || gui=$PWD/$gui
[[ $cli = /* ]] || cli=$PWD/$cli
[[ $out = /* ]] || out=$PWD/$out
for binary in "$gui" "$cli"; do
    if [[ ! -f $binary || ! -x $binary ]]; then
        echo "Missing executable: $binary" >&2
        exit 1
    fi
done
if [[ ! $version =~ ^([0-9]+\.[0-9]+\.[0-9]+)([-+][0-9A-Za-z.+-]+)?$ ]]; then
    echo "Expected a Cargo version, got: $version" >&2
    exit 2
fi
numeric_version=${BASH_REMATCH[1]}
if [[ -d $out ]]; then
    echo "Output must be a zip file, not a directory: $out" >&2
    exit 2
fi
mkdir -p "$(dirname "$out")"
stage=$(mktemp -d "$(dirname "$out")/.vexor-package.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
app=$stage/Vexor.app
contents=$app/Contents
mkdir -p "$contents/MacOS" "$contents/Resources"
sed "s/@NUMERIC_VERSION@/$numeric_version/g" "$root/crates/vexor-gui/src/desktop/Info.plist.in" > "$contents/Info.plist"
/usr/bin/plutil -lint "$contents/Info.plist"
/usr/bin/install -m 644 "$root/crates/vexor-gui/assets/vexor.icns" "$contents/Resources/vexor.icns"
/usr/bin/install -m 755 "$gui" "$contents/MacOS/vexor-gui"
/usr/bin/install -m 755 "$cli" "$contents/MacOS/vexor"
# Sign inside out: the app signature seals its companion executable. Ad hoc
# signing provides integrity but is not Developer ID signing or notarization.
/usr/bin/codesign --force --sign - --timestamp=none "$contents/MacOS/vexor"
/usr/bin/codesign --force --sign - --timestamp=none "$app"
/usr/bin/codesign --verify --deep --strict "$app"
/usr/bin/ditto -c -k --keepParent --norsrc "$app" "$stage/app.zip"
mv -f "$stage/app.zip" "$out"
