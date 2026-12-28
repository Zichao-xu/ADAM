#!/bin/bash
# Build, sign, and package an iOS DevProbe app from a probe directory.
# Usage: build_probe.sh <probe_dir> [bundle_version]
set -euo pipefail
DIR="${1:?probe dir required}"
VER="${2:-1}"
ROOT="<LOCAL_ROOT>"
IDENTITY="Apple Development: <EMAIL> (QY4YYVFZ57)"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
APP="$DIR/SegProbe.app"
mkdir -p "$APP"
cp "$DIR/Info.plist" "$APP/Info.plist"
cp "$DIR/embedded.mobileprovision" "$APP/embedded.mobileprovision" 2>/dev/null || cp "$ROOT/tools/blit_raw/embedded.mobileprovision" "$APP/embedded.mobileprovision"
cp "$DIR/ent.plist" "$DIR/ent.plist" 2>/dev/null || true
# copy resources
for f in "$DIR"/*.bin; do [ -e "$f" ] && cp "$f" "$APP/"; done
xcrun --sdk iphoneos clang++ -x objective-c++ -std=c++17 -fobjc-arc -arch arm64e \
  -miphoneos-version-min=26.0 -isysroot "$SDK" -O2 -Wall -Wno-unused-function \
  -o "$APP/DevProbe" "$DIR/main.mm" \
  -framework Metal -framework IOKit -framework Foundation -framework CoreFoundation -ldl
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $VER" "$APP/Info.plist" 2>/dev/null || true
codesign --force --sign "$IDENTITY" --entitlements "$DIR/ent.plist" "$APP"
echo "built $APP"
