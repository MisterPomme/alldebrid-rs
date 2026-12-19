#!/bin/sh
# Installs the desktop launcher for AllDebrid RS.
#
# Works from a checkout (binary in target/release) or from a release bundle
# (binary next to the script). Generates
# ~/.local/share/applications/alldebrid.desktop, copies the icon into the
# hicolor theme and regenerates the desktop caches. Re-run after moving.
set -eu
cd "$(dirname "$0")"

DIR="$PWD"
APPS="$HOME/.local/share/applications"
ICONS="$HOME/.local/share/icons/hicolor/256x256/apps"

BIN="$DIR/target/release/alldebrid"
[ -x "$BIN" ] || BIN="$DIR/alldebrid"

mkdir -p "$APPS" "$ICONS"
sed "s|@BIN@|$BIN|g" alldebrid.desktop > "$APPS/alldebrid.desktop"
cp icons/icon.png "$ICONS/alldebrid.png"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APPS" || true
fi
if command -v kbuildsycoca6 >/dev/null 2>&1; then
    kbuildsycoca6 --noincremental || true
fi

echo "Launcher installed: $APPS/alldebrid.desktop (-> $BIN)"