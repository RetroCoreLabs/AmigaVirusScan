#!/bin/sh
# Puts AmigaVirusScan in the application menu of the current user, with its icon.
# Nothing goes outside the home folder and nothing needs root. The program also runs without this.
#
#   ~/.local/share/AmigaVirusScan/AmigaVirusScan                    the program
#   ~/.local/share/icons/hicolor/<size>/apps/amigavirusscan.*       the icon
#   ~/.local/share/applications/amigavirusscan.desktop              the menu entry
#
# To take it away again: ./install.sh --uninstall
# That leaves ~/AmigaVirusScan alone: the settings and the downloaded virus library.
set -e

here=$(cd "$(dirname "$0")" && pwd)
data="${XDG_DATA_HOME:-$HOME/.local/share}"
app="$data/AmigaVirusScan"
icons="$data/icons/hicolor"
menu="$data/applications"

if [ "$1" = "--uninstall" ]; then
    rm -f "$app/AmigaVirusScan" "$menu/amigavirusscan.desktop"
    rmdir "$app" 2>/dev/null || true
    for size in 16x16 24x24 32x32 48x48 64x64 128x128 256x256 512x512; do
        rm -f "$icons/$size/apps/amigavirusscan.png"
    done
    rm -f "$icons/scalable/apps/amigavirusscan.svg"
    echo "AmigaVirusScan is removed."
    exit 0
fi

mkdir -p "$app" "$menu" "$icons/scalable/apps"
# A new file takes the place of the old one, so it also works while the old program runs.
cp "$here/AmigaVirusScan" "$app/AmigaVirusScan.new"
chmod +x "$app/AmigaVirusScan.new"
mv -f "$app/AmigaVirusScan.new" "$app/AmigaVirusScan"

for size in 16 24 32 48 64 128 256 512; do
    mkdir -p "$icons/${size}x${size}/apps"
    cp "$here/icons/$size.png" "$icons/${size}x${size}/apps/amigavirusscan.png"
done
cp "$here/icons/amigavirusscan.svg" "$icons/scalable/apps/amigavirusscan.svg"

# The menu entry needs the full path of the program, which is only known now.
sed "s|__PROGRAM__|$app/AmigaVirusScan|" "$here/amigavirusscan.desktop" > "$menu/amigavirusscan.desktop"

# Most desktops see the new files by themselves; these two help the others.
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$menu" || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t "$icons" || true

echo "AmigaVirusScan is in the application menu. It can also be started as $app/AmigaVirusScan"
