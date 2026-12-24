#!/bin/sh
# Build a runnable Wine64 installation: AMD64 PE modules and Unix libraries.
# Usage: build-win64.sh WINE_SOURCE_ARCHIVE NEW_WORK_DIR DIST [JOBS]
# The source archive must match tools/release/wine.json. DIST receives
# lib/wine/x86_64-windows, lib/wine/x86_64-unix, share/wine and bin/wineserver.
set -eu
export LC_ALL=C
if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
    echo "usage: $0 WINE_SOURCE_ARCHIVE NEW_WORK_DIR DIST [JOBS]" >&2
    exit 2
fi
jobs=${4:-2}
case "$jobs" in
    ''|0|*[!0-9]*) echo "JOBS must be a positive integer" >&2; exit 2 ;;
esac
if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ]; then
    echo "this Wine64 build needs x86_64 Linux" >&2
    exit 1
fi
for tool in gcc make flex bison python3 x86_64-w64-mingw32-gcc \
    x86_64-w64-mingw32-objdump; do
    command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 1; }
done

tools=$(cd "$(dirname "$0")" && pwd)
expected=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["source"]["sha256"])' \
    "$tools/../release/wine.json")
digest=$(sha256sum <"$1")
if [ "${digest%% *}" != "$expected" ]; then
    echo "Wine source archive does not match the project pin" >&2
    exit 1
fi
mkdir "$2"
root=$(cd "$2" && pwd)
dist=$3
mkdir -p "$dist"
dist=$(cd "$dist" && pwd)
mkdir "$root/source" "$root/build"
tar -xJf "$1" -C "$root/source"
cd "$root/build"

# A fresh tree keeps the i386 media patches and artifacts out of this build.
../source/wine-11.0/configure --enable-win64 --enable-archs=x86_64 --with-mingw \
    --with-freetype \
    --without-x --without-wayland --without-pulse --without-alsa --without-oss \
    --without-gstreamer --without-ffmpeg --without-cups --without-dbus \
    --without-sane --without-gphoto --without-v4l2 --without-pcap --without-usb \
    --without-udev --without-unwind --without-krb5 --without-gssapi \
    --without-netapi --without-opencl --without-vulkan \
    --without-sdl --without-capi --without-xinerama --without-fontconfig \
    --without-gnutls --without-inotify --without-pcsclite --without-osmesa \
    --without-smbios

make -j"$jobs"
make -j"$jobs" install-lib DESTDIR="$root/install"
# wineserver starts a prefix on hosts that do not build the in-process server.
make -C server install DESTDIR="$root/install" >/dev/null

windows="$dist/lib/wine/x86_64-windows"
unix="$dist/lib/wine/x86_64-unix"
mkdir -p "$windows" "$unix" "$dist/share" "$dist/bin"
cp -a "$root/install/usr/local/lib/wine/x86_64-windows/." "$windows/"
cp -a "$root/install/usr/local/lib/wine/x86_64-unix/." "$unix/"
if [ -d "$root/install/usr/local/share/wine" ]; then
    cp -a "$root/install/usr/local/share/wine" "$dist/share/"
fi
if [ -x "$root/install/usr/local/bin/wineserver" ]; then
    cp "$root/install/usr/local/bin/wineserver" "$dist/bin/wineserver"
fi

test -f "$windows/ntdll.dll"
test -f "$unix/ntdll.so"
test -f "$unix/win32u.so"
x86_64-w64-mingw32-objdump -f "$windows/ntdll.dll" | grep 'file format pei-x86-64' >/dev/null
python3 - "$dist" <<'PY'
import hashlib, json, os, sys
dist = sys.argv[1]
rows = []
for folder in ("lib/wine/x86_64-windows", "lib/wine/x86_64-unix"):
    root = os.path.join(dist, folder)
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            continue
        digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
        rows.append({"path": f"{folder}/{name}", "sha256": digest, "bytes": os.path.getsize(path)})
record = {
    "wine": "11.0",
    "arch": "x86_64",
    "modules": rows,
}
out = os.path.join(dist, "share/hitode")
os.makedirs(out, exist_ok=True)
with open(os.path.join(out, "win64-dist.json"), "w", encoding="utf-8") as fh:
    json.dump(record, fh, indent=2)
    fh.write("\n")
print(f"Wine64 distribution: {dist} ({len(rows)} modules)")
PY
