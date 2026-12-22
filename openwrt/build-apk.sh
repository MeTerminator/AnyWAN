#!/bin/sh
# Build on Linux with apk-tools 3.x (mkpkg applet) and coreutils or BusyBox.
# Invoke under fakeroot or in a clean build container to ensure root ownership.
set -eu
umask 022
[ "$(id -u)" = 0 ] || { echo "Run under fakeroot or a Linux build container" >&2; exit 1; }
cd "$(dirname "$0")"
APK=${APK:-apk}
VERSION=${VERSION:-0.1.0-r1}
NAME=luci-app-anywan
CORE=${CORE:-../dist/anywan-linux-amd64}
OUT=${OUT:-../dist}
[ -s "$CORE" ] || { echo "Missing x86_64 gateway executable: $CORE" >&2; exit 1; }
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$OUT" "$stage/usr/sbin" "$stage/lib/apk/packages"
cp -R root/. "$stage/"
cp "$CORE" "$stage/usr/sbin/anywan"
chmod 755 "$stage" "$stage/usr/sbin/anywan" "$stage/usr/libexec/rpcd/anywan" "$stage/etc/init.d/anywan"
chmod 700 "$stage/etc/anywan"
chmod 600 "$stage/etc/anywan/config.json"
# Never bundle runtime state or development files.
[ ! -e "$stage/etc/anywan/state.json" ] || { echo 'Remove private state from build tree.' >&2; exit 1; }
(
    cd "$stage"
    manifest="lib/apk/packages/$NAME"
    printf '/etc/anywan/config.json\n' > "$manifest.conffiles"
    printf '/etc/anywan/config.json %s\n' "$(sha256sum etc/anywan/config.json | cut -d' ' -f1)" > "$manifest.conffiles_static"
    touch "$manifest.list"
    find . \( -type f -o -type l \) | sed 's,^\.,,' | sort > "$manifest.list"
)
# OpenWrt 25.12 builds of libapk cannot decode zstd. Specify deflate.
"$APK" mkpkg --compression deflate \
    --info "name:$NAME" --info "version:$VERSION" --info "arch:x86_64" \
    --info "description:AnyWAN gateway and LuCI exit selection" \
    --info "origin:$NAME" \
    --info "depends:luci-base rpcd jsonfilter firewall4 nftables-json kmod-tun" \
    --script "post-install:scripts/post-install" \
    --script "pre-upgrade:scripts/pre-upgrade" --script "post-upgrade:scripts/post-upgrade" \
    --script "pre-deinstall:scripts/pre-deinstall" --script "post-deinstall:scripts/post-deinstall" \
    --files "$stage" --output "$OUT/$NAME-$VERSION.apk"
"$APK" verify --allow-untrusted "$OUT/$NAME-$VERSION.apk"
sha256sum "$OUT/$NAME-$VERSION.apk"
