#!/usr/bin/env bash
# Local APK build. No Gradle daemon, package repository or attached device needed.
set -euo pipefail
cd "$(dirname "$0")"
SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-"$HOME/Library/Android/sdk"}}
TOOLS="$SDK/build-tools/${BUILD_TOOLS:-36.0.0}"
ANDROID="$SDK/platforms/android-35/android.jar"
BIN=${ANYWAN_BINARY:-../dist/libanywan.so}
APK=${ANYWAN_APK:-../dist/AnyWAN-android-arm64.apk}
[[ -x "$TOOLS/aapt2" && -r "$ANDROID" && -r "$BIN" ]] || {
  echo "Need Android SDK platform 35, build tools, and $BIN (android/arm64 PIE)" >&2; exit 1;
}
# Verify ELF64, little-endian, DYN, EM_AARCH64.
python3 - "$BIN" <<'PY'
import struct,sys
with open(sys.argv[1], 'rb') as f:
    data=f.read()
header=data[:20]
if header[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<HH', header,16)!=(3,183):
    raise SystemExit("Expected arm64 position-independent executable (PIE)")
offset=struct.unpack_from('<Q',data,32)[0]
size,count=struct.unpack_from('<HH',data,54)
for i in range(count):
    kind,_,start,_,_,length,_,align=struct.unpack_from('<IIQQQQQQ',data,offset+i*size)
    if kind==3 and data[start:start+length].rstrip(b'\x00')!=b'/system/bin/linker64':
        raise SystemExit("ELF targets a non-Android linker, rebuild using GOOS=android")
    if kind==1 and align<16384:
        raise SystemExit("ELF load segments do not support 16 KiB pages")
    if kind==7 and align<64:
        raise SystemExit("ELF TLS incompatible with Android, rebuild using GOOS=android")
PY
TMP=$(mktemp -d "${TMPDIR:-/tmp}/anywan-android.XXXXXXXX")
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP"/{generated,classes,apk/lib/arm64-v8a} "$(dirname "$APK")"
"$TOOLS/aapt2" compile --dir res -o "$TMP/res.zip"
"$TOOLS/aapt2" link -o "$TMP/base.apk" -I "$ANDROID" --manifest AndroidManifest.xml \
    --java "$TMP/generated" "$TMP/res.zip"
javac -encoding UTF-8 --release 11 -cp "$ANDROID" -d "$TMP/classes" \
    src/net/anywan/node/*.java "$TMP/generated"/net/anywan/node/R.java
jar cf "$TMP/in.jar" -C "$TMP/classes" .
"$TOOLS/d8" --min-api 27 --lib "$ANDROID" --output "$TMP/apk" "$TMP/in.jar"
cp "$BIN" "$TMP/apk/lib/arm64-v8a/libanywan.so"
(cd "$TMP/apk" && zip -q ../base.apk classes.dex lib/arm64-v8a/libanywan.so)
"$TOOLS/zipalign" -f -P 16 4 "$TMP/base.apk" "$TMP/aligned.apk"
if [[ -z ${ANYWAN_KEYSTORE:-} ]]; then
    # Persistent local dev signing key so rebuilds can upgrade cleanly via adb install -r.
    ANYWAN_KEYSTORE="$HOME/.anywan-dev.jks"
    export ANYWAN_PASS="${ANYWAN_PASS:-android}"
    if [[ ! -f "$ANYWAN_KEYSTORE" ]]; then
        keytool -genkeypair -alias anywan -keyalg RSA -keysize 3072 -validity 3650 \
            -keystore "$ANYWAN_KEYSTORE" -storepass:env ANYWAN_PASS -keypass:env ANYWAN_PASS \
            -dname "CN=AnyWAN development build" -noprompt
    fi
fi
"$TOOLS/apksigner" sign --v4-signing-enabled false --ks "$ANYWAN_KEYSTORE" \
    --ks-pass env:ANYWAN_PASS --key-pass env:ANYWAN_PASS --out "$APK" "$TMP/aligned.apk"
"$TOOLS/apksigner" verify --verbose "$APK"
"$TOOLS/aapt" dump badging "$APK" | grep -E '^(package:|sdkVersion|targetSdkVersion|native-code|launchable-activity)'
