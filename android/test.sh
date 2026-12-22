#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/anywan-android-test.XXXXXXXX")
trap 'rm -rf "$TMP"' EXIT
javac -encoding UTF-8 --release 11 -d "$TMP" src/net/anywan/node/{NodeForm,NodePipe}.java \
    test/net/anywan/node/OfflineTest.java
java -cp "$TMP" net.anywan.node.OfflineTest
