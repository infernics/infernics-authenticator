#!/usr/bin/env bash
# Small verified Gradle bootstrap for this repository. The standard wrapper JAR is
# intentionally not embedded in this first source drop; Gradle 8.14.8 is downloaded
# only when no matching local installation is available.
set -euo pipefail

GRADLE_VERSION="8.14.8"
GRADLE_SHA256="94da89692fc3ca6d2d0ce6bb48548762ea0f1897ba444286f5c7f3759c7af651"
BASE_DIR="${GRADLE_USER_HOME:-$HOME/.gradle}/infernics-bootstrap"
INSTALL_DIR="$BASE_DIR/gradle-$GRADLE_VERSION"
ZIP_PATH="$BASE_DIR/gradle-$GRADLE_VERSION-bin.zip"

if command -v gradle >/dev/null 2>&1; then
    INSTALLED_VERSION="$(gradle --version 2>/dev/null | sed -n 's/^Gradle \([0-9][^ ]*\).*/\1/p' | head -n 1)"
    if [[ "$INSTALLED_VERSION" == "$GRADLE_VERSION" ]]; then
        exec gradle "$@"
    fi
fi

if [[ ! -x "$INSTALL_DIR/bin/gradle" ]]; then
    mkdir -p "$BASE_DIR"
    if [[ ! -f "$ZIP_PATH" ]]; then
        command -v curl >/dev/null 2>&1 || { echo "curl is required to bootstrap Gradle $GRADLE_VERSION" >&2; exit 1; }
        curl --fail --location --retry 3 --output "$ZIP_PATH.tmp" \
            "https://services.gradle.org/distributions/gradle-$GRADLE_VERSION-bin.zip"
        mv "$ZIP_PATH.tmp" "$ZIP_PATH"
    fi
    ACTUAL_SHA256="$(sha256sum "$ZIP_PATH" | awk '{print $1}')"
    if [[ "$ACTUAL_SHA256" != "$GRADLE_SHA256" ]]; then
        rm -f "$ZIP_PATH"
        echo "Gradle distribution checksum mismatch; refusing to execute it." >&2
        exit 1
    fi
    command -v unzip >/dev/null 2>&1 || { echo "unzip is required to bootstrap Gradle $GRADLE_VERSION" >&2; exit 1; }
    unzip -q -o "$ZIP_PATH" -d "$BASE_DIR"
fi

exec "$INSTALL_DIR/bin/gradle" "$@"
