#!/bin/sh
# Builds build/conformal-cipher.apk with the Android SDK tools only (no Gradle).
# Needs Java 17+, platform android-36 and build-tools 36.0.0.
set -e
cd "$(dirname "$0")"
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
BT="$SDK/build-tools/36.0.0"
PLATFORM="$SDK/platforms/android-36/android.jar"
CIPHER=../cipher/src/conformal

rm -rf build
mkdir -p build/classes build/dex

"$BT/aapt2" compile --dir res -o build/res.zip
"$BT/aapt2" link -I "$PLATFORM" --manifest AndroidManifest.xml -o build/unsigned.apk build/res.zip

# The cipher itself is compiled from the desktop sources, so both use the same file format.
javac --release 17 -cp "$PLATFORM" -d build/classes \
    "$CIPHER/MobiusGroup.java" "$CIPHER/Keys.java" "$CIPHER/FileCipher.java" "$CIPHER/SelfTest.java" \
    src/conformal/android/*.java
jar --create --file build/classes.jar -C build/classes .
"$BT/d8" --release --min-api 34 --lib "$PLATFORM" --output build/dex build/classes.jar
jar --update --file build/unsigned.apk -C build/dex classes.dex

# A throwaway signing key, made once and never committed. If it is lost, uninstall the app
# before installing a new build (this deletes the keys stored in the app).
if [ ! -f debug.keystore ]; then
    keytool -genkeypair -keystore debug.keystore -storepass android -keypass android \
        -alias debug -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Conformal Cipher Debug"
fi
"$BT/zipalign" -f 4 build/unsigned.apk build/aligned.apk
"$BT/apksigner" sign --ks debug.keystore --ks-pass pass:android --out build/conformal-cipher.apk build/aligned.apk
echo "built android/build/conformal-cipher.apk"
