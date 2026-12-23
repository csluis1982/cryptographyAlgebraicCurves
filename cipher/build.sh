#!/bin/sh
# Builds conformal-cipher.jar with plain javac (Java 17 or newer, no dependencies).
set -e
cd "$(dirname "$0")"
rm -rf build
javac --release 17 -d build src/conformal/*.java
jar --create --file conformal-cipher.jar --main-class conformal.Main -C build .
echo "built conformal-cipher.jar"
