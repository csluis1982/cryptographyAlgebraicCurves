# Conformal Cipher for Android

The same research cipher as [`cipher/`](../cipher), as a phone app. `build.sh` compiles the
desktop classes `MobiusGroup`, `Keys` and `FileCipher` straight from `cipher/src`, so key files
and `.ccf` files work on both. **For research and teaching only.**

Needs Android 14 (API 34) or newer. The app asks for no permissions.

## Build and install

Needs Java 17+, and an Android SDK with platform `android-36` and build-tools `36.0.0`
(in `~/Android/Sdk`, or set `ANDROID_HOME`).

```sh
./build.sh
adb install -r build/conformal-cipher.apk
```

The first build creates `debug.keystore`, which is not committed. An APK signed with a different
keystore can't update an installed app: you would have to uninstall it, which deletes its keys.

## Known limits

- Files are held in memory while they are processed, so very large files are refused.
- Private keys are in the app's private storage, unencrypted. Uninstalling the app deletes them.
