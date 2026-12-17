# November for Android

Kotlin, Jetpack Compose and Media3 client for [protocol v1](../docs/SPEC.md). Android 8+ and a secure system lock are required. The app reads mirrored files offline; synchronization, imports and edits need a connection.

## Build and install

Set `JAVA_HOME` to a JDK 17 or 21 and `ANDROID_HOME` to an Android SDK with platform 35 and Build Tools 35.0.0. From this directory:

```sh
chmod +x gradlew
./gradlew testDebugUnitTest assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

On Windows use `gradlew.bat`. The optional `portable.cmd` helper expects a private sibling `.tools` directory; the SDK is not distributed. For normal use verify the signed release APK against the matching release checksums. A debug APK is not production-signed and may use a different key on every CI run.

**Upgrading a private build:** the public application ID is `org.novembervault.app`. An update requires the original application ID, compatible version code and the same signing certificate. Supply the original ID privately via `-PvaultApplicationId=<installed-id>` or `vaultApplicationId` in your user-level Gradle properties. Keep the original network policy for a legacy private endpoint or migrate to trusted HTTPS first. The public APK otherwise installs separately. Do not uninstall, clear storage or discard a signing key to work around conflicts. Verify the server backup and ability to unlock from Web first.

## Pairing and safety

Follow [Android LAN access](../docs/SELF_HOSTING.md#android-lan-access). HTTPS is the default. Scan the mode 1 QR privately; it contains the raw master key. A pattern and PIN wrap the key locally, and an authentication-bound Android Keystore key protects the pairing record. The panic PIN or five consecutive failed inner unlock attempts trigger local cleanup and best-effort self-revocation. If offline, revoke the device ID in Web too. This does not delete the server vault. See [local protection](../docs/SPEC.md#local-protection-and-mirroring) for limitations.
