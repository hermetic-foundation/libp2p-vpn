# Run the standalone Android AAR smoke test

The test app uses the packaged AAR without the first-party application or a
local Rust build. It verifies that Android loads the JNI library, that creating,
inspecting, and renaming a profile preserve the peer ID, and that two enabled
overlays preflight to one TUN address set, route union, and MTU.

Use an x86_64 Linux host for the Nix commands. The flake enables Android SDK
license acceptance. From the SDK repository, build the AAR and enter the
Android development shell:

```sh
export SDK_AAR="$(nix build --no-link --print-out-paths .#android-aar)/libp2p-vpn-android.aar"
nix develop .#android
```

The flake's `android` check runs without an emulator. It checks the packaged
classes and JNI symbols, compiles an independent consumer, and runs the SDK
JVM tests against the AAR's classes. It also checks that R8 preserves the JNI
entry points and the consumer's lifecycle callback. To run the same package
check locally, set `ANDROID_HOME` to an SDK with platform 37.0 and build tools
37.0.0 installed, and
`ANDROID_JVM_TEST_CLASSPATH` to the JUnit 4.13.2, Hamcrest Core 1.3, and
org.json 20250517 jars, separated by colons:

```sh
bash tests/android-aar/check.sh "$SDK_AAR" "$NATIVE_LIB_DIR" arm64-v8a x86_64
```

`NATIVE_LIB_DIR` contains the input JNI libraries under their ABI directories.
List only the ABIs in the AAR.

To check that the smoke APK builds without a device:

```sh
apk="$(mktemp -d)/smoke.apk"
bash tests/android-aar/smoke/build.sh "$SDK_AAR" arm64-v8a "$apk"
```

## Run the APK

Use a booted emulator or a test device running Android 10 (API 29) or later.
Set `serial` to its serial from `adb devices` and `abi` to its primary ABI
(`x86_64` or `arm64-v8a`).

```sh
apk="$(mktemp -d)/smoke.apk"
bash tests/android-aar/smoke/build.sh "$SDK_AAR" "$abi" "$apk"
bash tests/android-aar/smoke/run.sh "$apk" "$serial"
```

A successful run prints `PASS Android AAR preserves peer identity across rename`
and `PASS Android AAR preflights a shared TUN for two overlays`.
The runner removes the test app afterward. The test does not request VPN access,
start a tunnel, or test network changes.
