#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if (( $# < 3 )); then
  echo "usage: bash check.sh SDK.aar NATIVE_LIB_DIR ABI [ABI ...]" >&2
  exit 2
fi

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
sdk_dir="$test_dir/../../sdk/android"
aar="$1"
native_lib_dir="$2"
shift 2
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

platform="${ANDROID_HOME:?Set ANDROID_HOME to an installed Android SDK}/platforms/android-${ANDROID_COMPILE_SDK:-37.0}/android.jar"
r8="$ANDROID_HOME/build-tools/${ANDROID_BUILD_TOOLS:-37.0.0}/lib/d8.jar"
for input in "$platform" "$r8"; do
  if [[ ! -f "$input" ]]; then
    echo "missing Android SDK input: $input" >&2
    exit 1
  fi
done

entries=(AndroidManifest.xml R.txt classes.jar proguard.txt)
for abi in "$@"; do
  entries+=("jni/$abi/libp2p_vpn_android.so")
done
unzip -Z1 "$aar" | sort > "$work/actual"
printf '%s\n' "${entries[@]}" | sort | diff -u - "$work/actual"
unzip -p "$aar" AndroidManifest.xml > "$work/manifest"
grep -Fq 'android:minSdkVersion="29"' "$work/manifest"
cmp "$sdk_dir/AndroidManifest.xml" "$work/manifest"
test "$(unzip -p "$aar" R.txt | wc -c)" -eq 0
unzip -p "$aar" proguard.txt > "$work/proguard"
cmp "$sdk_dir/proguard.txt" "$work/proguard"
grep -Fxq -- '-keep class org.hermeticfoundation.p2pvpn.NativeBridge {' "$work/proguard"
grep -Fxq '    native <methods>;' "$work/proguard"

bridge=org.hermeticfoundation.p2pvpn.NativeBridge
prefix=Java_org_hermeticfoundation_p2pvpn_NativeBridge_
unzip -p "$aar" classes.jar > "$work/classes.jar"
mapfile -d '' sources < <(find "$sdk_dir/java" -name '*.java' -type f -print0 | sort -z)
javac --release 8 -classpath "$platform" -d "$work/expected" "${sources[@]}"
find "$work/expected" -name '*.class' -type f -printf '%P\n' | sort > "$work/expected-classes"
jar --list --file "$work/classes.jar" | sort | diff -u "$work/expected-classes" -
javac --release 8 -Xlint:all -Werror -classpath "$work/classes.jar:$platform" \
  -d "$work/consumer" "$test_dir/AndroidSdkConsumer.java"
javap -public -classpath "$work/classes.jar" "$bridge" > "$work/public"
if grep -Eq 'native(CreateE2eProfile|DebugTransportSnapshot|DiagnosticDhtPause|DiagnosticProbePause|Start|PairRpc)\(' "$work/public"; then
  echo "internal JNI methods must not be public" >&2
  exit 1
fi

jar --create --no-manifest --file "$work/consumer.jar" -C "$work/consumer" .
java -classpath "$r8" com.android.tools.r8.R8 \
  --classfile --release --lib "$platform" --output "$work/shrunk.jar" \
  --pg-conf "$work/proguard" --pg-conf "$test_dir/consumer.pro" \
  "$work/classes.jar" "$work/consumer.jar"
javap -public -classpath "$work/shrunk.jar" "$bridge" > "$work/shrunk"
diff -u <(sed -n '/ native /p' "$work/public") <(sed -n '/ native /p' "$work/shrunk")
javap -public -classpath "$work/shrunk.jar" 'example.consumer.AndroidSdkConsumer$LifecycleListener' \
  > "$work/listener"
grep -Eq 'public (final )?void run\(\);' "$work/listener"

javap -private -classpath "$work/classes.jar" "$bridge" \
  | sed -nE "s/.* native String ([A-Za-z0-9]+)\(.*/$prefix\1/p; s/.* native java\.lang\.String ([A-Za-z0-9]+)\(.*/$prefix\1/p" \
  | sort -u > "$work/expected-jni"
test -s "$work/expected-jni"

for abi in "$@"; do
  library="$native_lib_dir/$abi/libp2p_vpn_android.so"
  unzip -p "$aar" "jni/$abi/libp2p_vpn_android.so" | cmp "$library" -
  nm -D --defined-only --format=posix "$library" \
    | awk -v prefix="$prefix" 'index($1, prefix) == 1 { print $1 }' \
    | sort -u | diff -u "$work/expected-jni" -
done

test_deps="${ANDROID_JVM_TEST_CLASSPATH:?Set ANDROID_JVM_TEST_CLASSPATH to the JUnit, Hamcrest, and org.json jars}"
test_sources=("$test_dir/"*Test.java)
test_classes=()
for source in "${test_sources[@]}"; do
  name="${source##*/}"
  test_classes+=("org.hermeticfoundation.p2pvpn.${name%.java}")
done
javac --release 8 -classpath "$work/classes.jar:$test_deps:$platform" \
  -d "$work/tests" "${test_sources[@]}"
java -classpath "$work/classes.jar:$work/tests:$test_deps:$platform" \
  org.junit.runner.JUnitCore "${test_classes[@]}"
