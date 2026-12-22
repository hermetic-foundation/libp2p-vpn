#!/usr/bin/env bash
set -euo pipefail

if (( $# < 3 )); then
  echo "usage: bash build-aar.sh OUTPUT.aar NATIVE_LIB_DIR ABI [ABI ...]" >&2
  exit 2
fi

sdk_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
output="$1"
native_lib_dir="$(realpath -- "$2")"
shift 2

platform="${ANDROID_HOME:?Set ANDROID_HOME to an installed Android SDK}/platforms/android-${ANDROID_COMPILE_SDK:-37.0}/android.jar"
if [[ ! -f "$platform" ]]; then
  echo "missing Android compile platform: $platform" >&2
  exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
stage="$work/aar"
mkdir -p "$work/classes" "$stage"

entries=(-C "$sdk_dir" AndroidManifest.xml -C "$sdk_dir" proguard.txt)
for abi in "$@"; do
  case "$abi" in
    arm64-v8a|x86_64) ;;
    *) echo "unsupported Android ABI: $abi" >&2; exit 2 ;;
  esac
  entry="jni/$abi/libp2p_vpn_android.so"
  library="$native_lib_dir/$abi/libp2p_vpn_android.so"
  if [[ ! -f "$library" || ! -s "$library" ]]; then
    echo "missing Android JNI library: $library" >&2
    exit 1
  fi
  mkdir -p "$stage/jni/$abi"
  ln -s -- "$library" "$stage/$entry"
  entries+=(-C "$stage" "$entry")
done

export LC_ALL=C
mapfile -d '' sources < <(find "$sdk_dir/java" -name '*.java' -type f -print0 | sort -z)
javac --release 8 -Xlint:all -Werror -classpath "$platform" -d "$work/classes" "${sources[@]}"
mapfile -d '' classes < <(cd "$work/classes" && find . -name '*.class' -type f -printf '%P\0' | sort -z)
class_entries=()
for class in "${classes[@]}"; do
  class_entries+=(-C "$work/classes" "$class")
done
export TZ=UTC
jar_flags=(--create --no-manifest --date=2000-01-01T00:00:00Z)
jar "${jar_flags[@]}" --file "$stage/classes.jar" "${class_entries[@]}"
: > "$stage/R.txt"

jar "${jar_flags[@]}" --file "$work/sdk.aar" \
  "${entries[@]}" -C "$stage" R.txt -C "$stage" classes.jar
mkdir -p -- "$(dirname -- "$output")"
mv -fT -- "$work/sdk.aar" "$output"
