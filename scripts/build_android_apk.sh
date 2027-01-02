#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <output-apk-path>" >&2
  exit 2
fi

OUT_APK="$1"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="${REPO_ROOT}/android/app"
JNI_MANIFEST="${REPO_ROOT}/android/jni/Cargo.toml"
JNI_SO="${REPO_ROOT}/android/jni/target/aarch64-linux-android/release/libzeroweft_jni.so"
MIN_SDK=26

# Resolve Android SDK.
SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}"
if [[ ! -d "${SDK_DIR}" ]]; then
  echo "error: Android SDK not found (set ANDROID_HOME or ANDROID_SDK_ROOT)" >&2
  exit 1
fi

# Resolve Android NDK (env var or highest installed under $SDK_DIR/ndk/*).
NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [[ -z "${NDK_DIR}" || ! -d "${NDK_DIR}" ]]; then
  NDK_DIR="$(ls -1d "${SDK_DIR}"/ndk/* 2>/dev/null | sort -V | tail -n1 || true)"
fi
if [[ -z "${NDK_DIR}" || ! -d "${NDK_DIR}" ]]; then
  echo "error: Android NDK not found under ${SDK_DIR}/ndk (set ANDROID_NDK_HOME)" >&2
  exit 1
fi

# Resolve latest build-tools.
BUILD_TOOLS="$(ls -1d "${SDK_DIR}"/build-tools/* 2>/dev/null | sort -V | tail -n1 || true)"
if [[ -z "${BUILD_TOOLS}" || ! -d "${BUILD_TOOLS}" ]]; then
  echo "error: Android build-tools not found under ${SDK_DIR}/build-tools" >&2
  exit 1
fi

# Resolve android.jar (prefer highest installed platform >= 34 for specialUse FGS / API 34 manifest attrs).
PLATFORM_DIR="$(ls -1d "${SDK_DIR}"/platforms/android-* 2>/dev/null | sort -V | tail -n1 || true)"
ANDROID_JAR="${PLATFORM_DIR}/android.jar"
if [[ -z "${PLATFORM_DIR}" || ! -f "${ANDROID_JAR}" ]]; then
  echo "error: android.jar not found under ${SDK_DIR}/platforms" >&2
  exit 1
fi

# Resolve NDK LLVM prebuilt toolchain and clang linker.
PREBUILT_DIR="$(ls -1d "${NDK_DIR}"/toolchains/llvm/prebuilt/* 2>/dev/null | head -n1 || true)"
CLANG="${PREBUILT_DIR}/bin/aarch64-linux-android${MIN_SDK}-clang"
LLVM_AR="${PREBUILT_DIR}/bin/llvm-ar"
if [[ ! -x "${CLANG}" ]]; then
  echo "error: NDK clang linker not found at ${CLANG}" >&2
  exit 1
fi

echo "Android SDK:        ${SDK_DIR}"
echo "Android NDK:        ${NDK_DIR}"
echo "Build-Tools:        ${BUILD_TOOLS}"
echo "Platform JAR:       ${ANDROID_JAR}"
echo "NDK clang linker:   ${CLANG}"

# Build the Rust JNI cdylib for arm64-v8a (aarch64-linux-android).
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${CLANG}"
export CC_aarch64_linux_android="${CLANG}"
export AR_aarch64_linux_android="${LLVM_AR}"
cargo build --manifest-path "${JNI_MANIFEST}" --release --target aarch64-linux-android

if [[ ! -f "${JNI_SO}" ]]; then
  echo "error: expected JNI library not found at ${JNI_SO}" >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir -p "${WORK}/gen" "${WORK}/classes" "${WORK}/dex" "${WORK}/pkg/lib/arm64-v8a"

AAPT2="${BUILD_TOOLS}/aapt2"
D8="${BUILD_TOOLS}/d8"
ZIPALIGN="${BUILD_TOOLS}/zipalign"
APKSIGNER="${BUILD_TOOLS}/apksigner"

# Compile resources and link manifest.
if [[ -d "${APP_DIR}/res" ]]; then
  "${AAPT2}" compile --dir "${APP_DIR}/res" -o "${WORK}/res.zip"
  "${AAPT2}" link \
    -I "${ANDROID_JAR}" \
    --manifest "${APP_DIR}/AndroidManifest.xml" \
    --java "${WORK}/gen" \
    -o "${WORK}/unsigned.apk" \
    "${WORK}/res.zip"
else
  "${AAPT2}" link \
    -I "${ANDROID_JAR}" \
    --manifest "${APP_DIR}/AndroidManifest.xml" \
    --java "${WORK}/gen" \
    -o "${WORK}/unsigned.apk"
fi

# Compile Java sources and convert to DEX.
mapfile -t JAVA_SRCS < <(find "${APP_DIR}/src" "${WORK}/gen" -name '*.java' | sort)
if [[ ${#JAVA_SRCS[@]} -eq 0 ]]; then
  echo "error: no Java sources found under ${APP_DIR}/src" >&2
  exit 1
fi
javac --release 11 -classpath "${ANDROID_JAR}" -d "${WORK}/classes" "${JAVA_SRCS[@]}"

mapfile -t CLASS_FILES < <(find "${WORK}/classes" -name '*.class' | sort)
"${D8}" --lib "${ANDROID_JAR}" --min-api "${MIN_SDK}" --output "${WORK}/dex" "${CLASS_FILES[@]}"

# Package classes.dex and lib/arm64-v8a/libzeroweft_jni.so into the APK.
zip -u -j "${WORK}/unsigned.apk" "${WORK}/dex/classes.dex"
cp "${JNI_SO}" "${WORK}/pkg/lib/arm64-v8a/libzeroweft_jni.so"
(
  cd "${WORK}/pkg"
  zip -u "${WORK}/unsigned.apk" lib/arm64-v8a/libzeroweft_jni.so
)

# Zipalign for Android runtime loading.
"${ZIPALIGN}" -f -p 4 "${WORK}/unsigned.apk" "${WORK}/aligned.apk"

mkdir -p "$(dirname "${OUT_APK}")"

# Sign with release keystore if provided via secrets, otherwise ephemeral debug keystore.
if [[ -n "${ANDROID_KEYSTORE_BASE64:-}" ]]; then
  KEYSTORE="${WORK}/release.keystore"
  printf '%s' "${ANDROID_KEYSTORE_BASE64}" | base64 --decode > "${KEYSTORE}"
  chmod 600 "${KEYSTORE}"
  "${APKSIGNER}" sign \
    --ks "${KEYSTORE}" \
    --ks-pass env:ANDROID_KEYSTORE_PASSWORD \
    --ks-key-alias "${ANDROID_KEY_ALIAS}" \
    --key-pass env:ANDROID_KEY_PASSWORD \
    --out "${OUT_APK}" \
    "${WORK}/aligned.apk"
else
  echo "warning: ANDROID_KEYSTORE_BASE64 not set; signing with ephemeral debug keystore"
  KEYSTORE="${WORK}/debug.keystore"
  keytool -genkeypair -noprompt \
    -keystore "${KEYSTORE}" \
    -storepass android \
    -alias androiddebugkey \
    -keypass android \
    -keyalg RSA \
    -keysize 2048 \
    -validity 10000 \
    -dname "CN=zeroweft,O=zeroweft,C=US"
  "${APKSIGNER}" sign \
    --ks "${KEYSTORE}" \
    --ks-pass pass:android \
    --ks-key-alias androiddebugkey \
    --key-pass pass:android \
    --out "${OUT_APK}" \
    "${WORK}/aligned.apk"
fi

"${APKSIGNER}" verify --verbose "${OUT_APK}"
ls -lh "${OUT_APK}"
