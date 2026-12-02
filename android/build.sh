#!/usr/bin/env bash
# 零 Gradle 构建：直接使用 Android SDK 的 aapt2 / d8 / zipalign / apksigner。
# 产物：android/dist/live-platform.apk（debug 签名，v1 + v2）
set -euo pipefail

AND="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
BT="$SDK/build-tools/${BUILD_TOOLS_VERSION:-34.0.0}"
PLATFORM_JAR="$SDK/platforms/android-34/android.jar"

if [ -x "/opt/homebrew/opt/openjdk@17/bin/javac" ]; then
  JDK="/opt/homebrew/opt/openjdk@17"
elif [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ]; then
  JDK="$JAVA_HOME"
elif [ -x "/opt/homebrew/opt/openjdk/bin/javac" ]; then
  JDK="/opt/homebrew/opt/openjdk"
else
  echo "ERROR: 未找到 JDK 17，请安装 openjdk@17 或设置 JAVA_HOME" >&2
  exit 1
fi
export JAVA_HOME="$JDK"
export PATH="$JDK/bin:$PATH"

for tool in aapt2 d8 zipalign apksigner; do
  if [ ! -x "$BT/$tool" ]; then
    echo "ERROR: 缺少 $BT/$tool" >&2
    exit 1
  fi
done
if [ ! -f "$PLATFORM_JAR" ]; then
  echo "ERROR: 缺少 $PLATFORM_JAR" >&2
  exit 1
fi

BUILD="$AND/.build"
OUT="$AND/dist"
rm -rf "$BUILD"
mkdir -p "$BUILD/res-flat" "$BUILD/gen" "$BUILD/classes" "$BUILD/dex" "$OUT"

# 默认服务器地址：优先 DEFAULT_SERVER_URL，其次自动探测构建机 LAN IP，
# 使真机在同一 WiFi 下安装即可使用；探测失败时保留 strings.xml 的模拟器地址。
DEFAULT_URL="${DEFAULT_SERVER_URL:-}"
if [ -z "$DEFAULT_URL" ]; then
  for iface in en0 en1 en2 en3 en4 en5; do
    ip="$(ipconfig getifaddr "$iface" 2>/dev/null || true)"
    if [ -n "$ip" ] && [[ "$ip" != 127.* ]]; then
      DEFAULT_URL="http://$ip:18080"
      break
    fi
  done
fi
RES_DIR="$AND/res"
if [ -n "$DEFAULT_URL" ]; then
  RES_DIR="$BUILD/res"
  mkdir -p "$RES_DIR"
  cp -R "$AND/res/." "$RES_DIR/"
  python3 - "$RES_DIR/values/strings.xml" "$DEFAULT_URL" <<'PY'
import re, sys
path, url = sys.argv[1], sys.argv[2]
text = open(path, encoding='utf-8').read()
updated, count = re.subn(
    r'(<string name="default_server_url">)[^<]*(</string>)',
    lambda m: m.group(1) + url + m.group(2), text)
if count == 0:
    raise SystemExit('default_server_url not found in strings.xml')
open(path, 'w', encoding='utf-8').write(updated)
PY
  echo "默认服务器地址: $DEFAULT_URL"
fi

echo "[1/8] 编译资源 (aapt2 compile)"
# 显式传入合法资源，跳过 macOS 卷自动生成的 ._* AppleDouble 元数据文件。
RES_FILES=()
while IFS= read -r f; do RES_FILES+=("$f"); done < <(
  find "$RES_DIR" -type f \( -name '*.xml' -o -name '*.png' \) ! -name '._*' | sort
)
"$BT/aapt2" compile -o "$BUILD/res-flat" "${RES_FILES[@]}"

FLATS=()
while IFS= read -r f; do FLATS+=(-R "$f"); done < <(find "$BUILD/res-flat" -name '*.flat' ! -name '._*' | sort)

echo "[2/8] 链接资源与生成 R.java (aapt2 link)"
"$BT/aapt2" link -o "$BUILD/base.apk" \
  --manifest "$AND/AndroidManifest.xml" \
  -I "$PLATFORM_JAR" \
  --auto-add-overlay \
  "${FLATS[@]}" \
  --java "$BUILD/gen" \
  --min-sdk-version 24 --target-sdk-version 34 \
  --version-code 5 --version-name 1.4.0

echo "[3/8] 编译 Java 源码 (javac)"
SRCS=()
while IFS= read -r f; do SRCS+=("$f"); done < <(find "$AND/java" "$BUILD/gen" -name '*.java' ! -name '._*' | sort)
"$JDK/bin/javac" -encoding UTF-8 -source 8 -target 8 -Xlint:-options \
  -classpath "$PLATFORM_JAR" -d "$BUILD/classes" "${SRCS[@]}"

echo "[4/8] 转换为 classes.dex (d8)"
CLASSES=()
while IFS= read -r f; do CLASSES+=("$f"); done < <(find "$BUILD/classes" -name '*.class' ! -name '._*' | sort)
"$BT/d8" --lib "$PLATFORM_JAR" --min-api 24 --output "$BUILD/dex" "${CLASSES[@]}"

echo "[5/8] 组装未签名 APK"
python3 - "$BUILD/base.apk" "$BUILD/dex/classes.dex" "$BUILD/unsigned.apk" <<'PY'
import sys, zipfile
src, dex, dst = sys.argv[1:4]
with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, 'w') as zout:
    for item in zin.infolist():
        zout.writestr(item, zin.read(item.filename))
    zout.write(dex, 'classes.dex')
print("   added classes.dex")
PY

echo "[6/8] 对齐 (zipalign)"
"$BT/zipalign" -f -p 4 "$BUILD/unsigned.apk" "$BUILD/aligned.apk"

echo "[7/8] 生成/复用 debug 签名密钥"
KS="$AND/debug.keystore"
if [ ! -f "$KS" ]; then
  "$JDK/bin/keytool" -genkeypair -keystore "$KS" -storetype PKCS12 \
    -storepass android -keypass android -alias androiddebugkey \
    -dname "CN=LivePlatform Debug,O=LivePlatform,C=CN" \
    -validity 10950 -keyalg RSA -keysize 2048 >/dev/null 2>&1
fi

echo "[8/8] 签名与校验 (apksigner)"
"$BT/apksigner" sign \
  --ks "$KS" --ks-key-alias androiddebugkey \
  --ks-pass pass:android --key-pass pass:android \
  --v1-signing-enabled true --v2-signing-enabled true \
  --out "$OUT/live-platform.apk" "$BUILD/aligned.apk"

"$BT/apksigner" verify --verbose "$OUT/live-platform.apk" > "$BUILD/verify.log"
head -8 "$BUILD/verify.log"
echo
echo "构建完成"
ls -lh "$OUT/live-platform.apk"
shasum -a 256 "$OUT/live-platform.apk"
