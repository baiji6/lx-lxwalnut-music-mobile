#!/usr/bin/env bash
# LX-X (JOOX 定制版) 源码 / APK 打包脚本
# 用法：bash 打包脚本.sh
set -euo pipefail

SRC="${SRC:-/workspace/lx-x}"
OUT="${OUT:-/workspace/dist}"
ZIP_OUT="${ZIP_OUT:-/workspace/lx-x-complete-source.zip}"

echo "==> [1/3] 打源码 zip（排除 node_modules / .git / 构建产物）"
cd /workspace
# 只保留源码与辅助文档，避免 4.5GB 的 node_modules 进入包体
zip -r -q "$ZIP_OUT" \
  lx-x/src \
  lx-x/android/app/src \
  lx-x/android/build.gradle \
  lx-x/android/settings.gradle \
  lx-x/android/gradle.properties \
  lx-x/android/gradlew \
  lx-x/android/gradle \
  lx-x/index.js \
  lx-x/shim.js \
  lx-x/package.json \
  lx-x/package-lock.json \
  lx-x/metro.config.js \
  lx-x/babel.config.js \
  lx-x/react-native.config.js \
  lx-x/tsconfig.json \
  lx-x/scripts \
  "交付说明-任务清单.md" \
  "仓库链接与PR.md" \
  "打包脚本.sh" \
  -x '*/node_modules/*' '*/.git/*' '*/build/*' '*.apk' 2>/dev/null || true
echo "    源码包已生成: $ZIP_OUT ($(du -h "$ZIP_OUT" | cut -f1))"

echo "==> [2/3] 生成 bundle"
cd "$SRC"
npm run bundle-android

echo "==> [3/3] 构建 release APK（低内存参数，避免 8GB cgroup OOM）"
cd "$SRC/android"
chmod +x ./gradlew
export GRADLE_OPTS="-Xmx3072m -XX:MaxMetaspaceSize=768m"
./gradlew assembleRelease --max-workers=3 --no-daemon

mkdir -p "$OUT"
for apk in app/build/outputs/apk/release/*.apk; do
  cp "$apk" "$OUT/"
done
echo "==> 完成。APK 输出目录: $OUT"
ls -lh "$OUT"/*.apk
