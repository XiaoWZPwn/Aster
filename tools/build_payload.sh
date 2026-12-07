#!/bin/bash
# build_payload.sh - 构建 iOS12/arm64 freestanding payload 并投递到设备 rootfs
# 用法: ./build_payload.sh <源文件(.s|.c)> [输出名]
# 本机无 iOS SDK，靠最小 libSystem.tbd 桩文件通过链接；签名用 macOS codesign 生成 ad-hoc。
set -e

SRC="$1"
NAME="${2:-$(basename "$SRC" | sed 's/\.[^.]*$//')}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/../payloads/$NAME"
DEV="$HERE/idev"

[ -n "$SRC" ] || { echo "usage: $0 <src.s|src.c> [name]"; exit 1; }

clang -target arm64-apple-ios12.0 \
      -isysroot "$HERE/sdk" \
      -nostdlib \
      -L"$HERE/sdk/usr/lib" -lSystem \
      -Wl,-e,_start \
      -o "$OUT" "$SRC"

codesign -f -s - "$OUT" >/dev/null 2>&1 || true
echo "[built] $OUT"
codesign -dvvv "$OUT" 2>&1 | grep -E "Format|flags" || true

# 投递：必须在 rootfs 卷（/usr/bin 等），数据卷 exec 会被 SIGKILL
"$DEV" "cat > /usr/bin/$NAME" < "$OUT"
"$DEV" "chmod 755 /usr/bin/$NAME; echo deployed-ok /usr/bin/$NAME"

echo "run:"
"$DEV" "/usr/bin/$NAME; echo rc=\$?"
