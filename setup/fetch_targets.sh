#!/usr/bin/env bash
set -uo pipefail

BASE=/root/lab2/targets
REPO=$BASE/ctf-challenges
URL=https://github.com/ctf-wiki/ctf-challenges.git
SUBDIR=pwn/linux/user-mode/stackoverflow

mkdir -p "$BASE"

echo "=== 1. 连通性 ==="
for u in https://github.com https://codeload.github.com; do
  printf '  %-32s -> ' "$u"
  timeout 15 curl -s -o /dev/null -w '%{http_code}\n' "$u" || echo "FAIL"
done

echo
echo "=== 2. 稀疏克隆 ==="
if [ -d "$REPO/.git" ]; then
  echo "  已存在，跳过克隆"
else
  timeout 600 git clone --depth 1 --filter=blob:none --sparse "$URL" "$REPO" 2>&1 | tail -5
  echo "  clone rc=$?"
fi

cd "$REPO" || exit 1
git sparse-checkout set "$SUBDIR" 2>&1 | tail -3
echo "  checkout rc=$?"

echo
echo "=== 3. 6 个目标目录的文件清单 ==="
for d in ret2text ret2shellcode ret2syscall ret2libc ret2__libc_csu_init srop; do
  p="$SUBDIR/$d"
  if [ -d "$p" ]; then
    echo "--- $d"
    find "$p" -maxdepth 3 -type f -printf '      %10s  %p\n' 2>/dev/null | head -20
  else
    echo "--- $d  (目录不存在)"
  fi
done

echo
echo "=== 4. 仓库体积 ==="
du -sh "$REPO" 2>/dev/null
