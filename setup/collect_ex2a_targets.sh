#!/usr/bin/env bash
set -uo pipefail
SRC=/root/lab2/targets/ctf-challenges/pwn/linux/user-mode/stackoverflow
DST=/root/lab2/targets/ex2a
OUT=/root/lab2/checks/targets
rm -rf "$DST"; mkdir -p "$DST" "$OUT"

cp -v "$SRC/ret2text/bamboofox-ret2text/ret2text"                    "$DST/ret2text"       2>&1 | sed 's/^/  /'
cp -v "$SRC/ret2shellcode/ret2shellcode-example/ret2shellcode"       "$DST/ret2shellcode"  2>&1 | sed 's/^/  /'
cp -v "$SRC/ret2syscall/bamboofox-ret2syscall/rop"                   "$DST/ret2syscall"    2>&1 | sed 's/^/  /'
cp -v "$SRC/ret2libc/ret2libc1/ret2libc1"                            "$DST/ret2libc1"      2>&1 | sed 's/^/  /'
cp -v "$SRC/ret2libc/ret2libc2/ret2libc2"                            "$DST/ret2libc2"      2>&1 | sed 's/^/  /'
cp -v "$SRC/ret2libc/ret2libc3/ret2libc3"                            "$DST/ret2libc3"      2>&1 | sed 's/^/  /'

chmod +x "$DST"/* 2>/dev/null && echo "  chmod +x 已应用到 $DST/*"

echo
echo "=== 源码（用于核对课件截图）==="
for f in ret2text/bamboofox-ret2text/ret2text.c \
         ret2shellcode/ret2shellcode-example/ret2shellcode.c \
         ret2syscall/bamboofox-ret2syscall/rop.c \
         ret2libc/ret2libc1/ret2libc1.c \
         ret2libc/ret2libc2/ret2libc.c \
         ret2libc/ret2libc3/ret2libcGOT.c; do
  echo "--- $f"
  sed 's/^/    /' "$SRC/$f"
done

echo
echo "=== 保护检查 ==="
bash /root/lab2/tools/check_binaries.sh "$DST" "$OUT" | tee /root/lab2/checks/targets_report.md
