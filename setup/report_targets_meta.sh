#!/usr/bin/env bash
set -uo pipefail
DST=/root/lab2/targets/ex2a
SRC=/root/lab2/targets/ctf-challenges/pwn/linux/user-mode/stackoverflow

echo "=== sha256 ==="
cd "$DST" && sha256sum ./* | sed 's|\./||'

echo
echo "=== 自带 libc ==="
for f in "$SRC/ret2libc/ret2libc3/libc.so" "$SRC/ret2__libc_csu_init/hitcon-level5/libc.so"; do
  [ -f "$f" ] || continue
  echo "--- $f"
  file -b "$f"
  sha256sum "$f"
  /usr/bin/python3 - "$f" <<'PY'
import sys
from pwn import ELF, context
context.log_level = 'error'
e = ELF(sys.argv[1], checksec=False)
print(f"    symbol system        = {hex(e.symbols.get('system', 0))}")
print(f"    string '/bin/sh'     = {hex(next(e.search(b'/bin/sh')))}")
ms = e.symbols.get('__libc_start_main', 0)
print(f"    __libc_start_main    = {hex(ms)}")
PY
done
