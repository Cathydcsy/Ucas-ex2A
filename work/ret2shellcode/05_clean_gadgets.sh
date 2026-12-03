#!/usr/bin/env bash
set -uo pipefail
export TERM=xterm
L=/lib/i386-linux-gnu/libc.so.6
B=/root/lab2/targets/ex2a/ret2shellcode

echo "=== libc：纯 pop/ret 序列 ==="
ROPgadget --binary "$L" --only "pop|ret" 2>/dev/null \
  | grep -E ": (pop (ebx|ecx|edx) ; ret|pop (ebx|ecx|edx) ; pop (ebx|ecx|edx) ; ret)$" \
  | head -15

echo
echo "=== 单独确认三个寄存器 ==="
for r in ebx ecx edx; do
  printf '  pop %s ; ret  -> ' "$r"
  ROPgadget --binary "$L" --only "pop|ret" 2>/dev/null | grep -E ": pop $r ; ret$" | head -1 || true
  echo
done

echo "=== 目标二进制的 PLT/GOT ==="
/usr/bin/python3 - "$B" <<'PY'
import sys
from pwn import ELF, context
context.log_level = 'error'
e = ELF(sys.argv[1], checksec=False)
for k in ("puts", "printf", "gets", "strncpy"):
    if k in e.plt:  print(f"  {k}@plt = {hex(e.plt[k])}")
    if k in e.got:  print(f"  {k}@got = {hex(e.got[k])}")
print(f"  main    = {hex(e.symbols['main'])}")
print(f"  buf2    = {hex(e.symbols['buf2'])}")
PY
