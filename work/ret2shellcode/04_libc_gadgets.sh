#!/usr/bin/env bash
set -uo pipefail
export TERM=xterm
L=/lib/i386-linux-gnu/libc.so.6

echo "=== libc ==="
file -b "$L"
sha256sum "$L"

echo
echo "=== 关键符号偏移 ==="
/usr/bin/python3 - "$L" <<'PY'
import sys
from pwn import ELF, context
context.log_level = 'error'
e = ELF(sys.argv[1], checksec=False)
for s in ("mprotect", "puts", "environ", "system"):
    v = e.symbols.get(s)
    print(f"  {s:<10} = {hex(v) if v else 'N/A'}")
print(f"  build id  = {e.buildid.hex() if e.buildid else 'N/A'}")
PY

echo
echo "=== gadget 可用性 ==="
for g in "pop ebx ; ret" "pop ecx ; ret" "pop edx ; ret" "pop ebx ; pop ecx ; ret" "int 0x80"; do
  hit=$(ROPgadget --binary "$L" 2>/dev/null | grep -F "$g" | head -1)
  printf '  %-28s %s\n' "$g" "${hit:-(未找到)}"
done
