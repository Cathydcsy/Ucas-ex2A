#!/usr/bin/env bash
set -uo pipefail
export TERM=xterm

for name in ret2libc1 ret2libc2 ret2libc3; do
  BIN=/root/lab2/targets/ex2a/$name
  echo "================ $name ================"
  file -b "$BIN"

  GETS=$(objdump -d -M intel "$BIN" | sed -n '/<main>:/,/^$/p' | grep -E 'call +[0-9a-f]+ <gets@plt>' | awk '{print $1}' | tr -d ':' | head -1)
  printf 'AAAA\n' > /tmp/rl_in.txt
  echo "--- gdb 偏移（call gets @ 0x%s）" "$GETS"
  gdb -q -batch \
    -ex 'set pagination off' \
    -ex "file $BIN" \
    -ex "break *0x$GETS" \
    -ex 'run < /tmp/rl_in.txt' \
    -ex 'printf "    eax(buf)=%#x ebp=%#x offset=%d\n", $eax, $ebp, ($ebp+4)-$eax' \
    2>&1 | grep -E "offset=|eax\(" 

  /usr/bin/python3 - "$BIN" <<'PY'
import sys
from pwn import ELF, context
context.log_level = 'error'
e = ELF(sys.argv[1], checksec=False)
print(f"    puts@plt  = {hex(e.plt['puts'])}")
print(f"    puts@got  = {hex(e.got['puts'])}")
print(f"    gets@plt  = {hex(e.plt['gets'])}")
print(f"    system@plt= {hex(e.plt['system'])}")
print(f"    main      = {hex(e.symbols['main'])}")
for s in ('buf2', 'shell'):
    if s in e.symbols:
        print(f"    {s:<9} = {hex(e.symbols[s])}")
for pat in (b'/bin/sh\x00',):
    hits = list(e.search(pat))
    print(f"    {pat!r} -> {[hex(h) for h in hits]}")
PY
  echo
done
