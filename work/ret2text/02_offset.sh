#!/usr/bin/env bash
set -uo pipefail
BIN=/root/lab2/targets/ex2a/ret2text
W=/root/lab2/work/ret2text
cd "$W"

printf 'AAAA\n' > /tmp/r2t_in.txt

TERM=xterm gdb -q -batch \
  -ex 'set pagination off' \
  -ex "file $BIN" \
  -ex 'break *0x80486ae' \
  -ex 'run < /tmp/r2t_in.txt' \
  -ex 'printf "eax(buf)  = %#x\n", $eax' \
  -ex 'printf "ebp       = %#x\n", $ebp' \
  -ex 'printf "retaddr   = %#x\n", $ebp+4' \
  -ex 'printf "offset    = %d (0x%x)\n", ($ebp+4)-$eax, ($ebp+4)-$eax' \
  -ex 'x/8wx $eax' \
  2>&1 | grep -vE "curses|Terminal features|Error disabling|libthread_db|Using host"

echo
echo "注：gdb 在本容器内无法关闭 ASLR（Operation not permitted），"
echo "    但 offset 是相对量，与 ASLR 无关，因此该结果稳定可复现。"
