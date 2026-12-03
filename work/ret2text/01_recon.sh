#!/usr/bin/env bash
set -uo pipefail
BIN=/root/lab2/targets/ex2a/ret2text
W=/root/lab2/work/ret2text
mkdir -p "$W"
cd "$BIN" 2>/dev/null || true
cd "$(dirname "$BIN")"

echo "=== file ==="
file -b "$BIN"

echo
echo "=== 符号表里的关键函数 ==="
readelf -sW "$BIN" | grep -E "FUNC.*(main|secure|system|gets)" | sed 's/^ */  /'

echo
echo "=== PLT 里的 system / gets ==="
objdump -d -j .plt -M intel "$BIN" | grep -E "^[0-9a-f]+ <(system|gets)@plt>:" 

echo
echo "=== /bin/sh 字符串位置 ==="
strings -t x "$BIN" | grep -E "/bin/sh"

echo
echo "=== secure() 反汇编（找 call system 的确切地址）==="
objdump -d -M intel "$BIN" | sed -n '/<secure>:/,/^$/p' | sed 's/^/  /'

echo
echo "=== main() 反汇编（找 gets 与 buf 位置）==="
objdump -d -M intel "$BIN" | sed -n '/<main>:/,/^$/p' | sed 's/^/  /'
