#!/usr/bin/env bash
set -uo pipefail
BIN=/root/lab2/targets/ex2a/ret2syscall
W=/root/lab2/work/ret2syscall
mkdir -p "$W"; cd "$W"

echo "=== 链接方式 ==="
file -b "$BIN"

GETS_CALL=$(objdump -d -M intel "$BIN" | sed -n '/<main>:/,/^$/p' | grep -E 'call +[0-9a-f]+ <_IO_gets>' | awk '{print $1}' | tr -d ':')
echo "call _IO_gets @ 0x$GETS_CALL"

printf 'AAAA\n' > /tmp/r2sys_in.txt
echo
echo "=== gdb 实测偏移 ==="
TERM=xterm gdb -q -batch \
  -ex 'set pagination off' \
  -ex "file $BIN" \
  -ex "break *0x$GETS_CALL" \
  -ex 'run < /tmp/r2sys_in.txt' \
  -ex 'printf "eax(buf)=%#x ebp=%#x offset=%d (0x%x)\n", $eax, $ebp, ($ebp+4)-$eax, ($ebp+4)-$eax' \
  2>&1 | grep -vE "curses|Terminal features|Error disabling|libthread_db|Using host"

echo
echo "=== 导出全部 gadget 到文件，再精确匹配 ==="
export TERM=xterm
ROPgadget --binary "$BIN" > "$W/all_gadgets.txt" 2>/dev/null
wc -l < "$W/all_gadgets.txt" | sed 's/^/  gadget 总数: /'

show() { # 描述 + 正则
  local label="$1" re="$2"
  local hit
  hit=$(grep -E "$re" "$W/all_gadgets.txt" | head -1)
  printf '  %-34s %s\n' "$label" "${hit:-(未找到)}"
}
show "pop eax ; ret"                    '^0x[0-9a-f]+ : pop eax ; ret$'
show "pop ebx ; ret"                    '^0x[0-9a-f]+ : pop ebx ; ret$'
show "pop ecx ; ret"                    '^0x[0-9a-f]+ : pop ecx ; ret$'
show "pop edx ; ret"                    '^0x[0-9a-f]+ : pop edx ; ret$'
show "pop edx ; pop ecx ; pop ebx ; ret" '^0x[0-9a-f]+ : pop edx ; pop ecx ; pop ebx ; ret$'
show "int 0x80"                         '^0x[0-9a-f]+ : int 0x80$'
show "int 0x80 (带前导)"                ': int 0x80 ;?$'
