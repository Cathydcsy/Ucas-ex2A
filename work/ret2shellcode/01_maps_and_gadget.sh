#!/usr/bin/env bash
set -uo pipefail
BIN=/root/lab2/targets/ex2a/ret2shellcode

echo "=== 运行中的进程映射 ==="
mkfifo /tmp/r2s_fifo 2>/dev/null || true
(sleep 3 < /tmp/r2s_fifo) & 
"$BIN" < /tmp/r2s_fifo > /dev/null 2>&1 &
PID=$!
sleep 0.7
echo "pid=$PID"
cat /proc/$PID/maps 2>/dev/null | grep -E "r.xp|rw.p|stack|heap" || echo "(进程已退出)"
kill -9 $PID 2>/dev/null
rm -f /tmp/r2s_fifo

echo
echo "=== 0x8048420-0x8048470 反汇编（push esp 的上下文）==="
objdump -d -M intel "$BIN" --start-address=0x8048420 --stop-address=0x8048470 | sed 's/^/  /'
