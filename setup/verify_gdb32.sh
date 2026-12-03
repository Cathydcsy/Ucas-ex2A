#!/usr/bin/env bash
set -uo pipefail
DIR=/root/lab2/checks/gdb32
rm -rf "$DIR"; mkdir -p "$DIR"
cd "$DIR"

cat > t.c <<'EOF'
void target(void){ puts("in target"); }
int main(void){ char s[100]; gets(s); target(); return 0; }
EOF

gcc -m32 -fno-stack-protector -no-pie -w -o t32 t.c || exit 1
file t32

echo "=== gdb batch ==="
TERM=xterm gdb -q -batch \
  -ex 'set architecture i386' \
  -ex 'file t32' \
  -ex 'break main' \
  -ex 'run' \
  -ex 'info registers esp ebp eip' \
  -ex 'x/8xb $esp' \
  -ex 'disassemble main' \
  2>&1 | head -40
