#!/usr/bin/env bash
set -uo pipefail

SRCDIR="${1:-.}"
OUTDIR="${2:-$PWD/checks}"
mkdir -p "$OUTDIR"

have() { command -v "$1" >/dev/null 2>&1; }

derive() {
  local f="$1" name; name=$(basename "$f")
  local log="$OUTDIR/$name.probe.txt"

  {
    echo "file      : $f"
    echo "size      : $(stat -c%s "$f") bytes"
    echo "sha256    : $(sha256sum "$f" | cut -d' ' -f1)"
    echo "file(1)   : $(file -b "$f")"
    echo
    echo "=== readelf -h ==="
    readelf -h "$f" 2>&1
    echo
    echo "=== readelf -lW (segment permissions) ==="
    readelf -lW "$f" 2>&1
    echo
    echo "=== readelf -dW (dynamic tags) ==="
    readelf -dW "$f" 2>&1
    echo
    echo "=== readelf -sW | __stack_chk_fail ==="
    readelf -sW "$f" 2>&1 | grep -i "stack_chk" || echo "(no stack_chk symbol)"
    echo
    echo "=== checksec (if available) ==="
    if have checksec; then checksec --file="$f" 2>&1; else echo "(checksec not installed)"; fi
  } > "$log" 2>&1

  local etype machine
  etype=$(readelf -h "$f" 2>/dev/null | sed -n 's/^ *Type: *\([A-Za-z_]*\).*/\1/p' | head -1)
  machine=$(readelf -h "$f" 2>/dev/null | sed -n 's/^ *Machine: *//p' | head -1 | sed 's/ *$//')

  local stack_flags
  stack_flags=$(readelf -lW "$f" 2>/dev/null | awk '/GNU_STACK/{print $7; exit}')
  local nx="?"
  if [ -n "$stack_flags" ]; then
    case "$stack_flags" in
      *E*) nx="Disabled (stack executable: $stack_flags)" ;;
      *)   nx="Enabled (GNU_STACK: $stack_flags)" ;;
    esac
  else
    nx="Enabled (no GNU_STACK -> default non-exec)"
  fi

  local rwx_seg
  rwx_seg=$(readelf -lW "$f" 2>/dev/null | awk '/RWE/ {print $1; exit}')
  local rwx="无"
  [ -n "$rwx_seg" ] && rwx="${rwx_seg} RWE"

  local pie="?"
  if [ "$etype" = "EXEC" ]; then
    pie="No PIE (ET_EXEC)"
  elif [ "$etype" = "DYN" ]; then
    local flag1 interp
    flag1=$(readelf -dW "$f" 2>/dev/null | sed -n '/FLAGS_1/{/PIE/p}' | head -1)
    interp=$(readelf -lW "$f" 2>/dev/null | grep -c 'Requesting program interpreter')
    if [ -n "$flag1" ] || [ "$interp" -gt 0 ]; then
      pie="PIE (ET_DYN)"
    else
      pie="No PIE (ET_DYN shared object)"
    fi
  fi

  local relro="No RELRO"
  if readelf -lW "$f" 2>/dev/null | grep -q "GNU_RELRO"; then
    if readelf -dW "$f" 2>/dev/null | grep -qE "BIND_NOW|FLAGS.*NOW"; then relro="Full RELRO"
    else relro="Partial RELRO"; fi
  fi

  local canary="No canary found"
  if readelf -sW "$f" 2>/dev/null | grep -q "__stack_chk_fail"; then canary="Canary found (__stack_chk_fail)"; fi

  printf '| %s | %s | %s | %s | %s | %s | %s |\n' \
    "$name" "$machine" "$relro" "$canary" "$nx" "$pie" "$rwx"
}

print_header() {
  echo "| 文件 | Machine | RELRO | Canary | NX | PIE | RWX/RWE 段 |"
  echo "|---|---|---|---|---|---|---|"
}

echo "## 靶场静态保护一览"
echo
echo "目录: \`$SRCDIR\`　生成时间: $(date -Iseconds)　主机: $(hostname)　内核: $(uname -r)"
echo
echo "| 文件 | Machine | RELRO | Canary | NX | PIE | RWX/RWE 段 |"
echo "|---|---|---|---|---|---|---|"

shopt -s nullglob
count=0
for f in "$SRCDIR"/*; do
  [ -f "$f" ] || continue
  if ! head -c4 "$f" | grep -q $'\x7fELF'; then continue; fi
  derive "$f"
  count=$((count+1))
done
echo
echo "共检查 $count 个 ELF 文件；每个文件的原始输出见 \`$OUTDIR/<文件名>.probe.txt\`。"
if [ "$count" -eq 0 ]; then
  echo
  echo "**警告**：该目录下没有找到任何 ELF 文件。"
  exit 2
fi
