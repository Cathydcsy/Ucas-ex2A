#!/usr/bin/env bash
set -uo pipefail
DIR=/root/lab2/checks/selftest
OUT=/root/lab2/checks/selftest_report.md
rm -rf "$DIR"; mkdir -p "$DIR"

cat > "$DIR/hello.c" <<'EOF'
int main(int argc, char **argv){
    char buf[32];
    if (argc > 1) strncpy(buf, argv[1], sizeof(buf)-1); else buf[0] = 0;
    puts(buf);
    return 0;
}
EOF

cd "$DIR"
gcc -o default_pie hello.c
gcc -fno-stack-protector -no-pie -z relro -z lazy -z noexecstack -o lab_style hello.c
gcc -fno-stack-protector -no-pie -z execstack -o execstack hello.c
gcc -fstack-protector-all -pie -fPIE -Wl,-z,relro,-z,now -o hard hello.c

bash /root/lab2/tools/check_binaries.sh "$DIR" "$DIR/results" | tee "$OUT"

echo
echo "## 断言"
FAIL=0
expect() { # file col expected
  local file="$1" col="$2" want="$3"
  local row
  row=$(grep -E "^\| $file \|" "$OUT" || true)
  if [ -z "$row" ]; then echo "  FAIL  $file 未出现在结果表中"; FAIL=1; return; fi
  if printf '%s' "$row" | grep -qF "$want"; then
    printf '  \033[1;32mPASS\033[0m  %-12s %-8s 含 "%s"\n' "$file" "$col" "$want"
  else
    printf '  \033[1;31mFAIL\033[0m  %-12s %-8s 期望含 "%s"，实际: %s\n' "$file" "$col" "$want" "$row"
    FAIL=1
  fi
}

expect default_pie PIE      "PIE (ET_DYN)"
expect default_pie RELRO    "Full RELRO"
expect default_pie NX       "Enabled"
expect lab_style   PIE      "No PIE (ET_EXEC)"
expect lab_style   RELRO    "Partial RELRO"
expect lab_style   Canary   "No canary found"
expect lab_style   NX       "Enabled"
expect execstack   NX       "Disabled"
expect execstack   RWX      "GNU_STACK RWE"
expect lab_style   RWX      "无"
expect hard        PIE      "PIE (ET_DYN)"
expect hard        Canary   "Canary found"
expect hard        RELRO    "Full RELRO"

echo
if [ "$FAIL" -eq 0 ]; then echo "自检全部通过"; else echo "自检存在失败项"; fi
exit "$FAIL"
