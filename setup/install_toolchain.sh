#!/usr/bin/env bash
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive

log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
ok()  { printf '    \033[1;32mOK\033[0m   %s\n' "$*"; }
bad() { printf '    \033[1;31mFAIL\033[0m %s\n' "$*"; }
have(){ command -v "$1" >/dev/null 2>&1; }

FAILED=0

log "1/6 启用 i386 架构"
if dpkg --print-foreign-architectures | grep -qx i386; then
  ok "i386 already enabled"
else
  dpkg --add-architecture i386 && ok "i386 enabled" || { bad "dpkg --add-architecture i386"; FAILED=1; }
fi

log "2/6 更新 apt 索引"
if apt-get update -y >/tmp/apt-update.log 2>&1; then
  ok "apt-get update ($(grep -c '^Get' /tmp/apt-update.log) fetches)"
else
  bad "apt-get update -> /tmp/apt-update.log"; tail -5 /tmp/apt-update.log; FAILED=1
fi

log "3/6 安装编译/调试/32 位运行库"
PKGS=(
  build-essential gcc-multilib g++-multilib
  libc6:i386 libc6-dev-i386 libstdc++6:i386
  gdb file unzip zip xxd
  python3 python3-pip python3-dev python3-venv
  netcat-openbsd
)
if apt-get install -y --no-install-recommends "${PKGS[@]}" >/tmp/apt-install.log 2>&1; then
  ok "apt install ${#PKGS[@]} packages"
else
  bad "apt install failed -> /tmp/apt-install.log"; tail -20 /tmp/apt-install.log; FAILED=1
fi

if apt-get install -y --no-install-recommends checksec >/tmp/apt-checksec.log 2>&1; then
  ok "apt install checksec"
else
  bad "apt package 'checksec' unavailable; will fall back to 'pwn checksec'"
fi

log "4/6 32 位编译与运行自检"
TMP=$(mktemp -d)
cat > "$TMP/probe.c" <<'EOF'
int main(void){ printf("sizeof(void*)=%zu\n", sizeof(void*)); return 0; }
EOF
if gcc -m32 -o "$TMP/probe32" "$TMP/probe.c" 2>"$TMP/err.txt"; then
  ok "gcc -m32 compile"
  file "$TMP/probe32" | sed 's/^/         /'
  if OUT=$("$TMP/probe32"); then ok "run: $OUT"; else bad "32-bit binary did not run"; FAILED=1; fi
else
  bad "gcc -m32 failed:"; sed 's/^/         /' "$TMP/err.txt"; FAILED=1
fi
rm -rf "$TMP"

log "5/6 安装 pwntools 与辅助工具"
PY=$(command -v python3 || true)
if [ -z "$PY" ]; then bad "python3 missing, skip pip"; FAILED=1; else
  "$PY" --version | sed 's/^/         /'
  "$PY" -m pip install --no-input --no-cache-dir --upgrade pip >/tmp/pip-up.log 2>&1 \
    && ok "pip upgraded" || bad "pip upgrade failed"
  if "$PY" -m pip install --no-input --no-cache-dir pwntools ropgadget >/tmp/pip-pwn.log 2>&1; then
    ok "pip install pwntools ropgadget"
  else
    bad "pip install failed -> /tmp/pip-pwn.log"; tail -15 /tmp/pip-pwn.log; FAILED=1
  fi
fi

log "6/6 验收"
verify() {
  local desc="$1"; shift
  if out=$("$@" 2>&1); then
    printf '    \033[1;32mOK\033[0m   %-34s %s\n' "$desc" "$(printf '%s' "$out" | head -1)"
  else
    printf '    \033[1;31mFAIL\033[0m %-34s %s\n' "$desc" "$(printf '%s' "$out" | head -1)"
    FAILED=1
  fi
}
verify "gcc --version"        gcc --version
verify "gdb --version"        gdb --version
verify "readelf --version"    readelf --version
verify "objdump --version"    objdump --version
verify "python3 --version"    python3 --version
TERM=xterm verify "import pwntools"   python3 -c 'import pwnlib; print("pwnlib", pwnlib.__version__)'
TERM=xterm verify "pwn checksec"      pwn checksec --help
verify "ROPgadget"            ROPgadget --version
verify "32-bit interp"        ls -l /lib/ld-linux.so.2
printf '    glibc: '; ldd --version | head -1

log "完成，失败项: $FAILED"
exit "$FAILED"
