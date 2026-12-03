#!/usr/bin/env bash
set -uo pipefail

echo "=== pip config ==="
for f in /etc/pip.conf /root/.pip/pip.conf /root/.config/pip/pip.conf; do
  [ -f "$f" ] && { echo "--- $f"; cat "$f"; }
done

echo
echo "=== index reachability (pwntools simple page) ==="
for u in \
  https://pypi.org/simple/pwntools/ \
  https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple/pwntools/ \
  http://mirrors.aliyun.com/pypi/simple/pwntools/ \
  https://mirrors.cloud.tencent.com/pypi/simple/pwntools/ \
  https://mirrors.ustc.edu.cn/pypi/simple/pwntools/ ; do
  code=$(timeout 15 curl -s -o /dev/null -w '%{http_code}' "$u" 2>/dev/null)
  n=$(timeout 20 curl -s "$u" 2>/dev/null | grep -c 'pwntools-')
  echo "  http=$code  links=$n  $u"
done

echo
echo "=== try install from each working index ==="
PY=/usr/bin/python3
INSTALLED=0
for IDX in https://pypi.org/simple https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple https://mirrors.ustc.edu.cn/pypi/simple; do
  echo "--- trying $IDX"
  if timeout 600 "$PY" -m pip install --no-input --no-cache-dir \
        --index-url "$IDX" --trusted-host "$(echo "$IDX" | awk -F/ '{print $3}')" \
        pwntools ropgadget >/tmp/pip-try.log 2>&1; then
    echo "    INSTALL OK via $IDX"
    INSTALLED=1
    echo "$IDX" > /root/lab2/setup/pip_index.txt
    break
  else
    echo "    failed: $(tail -3 /tmp/pip-try.log | tr '\n' ' ')"
  fi
done

echo
echo "=== verify ==="
"$PY" -c 'import pwn; print("pwntools", pwn.__version__)' 2>&1 | tail -2
command -v ROPgadget && ROPgadget --version 2>&1 | head -1
"$PY" -m pwn checksec --help >/dev/null 2>&1 && echo "pwn checksec: OK" || echo "pwn checksec: FAIL"
command -v checksec && checksec --version 2>&1 | head -1

echo
echo "INSTALLED=$INSTALLED"
exit $((1-INSTALLED))
