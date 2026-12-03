#!/usr/bin/env bash
set -uo pipefail
PY=/usr/bin/python3
mkdir -p /root/lab2/tools /root/lab2/checks

echo "=== pwntools ==="
"$PY" -c 'import pwn; print("pwntools", pwn.__version__)'

echo "=== 探针 ==="
"$PY" /root/lab2/tools/env_check.py \
  --json /root/lab2/checks/environment_remote.json \
  --md   /root/lab2/checks/environment_remote.md > /root/lab2/checks/probe_stdout.txt 2>&1
echo "rc=$?"
wc -l /root/lab2/checks/environment_remote.md
