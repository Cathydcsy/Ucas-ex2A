#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone

TIMEOUT = 20


def run(cmd: list[str] | str, shell: bool = False) -> dict[str, object]:
    try:
        proc = subprocess.run(
            cmd,
            shell=shell,
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            errors="replace",
        )
        return {
            "cmd": cmd if isinstance(cmd, str) else " ".join(cmd),
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
            "ok": proc.returncode == 0,
        }
    except FileNotFoundError:
        return {"cmd": str(cmd), "returncode": None, "stdout": "", "stderr": "executable not found", "ok": False}
    except subprocess.TimeoutExpired:
        return {"cmd": str(cmd), "returncode": None, "stdout": "", "stderr": f"timed out after {TIMEOUT}s", "ok": False}
    except Exception as exc:  # noqa: BLE001
        return {"cmd": str(cmd), "returncode": None, "stdout": "", "stderr": repr(exc), "ok": False}


def first_line(res: dict[str, object]) -> str:
    text = str(res.get("stdout") or res.get("stderr") or "")
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return ""


def which(name: str) -> str | None:
    return shutil.which(name)


def is_store_stub(path: str | None) -> bool:
    if not path:
        return False
    return "\\WindowsApps\\" in path and os.path.getsize(path) == 0 if os.path.exists(path) else False




def collect_os() -> dict[str, object]:
    info: dict[str, object] = {
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python": sys.version.replace("\n", " "),
        "python_impl": platform.python_implementation(),
        "hostname": platform.node(),
        "is_admin": None,
        "cpu_count": os.cpu_count(),
    }
    if platform.system() == "Linux":
        info["is_admin"] = os.geteuid() == 0
        osm = {}
        try:
            with open("/etc/os-release", encoding="utf-8") as fh:
                for line in fh:
                    if "=" in line:
                        k, v = line.rstrip("\n").split("=", 1)
                        osm[k] = v.strip('"')
        except OSError as exc:
            osm["error"] = repr(exc)
        info["os_release"] = osm
        info["kernel"] = first_line(run(["uname", "-a"]))
        info["container_hints"] = detect_container()
    else:
        try:
            import ctypes

            info["is_admin"] = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:  # noqa: BLE001
            info["is_admin"] = None
        info["os_release"] = {}
        info["kernel"] = first_line(run(["cmd", "/c", "ver"]))
        info["container_hints"] = {}
    return info


def detect_container() -> dict[str, object]:
    hints: dict[str, object] = {}
    try:
        with open("/proc/1/cgroup", encoding="utf-8") as fh:
            hints["cgroup1"] = fh.read()[:300]
    except OSError:
        hints["cgroup1"] = None
    hints["dockerenv"] = os.path.exists("/.dockerenv")
    try:
        with open("/proc/self/mountinfo", encoding="utf-8") as fh:
            mounts = [l for l in fh if "/docker" in l or "overlay" in l][:2]
        hints["mountinfo_sample"] = mounts
    except OSError:
        hints["mountinfo_sample"] = None
    return hints


def collect_toolchain() -> dict[str, object]:
    tools: dict[str, object] = {}
    probes = {
        "gcc": ["gcc", "--version"],
        "g++": ["g++", "--version"],
        "clang": ["clang", "--version"],
        "gdb": ["gdb", "--version"],
        "ld": ["ld", "--version"],
        "make": ["make", "--version"],
        "git": ["git", "--version"],
        "readelf": ["readelf", "--version"],
        "objdump": ["objdump", "--version"],
        "nm": ["nm", "--version"],
        "strings": ["strings", "--version"],
        "file": ["file", "--version"],
        "patchelf": ["patchelf", "--version"],
        "checksec": ["checksec", "--version"],
        "ROPgadget": ["ROPgadget", "--version"],
        "ropper": ["ropper", "--version"],
        "one_gadget": ["one_gadget", "--version"],
        "python3": ["python3", "--version"],
        "pip3": ["pip3", "--version"],
        "curl": ["curl", "--version"],
        "unzip": ["unzip", "-v"],
        "dpkg": ["dpkg", "--version"],
        "apt-get": ["apt-get", "--version"],
    }
    for name, cmd in probes.items():
        path = which(cmd[0])
        if not path:
            tools[name] = {"present": False, "path": None, "version": None}
            continue
        if is_store_stub(path):
            tools[name] = {
                "present": False,
                "path": path,
                "version": None,
                "note": "zero-byte Windows Store App Execution Alias, not a real tool",
            }
            continue
        res = run(cmd)
        tools[name] = {"present": True, "path": path, "version": first_line(res), "ok": res["ok"]}

    pip_res = run([sys.executable, "-m", "pip", "--version"])
    tools["pip(interpreter)"] = {
        "present": pip_res["ok"],
        "path": sys.executable,
        "version": first_line(pip_res),
    }
    try:
        import urllib.request

        with urllib.request.urlopen("https://pypi.org/simple/", timeout=8) as resp:
            tools["pypi_reachable"] = {"present": True, "path": None, "version": f"HTTP {resp.status}"}
    except Exception as exc:  # noqa: BLE001
        tools["pypi_reachable"] = {"present": False, "path": None, "version": f"unreachable: {exc.__class__.__name__}: {exc}"}
    return tools


def collect_libc() -> dict[str, object]:
    out: dict[str, object] = {}
    if platform.system() == "Linux":
        res = run(["ldd", "--version"])
        out["ldd"] = first_line(res)
        out["ldd_raw"] = (res["stdout"] or res["stderr"]).splitlines()[:3]
        for path in ("/lib/x86_64-linux-gnu/libc.so.6", "/lib/i386-linux-gnu/libc.so.6", "/lib32/libc.so.6"):
            out[path] = os.path.exists(path)
        out["libc_version_direct"] = first_line(run(["/lib/x86_64-linux-gnu/libc.so.6"]))
        out["gnu_libc"] = first_line(run(["getconf", "GNU_LIBC_VERSION"]))
    else:
        out["note"] = "not Linux: glibc not applicable"
        out["ldd"] = first_line(run(["cmd", "/c", "where ldd"]))
    return out


def collect_python_pkgs() -> dict[str, object]:
    pkgs = ["pwn", "pwnlib", "elftools", "capstone", "keystone", "pwnypack", "ropper", "angr"]
    out: dict[str, object] = {}
    for name in pkgs:
        code = (
            "import importlib,sys\n"
            f"m=importlib.import_module({name!r})\n"
            "print(getattr(m,'__version__','unknown'))\n"
        )
        res = run([sys.executable, "-c", code])
        out[name] = {
            "present": res["ok"],
            "version": first_line(res) if res["ok"] else None,
            "error": None if res["ok"] else first_line(res),
        }
    return out


def collect_32bit() -> dict[str, object]:
    out: dict[str, object] = {}
    if platform.system() != "Linux":
        out["supported"] = False
        out["reason"] = "host is not Linux; i386 ELF execution requires Linux (or WSL)"
        return out

    out["ld_linux_so_2"] = os.path.exists("/lib/ld-linux.so.2")
    out["ld_linux_so_2_alt"] = os.path.exists("/lib32/ld-linux.so.2")
    out["i386_libc"] = os.path.exists("/lib/i386-linux-gnu/libc.so.6") or os.path.exists("/lib32/libc.so.6")
    dpkg = run(["dpkg", "--print-foreign-architectures"])
    out["foreign_architectures"] = dpkg["stdout"].split() if dpkg["ok"] else None

    tmpdir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "checks", "_tmp32")
    os.makedirs(tmpdir, exist_ok=True)
    src = os.path.join(tmpdir, "probe.c")
    exe = os.path.join(tmpdir, "probe32")
    with open(src, "w", encoding="utf-8") as fh:
        fh.write('#include <stdio.h>\nint main(void){printf("sizeof(void*)=%zu\\n", sizeof(void*));return 0;}\n')
    build = run(["gcc", "-m32", "-o", exe, src])
    out["gcc_m32_compile"] = {"ok": build["ok"], "stderr": build["stderr"].splitlines()[-3:] if not build["ok"] else []}
    if build["ok"]:
        out["gcc_m32_file"] = first_line(run(["file", exe]))
        out["gcc_m32_run"] = run([exe])["stdout"]
    out["supported"] = bool(build["ok"] and out.get("gcc_m32_run"))
    out["reason"] = None if out["supported"] else "gcc -m32 or i386 libc missing"
    return out


def collect_security() -> dict[str, object]:
    out: dict[str, object] = {}
    if platform.system() != "Linux":
        out["note"] = "ASLR / core_pattern inspected only on Linux"
        return out
    try:
        with open("/proc/sys/kernel/randomize_va_space", encoding="utf-8") as fh:
            out["randomize_va_space"] = fh.read().strip()
    except OSError as exc:
        out["randomize_va_space"] = repr(exc)
    try:
        with open("/proc/sys/kernel/core_pattern", encoding="utf-8") as fh:
            out["core_pattern"] = fh.read().strip()
    except OSError as exc:
        out["core_pattern"] = repr(exc)
    out["ulimit_c"] = first_line(run(["bash", "-lc", "ulimit -c"]))
    out["capabilities"] = first_line(run(["bash", "-lc", "capsh --print 2>/dev/null | head -2"]))
    return out


def collect_resources() -> dict[str, object]:
    out: dict[str, object] = {}
    if platform.system() == "Linux":
        out["meminfo"] = first_line(run(["bash", "-lc", "head -3 /proc/meminfo"]))
        out["disk"] = first_line(run(["bash", "-lc", "df -h / | tail -1"]))
        out["network"] = first_line(run(["bash", "-lc", "ip -4 addr show | grep inet | head -3"]))
    else:
        try:
            usage = shutil.disk_usage(os.getcwd())
            out["disk"] = f"total={usage.total / 2**30:.1f}GiB free={usage.free / 2**30:.1f}GiB"
        except OSError as exc:
            out["disk"] = repr(exc)
    out["cwd"] = os.getcwd()
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    ap.add_argument("--md")
    args = ap.parse_args()

    report: dict[str, object] = {
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "script": os.path.abspath(__file__),
        "os": collect_os(),
        "toolchain": collect_toolchain(),
        "libc": collect_libc(),
        "python_packages": collect_python_pkgs(),
        "runtime_32bit": collect_32bit(),
        "security": collect_security(),
        "resources": collect_resources(),
    }

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(report))

    print(render_markdown(report))
    return 0


def render_markdown(r: dict[str, object]) -> str:
    osi = r["os"]
    lines: list[str] = []
    lines.append(f"# 环境检查结果\n")
    lines.append(f"- 采集时间: {r['generated_at']}")
    lines.append(f"- 主机: `{osi['hostname']}`")
    lines.append(f"- 平台: `{osi['platform']}`")
    lines.append(f"- 架构: `{osi['machine']}`")
    lines.append(f"- Python: `{osi['python']}`")
    lines.append(f"- CPU 逻辑核: {osi['cpu_count']}")
    lines.append(f"- root/管理员: {osi['is_admin']}")
    if osi.get("os_release"):
        lines.append(f"- os-release: `{osi['os_release']}`")
    lines.append("")

    lines.append("## 工具链\n")
    lines.append("| 工具 | 存在 | 版本/路径 |")
    lines.append("|---|---|---|")
    for name, info in r["toolchain"].items():
        present = "是" if info["present"] else "**否**"
        detail = (info.get("version") or info.get("path") or "").replace("|", "\\|")
        lines.append(f"| {name} | {present} | {detail} |")
    lines.append("")

    lines.append("## glibc / libc\n")
    for k, v in r["libc"].items():
        lines.append(f"- `{k}`: `{v}`")
    lines.append("")

    lines.append("## Python 包\n")
    lines.append("| 包 | 存在 | 版本 |")
    lines.append("|---|---|---|")
    for name, info in r["python_packages"].items():
        lines.append(f"| {name} | {'是' if info['present'] else '**否**'} | {info.get('version') or info.get('error') or ''} |")
    lines.append("")

    r32 = r["runtime_32bit"]
    lines.append("## 32 位 ELF 运行环境\n")
    for k, v in r32.items():
        lines.append(f"- `{k}`: `{v}`")
    lines.append("")

    lines.append("## 安全相关内核参数\n")
    for k, v in r["security"].items():
        lines.append(f"- `{k}`: `{v}`")
    lines.append("")

    lines.append("## 资源\n")
    for k, v in r["resources"].items():
        lines.append(f"- `{k}`: `{v}`")
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
