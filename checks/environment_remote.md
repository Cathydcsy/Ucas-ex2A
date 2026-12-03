# 环境检查结果

- 采集时间: 2026-11-30T10:27:38+08:00
- 主机: `autodl-container-2zren3dmja-28aff262`
- 平台: `Linux-5.15.0-78-generic-x86_64-with-glibc2.35`
- 架构: `x86_64`
- Python: `3.10.12 (main, Aug 31 2026, 10:18:17) [GCC 11.4.0]`
- CPU 逻辑核: 128
- root/管理员: True
- os-release: `{'PRETTY_NAME': 'Ubuntu 22.04.5 LTS', 'NAME': 'Ubuntu', 'VERSION_ID': '22.04', 'VERSION': '22.04.5 LTS (Jammy Jellyfish)', 'VERSION_CODENAME': 'jammy', 'ID': 'ubuntu', 'ID_LIKE': 'debian', 'HOME_URL': 'https://www.ubuntu.com/', 'SUPPORT_URL': 'https://help.ubuntu.com/', 'BUG_REPORT_URL': 'https://bugs.launchpad.net/ubuntu/', 'PRIVACY_POLICY_URL': 'https://www.ubuntu.com/legal/terms-and-policies/privacy-policy', 'UBUNTU_CODENAME': 'jammy'}`

## 工具链

| 工具 | 存在 | 版本/路径 |
|---|---|---|
| gcc | 是 | gcc (Ubuntu 11.4.0-1ubuntu1~22.04.3) 11.4.0 |
| g++ | 是 | g++ (Ubuntu 11.4.0-1ubuntu1~22.04.3) 11.4.0 |
| clang | **否** |  |
| gdb | 是 | GNU gdb (Ubuntu 12.1-0ubuntu1~22.04.3) 12.1 |
| ld | 是 | GNU ld (GNU Binutils for Ubuntu) 2.38 |
| make | 是 | GNU Make 4.3 |
| git | 是 | git version 2.34.1 |
| readelf | 是 | GNU readelf (GNU Binutils for Ubuntu) 2.38 |
| objdump | 是 | GNU objdump (GNU Binutils for Ubuntu) 2.38 |
| nm | 是 | GNU nm (GNU Binutils for Ubuntu) 2.38 |
| strings | 是 | GNU strings (GNU Binutils for Ubuntu) 2.38 |
| file | 是 | file-5.41 |
| patchelf | **否** |  |
| checksec | 是 | Warning: _curses.error: setupterm: could not find terminfo database |
| ROPgadget | 是 | Version:        ROPgadget v7.7 |
| ropper | **否** |  |
| one_gadget | **否** |  |
| python3 | 是 | Python 3.10.12 |
| pip3 | 是 | pip 22.0.2 from /usr/lib/python3/dist-packages/pip (python 3.10) |
| curl | 是 | curl 7.81.0 (x86_64-pc-linux-gnu) libcurl/7.81.0 OpenSSL/3.0.2 zlib/1.2.11 brotli/1.0.9 zstd/1.4.8 libidn2/2.3.2 libpsl/0.21.0 (+libidn2/2.3.2) libssh/0.9.6/openssl/zlib nghttp2/1.43.0 librtmp/2.3 OpenLDAP/2.5.18 |
| unzip | 是 | UnZip 6.00 of 20 April 2009, by Debian. Original by Info-ZIP. |
| dpkg | 是 | Debian 'dpkg' package management program version 1.21.1 (amd64). |
| apt-get | 是 | apt 2.4.13 (amd64) |
| pip(interpreter) | 是 | pip 22.0.2 from /usr/lib/python3/dist-packages/pip (python 3.10) |
| pypi_reachable | 是 | HTTP 200 |

## glibc / libc

- `ldd`: `ldd (Ubuntu GLIBC 2.35-0ubuntu3.8) 2.35`
- `ldd_raw`: `['ldd (Ubuntu GLIBC 2.35-0ubuntu3.8) 2.35', 'Copyright (C) 2022 Free Software Foundation, Inc.', 'This is free software; see the source for copying conditions.  There is NO']`
- `/lib/x86_64-linux-gnu/libc.so.6`: `True`
- `/lib/i386-linux-gnu/libc.so.6`: `True`
- `/lib32/libc.so.6`: `True`
- `libc_version_direct`: `GNU C Library (Ubuntu GLIBC 2.35-0ubuntu3.18) stable release version 2.35.`
- `gnu_libc`: `glibc 2.35`

## Python 包

| 包 | 存在 | 版本 |
|---|---|---|
| pwn | 是 | unknown |
| pwnlib | 是 | 4.15.1 |
| elftools | 是 | 0.33 |
| capstone | 是 | 6.0.0 |
| keystone | **否** | Traceback (most recent call last): |
| pwnypack | **否** | Traceback (most recent call last): |
| ropper | **否** | Traceback (most recent call last): |
| angr | **否** | Traceback (most recent call last): |

## 32 位 ELF 运行环境

- `ld_linux_so_2`: `True`
- `ld_linux_so_2_alt`: `True`
- `i386_libc`: `True`
- `foreign_architectures`: `['i386']`
- `gcc_m32_compile`: `{'ok': True, 'stderr': []}`
- `gcc_m32_file`: `/root/lab2/tools/../checks/_tmp32/probe32: ELF 32-bit LSB pie executable, Intel 80386, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux.so.2, BuildID[sha1]=cfddcc4316c9432160d49eeda10aac4567cfd729, for GNU/Linux 3.2.0, not stripped`
- `gcc_m32_run`: `sizeof(void*)=4`
- `supported`: `True`
- `reason`: `None`

## 安全相关内核参数

- `randomize_va_space`: `2`
- `core_pattern`: `|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E`
- `ulimit_c`: `unlimited`
- `capabilities`: `Current: cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap=ep`

## 资源

- `meminfo`: `MemTotal:       527978048 kB`
- `disk`: `overlay          30G  943M   30G   4% /`
- `network`: `bash: line 1: ip: command not found`
- `cwd`: `/root`
