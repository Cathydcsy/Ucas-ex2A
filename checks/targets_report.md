## 靶场静态保护一览

目录: `/root/lab2/targets/ex2a`　生成时间: 2026-11-30T12:38:11+08:00　主机: autodl-container-2zren3dmja-28aff262　内核: 5.15.0-78-generic

| 文件 | Machine | RELRO | Canary | NX | PIE | RWX/RWE 段 |
|---|---|---|---|---|---|---|
| ret2libc1 | Intel 80386 | Partial RELRO | No canary found | Enabled (GNU_STACK: RW) | No PIE (ET_EXEC) | 无 |
| ret2libc2 | Intel 80386 | Partial RELRO | No canary found | Enabled (GNU_STACK: RW) | No PIE (ET_EXEC) | 无 |
| ret2libc3 | Intel 80386 | Partial RELRO | No canary found | Enabled (GNU_STACK: RW) | No PIE (ET_EXEC) | 无 |
| ret2shellcode | Intel 80386 | Partial RELRO | No canary found | Disabled (stack executable: RWE) | No PIE (ET_EXEC) | GNU_STACK RWE |
| ret2syscall | Intel 80386 | Partial RELRO | No canary found | Enabled (GNU_STACK: RW) | No PIE (ET_EXEC) | 无 |
| ret2text | Intel 80386 | Partial RELRO | No canary found | Enabled (GNU_STACK: RW) | No PIE (ET_EXEC) | 无 |

共检查 6 个 ELF 文件；每个文件的原始输出见 `/root/lab2/checks/targets/<文件名>.probe.txt`。
