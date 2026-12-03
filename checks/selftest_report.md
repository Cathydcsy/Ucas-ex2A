## 靶场静态保护一览

目录: `/root/lab2/checks/selftest`　生成时间: 2026-11-30T12:38:03+08:00　主机: autodl-container-2zren3dmja-28aff262　内核: 5.15.0-78-generic

| 文件 | Machine | RELRO | Canary | NX | PIE | RWX/RWE 段 |
|---|---|---|---|---|---|---|
| default_pie | Advanced Micro Devices X86-64 | Full RELRO | Canary found (__stack_chk_fail) | Enabled (GNU_STACK: RW) | PIE (ET_DYN) | 无 |
| execstack | Advanced Micro Devices X86-64 | Partial RELRO | No canary found | Disabled (stack executable: RWE) | No PIE (ET_EXEC) | GNU_STACK RWE |
| hard | Advanced Micro Devices X86-64 | Full RELRO | Canary found (__stack_chk_fail) | Enabled (GNU_STACK: RW) | PIE (ET_DYN) | 无 |
| lab_style | Advanced Micro Devices X86-64 | Partial RELRO | No canary found | Enabled (GNU_STACK: RW) | No PIE (ET_EXEC) | 无 |

共检查 4 个 ELF 文件；每个文件的原始输出见 `/root/lab2/checks/selftest/results/<文件名>.probe.txt`。
