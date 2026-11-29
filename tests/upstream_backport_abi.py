# SPDX-License-Identifier: MIT
"""Run small x86-64 guests against the backported signal and callback wrappers."""
import argparse
import os
from pathlib import Path
import resource
import struct
import subprocess
import tempfile

from thread_cleanup_dso import elf, assemble


EXIT = """
    xor edi, edi
    mov eax, 231
    syscall
failed:
    mov edi, 1
    mov eax, 231
    syscall
"""

SIGNAL = """
entry:
    lea rax, [rip+handler]
    mov [rip+action], rax
    mov edi, 11
    lea rsi, [rip+action]
    xor edx, edx
    call [rip+slot_sigaction]
    test eax, eax
    jnz failed
    xor edi, edi
    lea rsi, [rip+blocked]
    xor edx, edx
    call [rip+slot_sigprocmask]
    test eax, eax
    jnz failed
    ldmxcsr [rip+rounding]
    xor eax, eax
    mov rax, [rax]
resumed:
    cmp dword ptr [rip+seen], 1
    jne failed
    stmxcsr [rip+actual_rounding]
    cmp dword ptr [rip+actual_rounding], 0x5f80
    jne failed
    xor edi, edi
    xor esi, esi
    lea rdx, [rip+mask]
    call [rip+slot_sigprocmask]
    mov rax, [rip+mask]
    and eax, 0x4800
    cmp eax, 0x4800
    jne failed
""" + EXIT + """
handler:
    test qword ptr [rdx+296], 0x4000
    jz handler_failed
    stmxcsr [rip+actual_rounding]
    cmp dword ptr [rip+actual_rounding], 0x1f80
    jne handler_failed
    mov dword ptr [rip+seen], 1
handler_failed:
    or qword ptr [rdx+296], 0x800
    lea rax, [rip+resumed]
    mov [rdx+168], rax
    ret
.org 0x1000
action: .quad 0
    .zero 128
    .long 4,0
    .quad 0
blocked: .quad 0x4000
    .zero 120
mask: .zero 128
seen: .long 0
rounding: .long 0x5f80
actual_rounding: .long 0
slot_sigaction: .quad 0
slot_sigprocmask: .quad 0
"""


def gomp():
    body = "entry:\n"
    for index in range(8):
        body += f"""
    lea rdi, [rip+parallel{index}]
    lea rsi, [rip+count]
    mov edx, 2
    xor ecx, ecx
    call [rip+slot_GOMP_parallel]
"""
    body += "cmp qword ptr [rip+count], 16\njne failed\n"
    for deferred in (0, 1):
        body += f"""
    mov dword ptr [rip+deferred], {deferred}
    lea rdi, [rip+task_region]
    xor esi, esi
    mov edx, 2
    xor ecx, ecx
    call [rip+slot_GOMP_parallel]
"""
    body += "cmp qword ptr [rip+tasks], 8\njne failed\ncmp qword ptr [rip+copies], 8\njne failed\n"
    body += EXIT
    for index in range(8):
        body += f"parallel{index}:\nlock inc qword ptr [rdi]\nret\n"
    body += """
task_region:
    push rbp
    mov rbp, rsp
    sub rsp, 64
    mov dword ptr [rsp+40], 2
next_task:
    mov qword ptr [rsp+32], 1
    lea rdi, [rip+task]
    lea rsi, [rsp+32]
    lea rdx, [rip+copy]
    mov ecx, 8
    mov r8d, 32
    mov r9d, [rip+deferred]
    mov qword ptr [rsp], 0
    mov qword ptr [rsp+8], 0
    mov qword ptr [rsp+16], 0
    call [rip+slot_GOMP_task]
    mov qword ptr [rsp+32], 100
    dec dword ptr [rsp+40]
    jnz next_task
    leave
    ret
task:
    test dil, 31
    jnz failed
    mov rax, [rdi]
    lock add [rip+tasks], rax
    ret
copy:
    mov rax, [rsi]
    mov [rdi], rax
    lock inc qword ptr [rip+copies]
    ret
.org 0x1000
count: .quad 0
tasks: .quad 0
copies: .quad 0
deferred: .long 0
.balign 8
slot_GOMP_parallel: .quad 0
slot_GOMP_task: .quad 0
"""
    return body


def zstd():
    body = "entry:\nsub rsp, 32\n"
    for kind in ("C", "D"):
        body += f"""
    lea rax, [rip+allocate]
    mov [rsp], rax
    lea rax, [rip+release]
    mov [rsp+8], rax
    mov qword ptr [rsp+16], 0x13579
    call [rip+slot_ZSTD_create{kind}Stream_advanced]
    test rax, rax
    jz failed
    mov rdi, rax
    call [rip+slot_ZSTD_free{kind}Stream]
    test rax, rax
    jnz failed
"""
    body += """
    mov rax, [rip+allocations]
    cmp rax, 2
    jb failed
    cmp rax, [rip+frees]
    jne failed
""" + EXIT + """
allocate:
    cmp rdi, 0x13579
    jne failed
    inc qword ptr [rip+allocations]
    mov rdi, rsi
    jmp [rip+slot_malloc]
release:
    cmp rdi, 0x13579
    jne failed
    test rsi, rsi
    jz free_null
    inc qword ptr [rip+frees]
free_null:
    mov rdi, rsi
    jmp [rip+slot_free]
.org 0x1000
allocations: .quad 0
frees: .quad 0
slot_ZSTD_createCStream_advanced: .quad 0
slot_ZSTD_createDStream_advanced: .quad 0
slot_ZSTD_freeCStream: .quad 0
slot_ZSTD_freeDStream: .quad 0
slot_malloc: .quad 0
slot_free: .quad 0
"""
    return body


PREINIT = """
entry:
    mov esi, [rsp]
    lea rdx, [rsp+8]
    lea rdi, [rip+main]
    lea rcx, [rip+init]
    xor r8d, r8d
    xor r9d, r9d
    sub rsp, 16
    mov [rsp], rsp
    call [rip+slot___libc_start_main]
main:
    cmp dword ptr [rip+state], 2
    jne failed
""" + EXIT + """
init:
    cmp dword ptr [rip+state], 1
    jne failed
    mov dword ptr [rip+state], 2
    ret
preinit:
    cmp edi, 1
    jne failed
    cmp dword ptr [rip+state], 0
    jne failed
    mov dword ptr [rip+state], 1
    ret
.org 0x1000
state: .long 0
.balign 8
array: .quad 0
slot___libc_start_main: .quad 0
"""


def add_preinit(directory, guest):
    _, labels = assemble(directory, "preinit-symbols", PREINIT)
    data = bytearray(guest.read_bytes())
    offset = 0x400
    while struct.unpack_from("<Q", data, offset)[0]:
        offset += 16
    struct.pack_into("<6Q", data, offset, 32, 0x401000 + labels["array"], 33, 8, 0, 0)
    struct.pack_into("<Q", data, 0x1000 + labels["array"], 0x401000 + labels["preinit"])
    size = offset + 48 - 0x400
    struct.pack_into("<QQ", data, 64 + 2 * 56 + 32, size, size)
    # The ELF parser reads dynamic metadata from section headers as well.
    names = b"\0.dynamic\0.shstrtab\0"
    data[0xF00:0xF00 + len(names)] = names
    data.extend(bytes(3 * 64))
    struct.pack_into("<Q", data, 40, 0x3000)
    struct.pack_into("<HHH", data, 58, 64, 3, 2)
    struct.pack_into("<IIQQQQIIQQ", data, 0x3040, 1, 6, 2, 0x400400, 0x400, size, 0, 0, 8, 16)
    struct.pack_into("<IIQQQQIIQQ", data, 0x3080, 10, 3, 0, 0, 0xF00, len(names), 0, 0, 1, 0)
    guest.write_bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path, default=Path("build/box64"))
    parser.add_argument("--case", choices=("all", "signal-mask", "gomp", "zstd", "preinit"), default="all")
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    environment = {k: v for k, v in os.environ.items() if not k.startswith("BOX64_")}
    environment.update(BOX64_NORCFILES="1", BOX64_LOG="0", BOX64_NOBANNER="1", BOX64_DYNACACHE="0",
                       BOX64_SHOWSEGV="0", OMP_DYNAMIC="FALSE", OMP_THREAD_LIMIT="4")
    failures = 0
    with tempfile.TemporaryDirectory(prefix="box64-backport-abi-") as tmp:
        directory = Path(tmp)
        for name, source, imports, dependencies in (
                ("signal-mask", SIGNAL, ["sigaction", "sigprocmask"], []),
                ("gomp", gomp(), ["GOMP_parallel", "GOMP_task"], ["libgomp.so.1"]),
                ("zstd", zstd(), ["ZSTD_createCStream_advanced", "ZSTD_createDStream_advanced",
                                 "ZSTD_freeCStream", "ZSTD_freeDStream", "malloc", "free"], ["libzstd.so.1"]),
                ("preinit", PREINIT, ["__libc_start_main"], [])):
            if args.case not in ("all", name):
                continue
            guest = elf(directory, name, source, imports, dependencies=dependencies)
            if name == "preinit":
                add_preinit(directory, guest)
            for engine in (0, 1):
                environment["BOX64_DYNAREC"] = str(engine)
                run = subprocess.run([str(args.binary.resolve()), str(guest)], env=environment,
                                     capture_output=True, timeout=20)
                failures += run.returncode != 0
                print(f"{name}, JIT={engine}: {'PASS' if run.returncode == 0 else 'FAIL'} ({run.returncode})", flush=True)
                if run.returncode:
                    print((run.stdout + run.stderr).decode(errors="replace")[-1500:])
    raise SystemExit(bool(failures))


if __name__ == "__main__":
    main()
